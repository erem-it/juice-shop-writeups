# OWASP Juice Shop — writeups

Solutions to 10 challenges of [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
v20.5 (an intentionally vulnerable web shop for security training), mapped to the
OWASP Top 10. Every writeup has **how I found it → why it works → how to fix it**.
All attacks are reproduced by scripts in [`scripts/`](scripts) and the server's own
score board confirms them — see [`run_output.txt`](run_output.txt).

> RU: разборы уязвимостей учебного магазина OWASP Juice Shop — SQL-инъекции, XSS,
> IDOR, JWT, утечки файлов. Для каждой: как нашёл, почему работает, как защититься.

| # | Challenge | ★ | OWASP Top 10 (2021) |
|---|---|:-:|---|
| 1 | [Login Admin](#1-login-admin--sql-injection-in-login) | 2 | A03 Injection |
| 2 | [User Credentials](#2-user-credentials--union-based-sql-injection) | 4 | A03 Injection |
| 3 | [Password Strength](#3-password-strength--unsalted-md5) | 2 | A02 Cryptographic Failures, A07 |
| 4 | [View Basket](#4-view-basket--idor) | 2 | A01 Broken Access Control |
| 5 | [Confidential Document](#5-confidential-document--exposed-ftp-folder) | 1 | A01 / A05 |
| 6 | [Poison Null Byte](#6-poison-null-byte--forgotten-developer-backup) | 4 | A05 / A04 Insecure Design |
| 7 | Forgotten Developer Backup | 4 | A05 Security Misconfiguration |
| 8 | [Unsigned JWT](#7-unsigned-jwt--alg-none) | 5 | A02 / A07 Auth Failures |
| 9 | [DOM XSS](#8-dom-xss--search-box) | 1 | A03 Injection (XSS) |
| 10 | Error Handling | 1 | A05 Security Misconfiguration |

## Setup

```bash
docker run -d --name juice -p 127.0.0.1:3000:3000 bkimminich/juice-shop   # bound to localhost only
python scripts/exploits.py          # 1–8, standard library only
pip install websocket-client && python scripts/xss_dom.py   # DOM XSS in headless Edge/Chrome
```

---

## 1. Login Admin — SQL injection in login

**Found:** a single quote `'` in the e-mail field returns HTTP 500 with an Express stack trace
pointing into `sequelize/…/sqlite/query.js` (this also solves *Error Handling*): the input reaches SQL unescaped.

**Exploit:**
```http
POST /rest/user/login
{"email": "' OR 1=1--", "password": "x"}
```
The query becomes `SELECT * FROM Users WHERE email = '' OR 1=1--' AND password = '…'`.
`--` comments out the password check, `OR 1=1` matches every row, the app logs in as the
first one — `admin@juice-sh.op`.

**Fix:** parameterised queries / ORM bindings (`WHERE email = ?`), never string
concatenation. Generic error pages instead of stack traces.

## 2. User Credentials — UNION-based SQL injection

**Found:** `/rest/products/search?q=` fails the same way on `'`. Closing the expression needs
`'))` (the query uses `LIKE '%…%'` inside two brackets).

**Exploit:** find the column count by trial — 8 and 9 give
*"SELECTs to the left and right of UNION do not have the same number of result columns"*,
10 works:
```
q=qwert')) UNION SELECT id, email, password, '4','5','6','7','8','9','10' FROM Users--
```
The response lists all **25 users** with their password hashes in the product
`name` / `description` fields.

**Fix:** same as #1 + least-privilege DB user; an API that returns products must not be
able to read the `Users` table at all.

## 3. Password Strength — unsalted MD5

**Found:** dumped hashes are 32 hex chars, e.g. `0192023a7bbd73250516f069df18b500` — MD5,
no salt.

**Exploit:** hash a wordlist and compare — 8 words were enough:
`admin → admin123`, `jim → ncc-1701`, `ethereum → private`. Then log in normally as
admin with the cracked password.

**Fix:** store passwords with bcrypt / scrypt / Argon2 (salted, slow); enforce a
password policy and check against breached-password lists; MFA for admins.

## 4. View Basket — IDOR

**Found:** the app loads the basket with `GET /rest/basket/<id>` where `<id>` comes from
the client.

**Exploit:** with one user's token, request `/rest/basket/1`, `/2`, `/3` — all return
HTTP 200 with other customers' products.

**Fix:** authorisation on the server for every object: take the basket id from the
session/token, or check `basket.UserId == currentUser.id`; return 403/404 otherwise.

## 5. Confidential Document — exposed /ftp folder

**Found:** `robots.txt` contains `Disallow: /ftp` — robots.txt tells attackers exactly
where to look. `/ftp` is an open directory listing.

**Exploit:** `GET /ftp/acquisitions.md` → *"This document is confidential! Do not distribute"*.
The listing also shows `package.json.bak`, `coupons_2013.md.bak`, `incident-support.kdbx`
(a KeePass database), `encrypt.pyc`.

**Fix:** no directory listing; nothing sensitive in the web root; robots.txt is not
access control.

## 6. Poison Null Byte — Forgotten Developer Backup

**Found:** `GET /ftp/package.json.bak` → **403** *"Only .md and .pdf files are allowed!"*
— the server checks the file **extension of the string**.

**Exploit:** `GET /ftp/package.json.bak%2500.md` → **200**, file contents.
`%25` decodes to `%`, so after the second decoding the name is `package.json.bak\0.md`:
the check sees `.md`, the file system stops at the null byte and opens `package.json.bak`.
The backup reveals dependency versions — input for the next attack (known CVEs).

**Fix:** decode once, reject `\0` and `%` in file names, use an allow-list of exact file
names / ids instead of extension checks, resolve the path and verify it stays inside the
folder.

## 7. Unsigned JWT — `alg: none`

**Found:** the session token is a JWT (`eyJ…`). The header is just base64 JSON — the
client controls it.

**Exploit:** build a token with header `{"typ":"JWT","alg":"none"}`, any payload
(`"email": "jwtn3d@juice-sh.op"`) and an **empty signature**. The server accepts it —
challenge solved, impersonation of a user who does not even exist.

**Fix:** verify with an explicit algorithm allow-list
(`jwt.verify(token, key, {algorithms: ['RS256']})`), reject `none`, keep the JWT library
up to date (this is a known flaw of old versions).

## 8. DOM XSS — search box

**Found:** the search term is shown back on the page (`Search Results - <term>`) and the
Angular code passes it through `bypassSecurityTrustHtml` into `innerHTML` (found in `main.js`).

**Exploit:**
```
http://127.0.0.1:3000/#/search?q=<iframe src="javascript:alert(`xss`)">
```
`scripts/xss_dom.py` opens this in a headless browser via the DevTools protocol and
catches the `alert('xss')` dialog — proof the script ran in the victim's page. A real
attacker would send `document.cookie` / the token from `localStorage` to their server.

**Fix:** don't bypass the framework's sanitiser; output encoding; a strict
Content-Security-Policy (`script-src 'self'`, no `javascript:` URLs); session tokens in
`HttpOnly` cookies rather than `localStorage`.

---

## What I take from this into my own projects

* All SQL through parameters — the two most damaging bugs here were plain string concatenation.
* Authorisation checks on **every** object id, not only "is the user logged in".
* Passwords: Argon2/bcrypt, never MD5/SHA-1.
* No stack traces, no `.bak` files, no directory listings in production.
* JWT: fixed algorithm, short expiry.

## License

MIT (scripts). Juice Shop itself is © Bjoern Kimminich, MIT.
