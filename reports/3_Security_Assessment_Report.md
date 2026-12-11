# 3. Basic Security Assessment Report — CloudVault

**Module:** CMP-X306 Secure Software Development (Level 6)  
**Assessment:** Resit Coursework — Group Artefact 3 (35 marks)  
**Target:** CloudVault (`http://localhost:3000`, `https://localhost:3443`)  
**Modes Tested:** `baseline` (initial build) and `hardened` (remediated build)

---

## 3.1 Executive Summary & Assessment Matrix

A lightweight penetration test and source-assisted review were performed against CloudVault in an isolated local environment using `curl`, OpenSSL, browser inspection, and the automated probe suite `scripts/verify-security.mjs` (`npm run verify`).

| Area Assessed | Baseline Status | Highest CVSS v3.1 | Hardened Status |
| :--- | :---: | :---: | :---: |
| **1. Authentication & Session Testing** | **FAIL** | **9.8 (Critical)** / **7.4 (High)** | **PASS** |
| **2. Unauthenticated API Access** | **FAIL** | **5.3 (Medium)** | **PASS** |
| **3. Basic Input Validation (XSS Probe)** | **FAIL** | **5.4 (Medium)** | **PASS** |
| **4. HTTP Security Headers Check** | **FAIL** | **4.3 (Medium)** | **PASS** |
| **5. SSL/TLS Testing** | **PARTIAL** | **4.2 (Medium)** | **PASS** |
| **6. OWASP Top 10 (IDOR & SQL Injection)** | **FAIL** | **7.1 (High)** / **6.5 (Medium)** | **PASS** |

---

## 3.2 Detailed Pentest Findings

### Finding F-01: Weak Session Cookie Flags, Missing Rate Limiting, and Mass Assignment
- **Assessment Area:** Authentication & Session Testing (OWASP A07:2021 / A01:2021) [1]
- **Status:** **FAIL** (Baseline) → **PASS** (Hardened)
- **What Was Tested & How:** Inspected `Set-Cookie` headers returned by `POST /api/auth/login`, tested repeated failed logins (`>5` attempts), tested JWT replay after `POST /api/auth/logout`, and reviewed `POST /api/auth/register` in `src/routes/auth.js`.
- **CVSS v3.1 Scoring:**
  - Registration mass assignment (`role=admin`): **9.8 (Critical)** — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` [2]
  - Session cookie & brute-force weaknesses: **7.4 (High)** — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` [2]
- **Evidence & Code Analysis:**
  - In `src/middleware/auth.js`, baseline cookie options set `httpOnly: false`, `sameSite: 'lax'`, `secure: false`, exposing `cv_session` to JavaScript (`document.cookie`) and unencrypted HTTP transit.
  - `loginRateLimiter` bypasses checks when `!config.isHardened`, and `src/routes/auth.js` accepts `role === 'admin'` on `/register`:
    ```js
    const assignedRole = !config.isHardened && role === 'admin' ? 'admin' : 'user';
    ```
  - Observed `npm run verify` output:
    ```text
    [BASELINE-FAIL] Session cookie missing HttpOnly and SameSite=Strict
    ```
  ![Finding F-01 Evidence: Browser DevTools Cookies view showing cv_session missing HttpOnly and Secure flags with SameSite=Lax at 7:26 PM 12/11/2026](S.A.1.png)
- **Remediation:** Force `role = 'user'` server-side on registration, enforce a strong password policy (`>=10` chars with mixed case, digit, and symbol), configure `HttpOnly; SameSite=Strict; Secure` cookies, enable `loginRateLimiter` (`429` after 5 failures), use a 256-bit CSPRNG JWT secret, and revoke JTIs in `revoked_tokens` on logout (`APP_SECURITY_MODE=hardened`).

---

### Finding F-02: Unauthenticated Access to Audit Logs Endpoint
- **Assessment Area:** Unauthenticated Access to API Endpoints (OWASP A01:2021 – Broken Access Control) [1]
- **Status:** **FAIL** (Baseline) → **PASS** (Hardened)
- **What Was Tested & How:** Issued an unauthenticated `GET /api/admin/audit-logs` request with no `Authorization` header or `cv_session` cookie.
- **CVSS v3.1 Scoring:** **5.3 (Medium)** — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` [2]
- **Evidence & Code Analysis:**
  - In `src/routes/admin.js`, the `baseline` branch registers `/audit-logs` without `requireAuth` or `requireRole('admin')`:
    ```js
    router.get('/audit-logs', (_req, res) => {
      const logs = db
        .prepare('SELECT id, user_id, username, action, resource, ip_address, details, created_at FROM audit_logs ORDER BY id DESC LIMIT 100')
        .all();
      res.json({ logs });
    });
    ```
  - Observed `npm run verify` output:
    ```text
    [BASELINE-FAIL] GET /api/admin/audit-logs returned 200 without authentication
    ```
  ![Finding F-02 Evidence: PowerShell curl.exe -i http://localhost:3000/api/admin/audit-logs returning HTTP 200 OK unauthenticated at 7:27:09 PM 12/11/2026](S.A.2.png)
- **Remediation:** Apply `requireAuth` and `requireRole('admin')` to `/api/admin/audit-logs` and `/api/admin/users` (verified in hardened mode returning HTTP `401` unauthenticated and `403` for non-admin users).

---

### Finding F-03: Stored and DOM-Based Cross-Site Scripting (XSS)
- **Assessment Area:** Basic Input Validation – XSS Probe (OWASP A03:2021 – Injection) [1]
- **Status:** **FAIL** (Baseline) → **PASS** (Hardened)
- **What Was Tested & How:** Submitted `<img src=x onerror=alert(1)>` as a secret payload via `POST /api/secrets` and inspected DOM rendering in `public/app.js` and search banner output (`loadSecrets`).
- **CVSS v3.1 Scoring:** **5.4 (Medium)** — `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` [2]
- **Evidence & Code Analysis:**
  - In `public/app.js`, `baseline` mode assigns untrusted data directly to `innerHTML`:
    ```js
    searchBanner.innerHTML = `Showing results for: ${query}`;
    ...
    titleEl.innerHTML = s.title;
    bodyEl.innerHTML = s.content;
    ```
  - Observed `npm run verify` output:
    ```text
    [BASELINE-FAIL] Stored/DOM XSS sink active via innerHTML without CSP
    ```
  ![Finding F-03 Evidence: Browser alert executing XSS probe in Secrets Vault search at 7:28 PM 12/11/2026](S.A.3.png)
- **Remediation:** Replace `innerHTML` with `textContent` for all user-controlled fields in `public/app.js` and enforce a strict Content-Security-Policy (`script-src 'self'`) via Helmet.

---

### Finding F-04: Missing HTTP Security Headers and Express Fingerprinting
- **Assessment Area:** HTTP Security Headers Check (OWASP A05:2021 – Security Misconfiguration) [1]
- **Status:** **FAIL** (Baseline) → **PASS** (Hardened)
- **What Was Tested & How:** Inspected HTTP response headers on `GET /` using `curl.exe -I http://localhost:3000/` and `scripts/verify-security.mjs`.
- **CVSS v3.1 Scoring:** **4.3 (Medium)** — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` [2]
- **Evidence & Code Analysis:**
  - In `src/app.js`, `baseline` mode omits Helmet, leaves `X-Powered-By: Express` enabled, and sets `Access-Control-Allow-Origin: *`.
  - Observed `npm run verify` output:
    ```text
    [BASELINE-FAIL] Missing CSP, X-Frame-Options, HSTS; X-Powered-By exposed
    ```
  ![Finding F-04 Evidence: PowerShell curl.exe -I http://localhost:3000/ showing X-Powered-By Express, wildcard CORS, and missing security headers at 7:29:19 PM 12/11/2026](S.A.4.png)
- **Remediation:** Enable `helmet()` in `src/app.js` with `CSP`, `HSTS` (`maxAge: 31536000`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `app.disable('x-powered-by')`.

---

### Finding F-05: Self-Signed Certificate & Cleartext HTTP Availability
- **Assessment Area:** SSL/TLS Testing (OWASP A02:2021 – Cryptographic Failures) [1]
- **Status:** **PARTIAL** (Baseline) → **PASS** (Hardened)
- **What Was Tested & How:** Executed a TLS handshake against `127.0.0.1:3443` (`servername: localhost`) and checked HTTP (`:3000`) redirection behaviour.
- **CVSS v3.1 Scoring:** **4.2 (Medium)** — `CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N` [2]
- **Evidence:**
  - `TLSv1.3` with `TLS_AES_256_GCM_SHA384` negotiated cleanly on port `3443`, so transport encryption is functional (**Partial**). However, `baseline` mode serves plaintext HTTP on port `3000` without redirecting to HTTPS, omits HSTS, and relies on a self-signed development certificate (`certs/server.crt`).
  - Observed `npm run verify` output:
    ```text
    [TLS-CHECK] Handshake succeeded: protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384
    ```
  ![Finding F-05 Evidence (1/2): OpenSSL s_client certificate chain showing RSA 2048-bit self-signed certificate for CN=localhost at 7:31 PM 12/11/2026](S.A.5.0.png)

  ![Finding F-05 Evidence (2/2): OpenSSL s_client handshake confirming TLSv1.3, TLS_AES_256_GCM_SHA384, and verify return code 18 (self-signed certificate) at 7:31 PM 12/11/2026](S.A.5.1.png)
- **Remediation:** Enforce `minVersion: 'TLSv1.2'`, `maxVersion: 'TLSv1.3'`, HSTS, and automatic `301` HTTP-to-HTTPS redirection (active in `hardened` mode); deploy CA-issued certificates (e.g., Let's Encrypt / internal PKI) outside local dev.

---

### Finding F-06: OWASP Top 10 — IDOR (`A01`) and SQL Injection (`A03`)
- **Assessment Area:** OWASP Top 10 Deep Dive [1], [3]
- **Status:** **FAIL** (Baseline) → **PASS** (Hardened)
- **What Was Tested & How:** Authenticated as `bob` (`user`) and requested `GET /api/secrets/1` (owned by `alice`), plus searched `/api/secrets?q=')%20OR%201=1%20--%20`.
- **CVSS v3.1 Scoring:**
  - IDOR on `/api/secrets/:id`: **7.1 (High)** — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N` [2]
  - SQL Injection in `/api/secrets?q=`: **6.5 (Medium)** — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` [2]
- **Evidence & Code Analysis (`src/routes/secrets.js`):**
  ```js
  const sql = `SELECT id, owner_id, title, content, classification, is_shared, share_token, created_at FROM secrets WHERE owner_id = ${req.user.id} AND (title LIKE '%${q}%' OR content LIKE '%${q}%') ORDER BY id DESC`;
  ```
  - Observed `npm run verify` output:
    ```text
    [BASELINE-FAIL] IDOR: user bob accessed alice secret #1 (HTTP 200)
    [BASELINE-FAIL] SQLi in search returned 4 records
    ```
  ![Finding F-06 Evidence: Signed in as bob (user) executing SQL injection ') OR 1=1 -- in vault search and retrieving alice's restricted secrets at 7:34 PM 12/11/2026](S.A.6.png)
- **Remediation:** Enforce `WHERE id = ? AND owner_id = ?` on secret and file operations and use parameterised `?` bindings for search queries. Also note `multer@1.4.5-lts.2` deprecation warning (`A06:2021`); upgrade to `multer@2.x` and maintain the CycloneDX SBOM (`npm sbom --sbom-format=cyclonedx`).

---

## 3.3 Post-Remediation Verification Summary (`hardened` Mode)

Re-running `npm run verify` against `APP_SECURITY_MODE=hardened` confirmed all six findings were remediated:

```text
=== Running Security Probes (HARDENED) ===
[HARDENED-PASS] GET /api/admin/audit-logs returned 401 without authentication
[HARDENED-PASS] CSP, HSTS, X-Frame-Options: DENY, nosniff present; X-Powered-By removed
[HARDENED-PASS] Session cookie sets HttpOnly, SameSite=Strict, Secure
[HARDENED-PASS] IDOR blocked: user bob received HTTP 404 for alice secret #1
[HARDENED-PASS] Parameterized query neutralized SQLi payload
[HARDENED-PASS] Hardened mode uses textContent rendering + strict CSP script-src self
[HARDENED-PASS] Logged-out JWT rejected (HTTP 401)
[HARDENED-PASS] Brute-force login rate limit enforced (HTTP 429)
[TLS-CHECK] Handshake succeeded: protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384

All baseline-vs-hardened verification checks passed.
```

![Post-Remediation Verification: Terminal running npm run verify at 7:35:38 PM 12/11/2026 showing all baseline findings and hardened passes](checked%20passed.png)

---

## 3.4 AI Use Declaration

In accordance with CMP-X306 assessment guidance, generative AI tooling was used to assist with scaffolding the CloudVault testbed, drafting report structures, and generating the automated verification script (`scripts/verify-security.mjs`). All findings, code paths, CVSS v3.1 vectors, and baseline/hardened test results were independently executed and verified against the local CloudVault instance.

---

## References (IEEE)

[1] OWASP Foundation, "OWASP Top 10:2021," 2021. [Online]. Available: https://owasp.org/Top10/  
[2] FIRST, "Common Vulnerability Scoring System v3.1 Calculator," 2019. [Online]. Available: https://www.first.org/cvss/calculator/3.1  
[3] PortSwigger, "Web Security Academy – Cross-Site Scripting, SQL Injection, and Access Control," [Online]. Available: https://portswigger.net/web-security
