# CloudVault — CMP-X306 Secure Software Development Lab

**CloudVault** is a containerised Node.js + Express + SQLite secret and file-sharing web application built for the **CMP-X306 Secure Software Development** resit coursework.

It supports two runtime modes via `APP_SECURITY_MODE`:
- **`baseline`** (default): Includes realistic, documented weaknesses across authentication/session handling, broken access control, XSS/SQLi input handling, security headers, and file uploads so you can conduct an evidence-based security assessment, score findings with CVSS v3.1, and verify fixes.
- **`hardened`**: Enables remediated security controls (strict Helmet/CSP/HSTS headers, `HttpOnly`/`SameSite=Strict`/`Secure` cookies, JWT revocation on logout, login rate limiting, parameterized SQL, ownership/RBAC enforcement, strict upload allowlists, safe DOM rendering, and HTTP-to-HTTPS redirection).

---

## Project Structure

- `src/server.js` — HTTP (`3000`) and HTTPS (`3443`) server entrypoint with automatic local TLS certificate check/generation
- `src/app.js` — Express configuration, security headers, CORS, and error handling
- `src/config.js` — Environment and `APP_SECURITY_MODE` (`baseline` | `hardened`) configuration
- `src/db.js` — Built-in `node:sqlite` database schema and seeded lab accounts/records
- `src/middleware/auth.js` — JWT session handling, cookie flags, RBAC, and login rate limiting
- `src/middleware/upload.js` — Multer upload configuration
- `src/routes/` — `auth.js`, `secrets.js`, `files.js`, `admin.js`
- `public/` — Frontend web UI (`index.html`, `styles.css`, `app.js`)
- `scripts/generate-certs.ps1` / `scripts/generate-certs.sh` — Local self-signed SAN TLS certificate generator
- `scripts/verify-security.mjs` — Automated verification suite comparing `baseline` vs `hardened` behaviour
- `Dockerfile` & `docker-compose.yml` — Isolated container deployment

---

## Quick Start (Local Node.js)

1. Install dependencies:
   ```powershell
   npm install
   ```
2. Generate local TLS certificates (`certs/server.crt` and `certs/server.key`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/generate-certs.ps1
   ```
3. Run in **baseline** mode (for initial scoping & assessment):
   ```powershell
   npm start
   ```
4. Run in **hardened** mode (for remediation verification):
   ```powershell
   npm run start:hardened
   ```
5. Open `http://localhost:3000` or `https://localhost:3443`.

---

## Quick Start (Docker Compose)

Run in baseline mode:
```powershell
docker compose up --build
```

Run in hardened mode:
```powershell
$env:APP_SECURITY_MODE = "hardened"
docker compose up --build
```

---

## Seeded Local Lab Accounts

| Username | Password | Role |
| :--- | :--- | :--- |
| `alice` | `AlicePass123!` | `user` |
| `bob` | `BobPass123!` | `user` |
| `admin` | `Admin@CloudVault2026!` | `admin` |

---

## Automated Verification & SBOM

Run the baseline-vs-hardened security probe suite:
```powershell
npm run verify
```

Generate a CycloneDX Software Bill of Materials (SBOM) and check dependency vulnerabilities:
```powershell
npm sbom --sbom-format=cyclonedx > sbom.cdx.json
npm audit
```

---

## Intentional Baseline Weaknesses Mapped to Brief

| Assessment Area | Baseline Behaviour | Hardened Remediation |
| :--- | :--- | :--- |
| **Authentication & Session** | Weak default JWT secret, `HttpOnly=false`, `Secure=false`, no login rate limit, no logout revocation, weak password/role mass assignment on register | CSPRNG JWT secret, `HttpOnly; SameSite=Strict; Secure` cookie, 15m TTL, JTI revocation on logout, 5-attempt rate limit, strong password policy, forced `role='user'` |
| **Unauthenticated / Broken Access** | `GET /api/admin/audit-logs` unauthenticated; `GET /api/admin/users` lacks admin check; `GET/DELETE /api/secrets/:id` and `GET /api/files/:id/download` lack ownership checks (IDOR) | `requireAuth` + `requireRole('admin')` on admin routes; strict `owner_id = req.user.id` enforcement on secrets and files |
| **Input Validation (XSS / SQLi)** | Reflected/DOM XSS in search banner, Stored XSS in secret cards (`innerHTML`), SQL injection in `/api/secrets?q=`, unrestricted inline file uploads | Safe `textContent` DOM rendering, parameterized SQL queries, upload extension/MIME allowlist + UUID filenames + `Content-Disposition: attachment` |
| **HTTP Security Headers** | Missing CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`; `X-Powered-By` exposed; wildcard CORS | Helmet with strict CSP, HSTS, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, `X-Powered-By` disabled |
| **SSL/TLS & Transport** | HTTP allowed alongside HTTPS without redirect or HSTS | TLS 1.2/1.3 cipher restriction, HSTS, automatic `301` HTTP-to-HTTPS redirect |
