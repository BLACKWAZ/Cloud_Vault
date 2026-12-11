# 1. Scoping Document — CloudVault Web Application

**Module:** CMP-X306 Secure Software Development (Level 6)  
**Assessment:** Resit Coursework — Group Artefact 1 (15 marks)  
**Target System:** CloudVault (Local Isolated Development & Containerised Environment)  
**Date:** 11 December 2026  

### Team Roster & Role Allocation

| Member Name | Student ID | Assigned Role | Primary Responsibilities |
| :--- | :--- | :--- | :--- |
| **Anil Kumar Chauhan** | `A00033291` | Project Lead & Application Architect | Backend Express/SQLite API design, authentication/RBAC, team coordination |
| **Suraj Giri** | `A00030810` | Security Assessment & Pentest Lead | Auth/session, API, XSS/SQLi testing, evidence capture, CVSS v3.1 scoring |
| **Anuj Baral** | `A00038866` | Threat Modelling & Risk Lead | STRIDE analysis, attack surface, Risk Matrix, Risk Register |
| **Laxman Kathayat** | `A00024312` | DevSecOps & Environment Lead | Docker Compose isolation, local TLS/OpenSSL setup, `verify-security.mjs` |
| **Emmanuel Frank** | `[Insert Student ID]` | Frontend & Input Security Lead | Web UI, DOM XSS analysis/remediation, HTTP security headers & CSP |
| **Anush Paudel** | `[Insert Student ID]` | Supply Chain (SBOM) & QA Lead | `npm sbom`/`npm audit` review, scoping documentation, IEEE referencing |

---

## 1.1 Application Overview

**CloudVault** is a custom-built, containerised secret-note and file-sharing web application developed in Node.js (Express) with an embedded SQLite (`node:sqlite`) backend and a vanilla HTML/CSS/JavaScript frontend. It is designed to model a multi-user cloud credential and sensitive-document storage service operating inside an isolated local environment (`localhost` / Docker bridge network `cloudvault-isolated`).

Core application capabilities include:
- **User Registration & Authentication:** Account creation (`/api/auth/register`), credential login (`/api/auth/login`), session logout (`/api/auth/logout`), and profile verification (`/api/auth/me`) using `bcryptjs` password hashing and JSON Web Tokens (JWT) delivered both in JSON responses and the `cv_session` cookie.
- **Secrets Vault:** Creating, searching, viewing, sharing via link (`/api/secrets/:id/share`, `/api/secrets/shared/:token`), and deleting classified secret notes (`Internal`, `Confidential`, `Restricted`).
- **File Vault:** Uploading (`/api/files/upload`), listing (`/api/files`), downloading (`/api/files/:id/download`), and deleting (`/api/files/:id`) files stored locally under `data/uploads/`.
- **System Diagnostics & Audit Trail:** Audit event recording (`audit_logs` table) exposed via `/api/admin/audit-logs`, user listing via `/api/admin/users`, and runtime status via `/api/system/system-info`.

The application intentionally supports two runtime configurations via `APP_SECURITY_MODE`: `baseline` (initial build containing realistic security defects for assessment) and `hardened` (remediated build used to validate patches).

---

## 1.2 Initial Observations on Application Architecture

CloudVault follows a three-tier monolithic architecture running inside a single Node.js (`v26.14.0` local / `node:24-alpine` Docker image) process:

1. **Presentation Layer (`public/`):** Static assets (`index.html`, `styles.css`, `app.js`) served directly by Express with no external CDN scripts or stylesheets.
2. **Application & API Layer (`src/`):** Express `4.21.2` HTTP/HTTPS server exposing REST endpoints under `/api/auth`, `/api/secrets`, `/api/files`, `/api/admin`, and `/api/system`, listening simultaneously on HTTP port `3000` and HTTPS port `3443` using a local RSA 2048-bit self-signed X.509 certificate (`certs/server.crt`, `certs/server.key`).
3. **Data & Storage Layer (`src/db.js`, `data/`):** SQLite database (`data/cloudvault.db`) using WAL journaling and foreign-key constraints across five tables (`users`, `secrets`, `files`, `audit_logs`, `revoked_tokens`), alongside local disk storage for uploaded files (`data/uploads/`).

### Initial Architectural & Reconnaissance Observations
- **Dual Transport Exposure:** In `baseline` mode, plain HTTP (`:3000`) operates alongside HTTPS (`:3443`) without automatic redirection or HTTP Strict Transport Security (HSTS).
- **Attack Surface Concentration:** Sensitive business logic (SQL search queries, file downloads, admin endpoints, and JWT validation) is concentrated in Express route handlers and middleware (`src/routes/`, `src/middleware/`).
- **Supply Chain Footprint:** The application installs 104 npm packages (`package.json`: `express`, `bcryptjs`, `cookie-parser`, `helmet`, `jsonwebtoken`, `multer`). Early `npm install` output flagged `multer@1.4.5-lts.2` as deprecated in favour of `2.x` due to upstream vulnerabilities in the 1.x branch, underscoring the need for Software Bill of Materials (SBOM) and Software Composition Analysis (SCA) tracking [1].

---

## 1.3 Scope, Boundaries, and Rules of Engagement

| Item | In-Scope | Out-of-Scope |
| :--- | :--- | :--- |
| **Targets** | Local CloudVault instance (`http://localhost:3000`, `https://localhost:3443`) and Docker service `cloudvault-app` | University networks, external domains, production cloud infrastructure, host OS services |
| **Test Accounts** | Seeded lab accounts (`alice`, `bob`, `admin`) and test registrations | Real personal credentials or external emails |
| **Methods** | Source review (SAST), manual HTTP/TLS probing (`curl`, `openssl`, browser DevTools), automated verification (`scripts/verify-security.mjs`), SBOM/SCA (`npm sbom`, `npm audit`) | Denial-of-Service flooding, testing against non-lab targets, automated scanning outside isolated localhost/Docker |

All testing is strictly confined to an isolated local environment in compliance with the CMP-X306 ethical research rules.

---

## 1.4 Planned Assessment Approach and Methodology

The security assessment combines **OWASP Web Security Testing Guide (WSTG)** [2] procedures with **STRIDE** threat modelling [3] and **CVSS v3.1** severity scoring [4]:

1. **Phase 1 — Reconnaissance & Environment Verification:** Confirm local/Docker deployment, enumerate endpoints and headers, and generate a CycloneDX SBOM (`npm sbom --sbom-format=cyclonedx`).
2. **Phase 2 — Threat Modelling:** Decompose trust boundaries, apply STRIDE across key assets, and prioritise risks using a Risk Matrix and Risk Register.
3. **Phase 3 — Lightweight Security Assessment (`baseline` mode):** Execute targeted manual and scripted probes across Authentication & Session Management, Unauthenticated API Access, Input Validation (XSS/SQLi), HTTP Security Headers, SSL/TLS configuration, and OWASP Top 10 [5] access control/upload flaws.
4. **Phase 4 — Remediation Verification (`hardened` mode):** Re-test each finding after switching `APP_SECURITY_MODE=hardened` to confirm patch effectiveness.

---

## 1.5 Evidence of Local Deployment & Initial Reconnaissance

### Figure 1.1 — Local Server Startup (`npm start`)
```text
npm notice run node src/server.js
[CloudVault] Mode=baseline | HTTP listening on http://localhost:3000
[CloudVault] Mode=baseline | HTTPS listening on https://localhost:3443
```
![Figure 1.1: VS Code terminal showing CloudVault starting in baseline mode on HTTP port 3000 and HTTPS port 3443](fig.1.png)

### Figure 1.2 — Local Web Interface & Authenticated Dashboard
![Figure 1.2: Browser showing CloudVault at http://localhost:3000 in Baseline mode signed in as alice](fig1.2.png)

### Figure 1.3 — HTTPS Local Instance (`https://localhost:3443`)
![Figure 1.3: Browser showing CloudVault over HTTPS at https://localhost:3443 with self-signed TLS indicator and system timestamp 7:23 PM 12/11/2026](fig1.3.png)

---

## References (IEEE)

[1] OWASP Foundation, "OWASP Top 10:2021 – A06 Vulnerable and Outdated Components," 2021. [Online]. Available: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/  
[2] OWASP Foundation, "OWASP Web Security Testing Guide (WSTG) v4.2," [Online]. Available: https://owasp.org/www-project-web-security-testing-guide/  
[3] Microsoft, "Microsoft Security Development Lifecycle – Threat Modeling," [Online]. Available: https://www.microsoft.com/en-us/securityengineering/sdl/threatmodeling  
[4] FIRST, "Common Vulnerability Scoring System (CVSS) v3.1 Specification," 2019. [Online]. Available: https://www.first.org/cvss/v3.1/specification-document  
[5] OWASP Foundation, "OWASP Top 10:2021," 2021. [Online]. Available: https://owasp.org/Top10/
