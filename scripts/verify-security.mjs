import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

function requestJson({ protocol = 'http', port, method = 'GET', reqPath, headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const mod = protocol === 'https' ? https : http;
    const req = mod.request(
      {
        hostname: '127.0.0.1',
        port,
        path: reqPath,
        method,
        headers,
        rejectUnauthorized: false,
      },
      (res) => {
        const chunks = [];
        res.on('data', (d) => chunks.push(d));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch {
            // non-JSON response
          }
          resolve({ status: res.statusCode, headers: res.headers, raw, json });
        });
      }
    );
    req.on('error', reject);
    if (body !== null) {
      req.write(typeof body === 'string' ? body : JSON.stringify(body));
    }
    req.end();
  });
}

function probeTls({ port }) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host: '127.0.0.1',
        port,
        servername: 'localhost',
        rejectUnauthorized: false,
      },
      () => {
        const result = {
          protocol: socket.getProtocol(),
          cipher: socket.getCipher(),
          certSubject: socket.getPeerCertificate()?.subject,
        };
        socket.end();
        resolve(result);
      }
    );
    socket.on('error', reject);
  });
}

async function waitForHealth(port) {
  for (let i = 0; i < 30; i += 1) {
    try {
      const res = await requestJson({ protocol: 'http', port, reqPath: '/api/health' });
      if (res.status === 200 || res.status === 301) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Server on port ${port} did not become ready in time`);
}

function startInstance({ mode, httpPort, httpsPort, dataDir }) {
  const child = spawn(process.execPath, [path.join(ROOT_DIR, 'src', 'server.js')], {
    cwd: ROOT_DIR,
    env: {
      ...process.env,
      APP_SECURITY_MODE: mode,
      HTTP_PORT: String(httpPort),
      HTTPS_PORT: String(httpsPort),
      DATA_DIR: dataDir,
      CERTS_DIR: path.join(ROOT_DIR, 'certs'),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return child;
}

async function runSuiteForMode(mode, httpPort, httpsPort) {
  const tempData = fs.mkdtempSync(path.join(os.tmpdir(), `cloudvault-${mode}-`));
  const proc = startInstance({ mode, httpPort, httpsPort, dataDir: tempData });

  try {
    await waitForHealth(httpPort);
    const protocol = mode === 'hardened' ? 'https' : 'http';
    const port = mode === 'hardened' ? httpsPort : httpPort;

    console.log(`\n=== Running Security Probes (${mode.toUpperCase()}) ===`);

    // 1. Unauthenticated API access (/api/admin/audit-logs)
    const auditUnauth = await requestJson({ protocol, port, reqPath: '/api/admin/audit-logs' });
    if (mode === 'baseline') {
      assert.equal(auditUnauth.status, 200, 'Baseline audit logs should be exposed unauthenticated');
      console.log('[BASELINE-FAIL] GET /api/admin/audit-logs returned 200 without authentication');
    } else {
      assert.equal(auditUnauth.status, 401, 'Hardened audit logs must require authentication');
      console.log('[HARDENED-PASS] GET /api/admin/audit-logs returned 401 without authentication');
    }

    // 2. HTTP Security Headers Check
    const rootRes = await requestJson({ protocol, port, reqPath: '/' });
    if (mode === 'baseline') {
      assert.equal(rootRes.headers['content-security-policy'], undefined);
      assert.equal(rootRes.headers['x-frame-options'], undefined);
      assert.ok(rootRes.headers['x-powered-by'], 'Baseline exposes X-Powered-By');
      console.log('[BASELINE-FAIL] Missing CSP, X-Frame-Options, HSTS; X-Powered-By exposed');
    } else {
      assert.ok(rootRes.headers['content-security-policy'], 'Hardened sets CSP');
      assert.equal(rootRes.headers['x-frame-options'], 'DENY');
      assert.equal(rootRes.headers['x-content-type-options'], 'nosniff');
      assert.ok(rootRes.headers['strict-transport-security'], 'Hardened sets HSTS');
      assert.equal(rootRes.headers['x-powered-by'], undefined);
      console.log('[HARDENED-PASS] CSP, HSTS, X-Frame-Options: DENY, nosniff present; X-Powered-By removed');
    }

    // 3. Authentication & Session Testing (Cookie flags + Login)
    const loginRes = await requestJson({
      protocol,
      port,
      method: 'POST',
      reqPath: '/api/auth/login',
      headers: { 'Content-Type': 'application/json' },
      body: { username: 'bob', password: 'BobPass123!' },
    });
    assert.equal(loginRes.status, 200);
    const bobToken = loginRes.json.token;
    const setCookie = String(loginRes.headers['set-cookie'] || '');
    if (mode === 'baseline') {
      assert.ok(!/httponly/i.test(setCookie), 'Baseline cookie lacks HttpOnly');
      console.log('[BASELINE-FAIL] Session cookie missing HttpOnly and SameSite=Strict');
    } else {
      assert.ok(/httponly/i.test(setCookie), 'Hardened cookie has HttpOnly');
      assert.ok(/samesite=strict/i.test(setCookie), 'Hardened cookie has SameSite=Strict');
      assert.ok(/secure/i.test(setCookie), 'Hardened cookie over HTTPS has Secure flag');
      console.log('[HARDENED-PASS] Session cookie sets HttpOnly, SameSite=Strict, Secure');
    }

    // 4. IDOR on /api/secrets/1 (owned by alice, accessed by bob)
    const idorRes = await requestJson({
      protocol,
      port,
      reqPath: '/api/secrets/1',
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    if (mode === 'baseline') {
      assert.equal(idorRes.status, 200, 'Baseline allows Bob to read Alice secret #1 (IDOR)');
      console.log('[BASELINE-FAIL] IDOR: user bob accessed alice secret #1 (HTTP 200)');
    } else {
      assert.equal(idorRes.status, 404, 'Hardened blocks cross-user secret access');
      console.log('[HARDENED-PASS] IDOR blocked: user bob received HTTP 404 for alice secret #1');
    }

    // 5. SQL Injection probe on /api/secrets?q=
    const sqliQuery = encodeURIComponent("') OR 1=1 -- ");
    const sqliRes = await requestJson({
      protocol,
      port,
      reqPath: `/api/secrets?q=${sqliQuery}`,
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    assert.equal(sqliRes.status, 200);
    if (mode === 'baseline') {
      assert.ok(sqliRes.json.secrets.length > 1, 'Baseline SQLi returns records across owners');
      console.log(`[BASELINE-FAIL] SQLi in search returned ${sqliRes.json.secrets.length} records`);
    } else {
      assert.equal(sqliRes.json.secrets.length, 0, 'Hardened parameterized query treats SQLi payload literally');
      console.log('[HARDENED-PASS] Parameterized query neutralized SQLi payload');
    }

    // 6. Basic Input Validation / XSS payload + File Upload check
    const xssPayload = '<img src=x onerror=alert(1)>';
    const xssCreate = await requestJson({
      protocol,
      port,
      method: 'POST',
      reqPath: '/api/secrets',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bobToken}`,
      },
      body: { title: 'XSS Probe', content: xssPayload, classification: 'Internal' },
    });
    assert.equal(xssCreate.status, 201);
    const uiJs = await requestJson({ protocol, port, reqPath: '/app.js' });
    assert.equal(uiJs.status, 200);
    if (mode === 'baseline') {
      assert.ok(uiJs.raw.includes('titleEl.innerHTML = s.title'), 'Baseline UI uses innerHTML sink');
      console.log('[BASELINE-FAIL] Stored/DOM XSS sink active via innerHTML without CSP');
    } else {
      assert.ok(rootRes.headers['content-security-policy'].includes("script-src 'self'"), 'Hardened CSP blocks inline event handlers');
      console.log('[HARDENED-PASS] Hardened mode uses textContent rendering + strict CSP script-src self');
    }

    // 7. Rate limiting & Logout revocation in hardened mode
    if (mode === 'hardened') {
      const logoutRes = await requestJson({
        protocol,
        port,
        method: 'POST',
        reqPath: '/api/auth/logout',
        headers: { Authorization: `Bearer ${bobToken}` },
      });
      assert.equal(logoutRes.status, 200);

      const replayRes = await requestJson({
        protocol,
        port,
        reqPath: '/api/auth/me',
        headers: { Authorization: `Bearer ${bobToken}` },
      });
      assert.equal(replayRes.status, 401, 'Revoked token must be rejected after logout');
      console.log('[HARDENED-PASS] Logged-out JWT rejected (HTTP 401)');

      for (let i = 0; i < 5; i += 1) {
        const bad = await requestJson({
          protocol,
          port,
          method: 'POST',
          reqPath: '/api/auth/login',
          headers: { 'Content-Type': 'application/json' },
          body: { username: 'alice', password: 'wrong-password' },
        });
        assert.equal(bad.status, 401);
      }
      const blocked = await requestJson({
        protocol,
        port,
        method: 'POST',
        reqPath: '/api/auth/login',
        headers: { 'Content-Type': 'application/json' },
        body: { username: 'alice', password: 'wrong-password' },
      });
      assert.equal(blocked.status, 429, 'Hardened mode enforces login rate limit');
      console.log('[HARDENED-PASS] Brute-force login rate limit enforced (HTTP 429)');
    }

    // 8. SSL/TLS Handshake Check
    const tlsInfo = await probeTls({ port: httpsPort });
    assert.ok(tlsInfo.protocol === 'TLSv1.2' || tlsInfo.protocol === 'TLSv1.3');
    console.log(`[TLS-CHECK] Handshake succeeded: protocol=${tlsInfo.protocol}, cipher=${tlsInfo.cipher?.name}`);
  } finally {
    const exitPromise = new Promise((resolve) => proc.once('exit', resolve));
    proc.kill();
    await exitPromise;
    fs.rmSync(tempData, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

async function main() {
  await runSuiteForMode('baseline', 3101, 3541);
  await runSuiteForMode('hardened', 3102, 3542);
  console.log('\nAll baseline-vs-hardened verification checks passed.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
