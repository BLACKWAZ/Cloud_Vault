const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const { execFileSync } = require('child_process');
const config = require('./config');
const { createApp } = require('./app');

function findOpenSslBinary() {
  const candidates = [
    'openssl',
    'C:\\Program Files\\Git\\mingw64\\bin\\openssl.exe',
    'C:\\Program Files\\Git\\usr\\bin\\openssl.exe',
  ];
  for (const bin of candidates) {
    try {
      execFileSync(bin, ['version'], { stdio: 'ignore' });
      return bin;
    } catch {
      // try next candidate
    }
  }
  return null;
}

function ensureTlsCerts() {
  const keyPath = path.join(config.certsDir, 'server.key');
  const certPath = path.join(config.certsDir, 'server.crt');

  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    return { keyPath, certPath };
  }

  fs.mkdirSync(config.certsDir, { recursive: true });
  const openssl = findOpenSslBinary();
  if (!openssl) {
    console.warn('[TLS] OpenSSL not found and certs missing; starting HTTP only.');
    return null;
  }

  const opensslCfg = path.join(config.certsDir, 'openssl-san.cnf');
  fs.writeFileSync(
    opensslCfg,
    [
      '[req]',
      'default_bits = 2048',
      'prompt = no',
      'default_md = sha256',
      'x509_extensions = v3_req',
      'distinguished_name = dn',
      '[dn]',
      'C = GB',
      'O = CloudVault Local Dev',
      'CN = localhost',
      '[v3_req]',
      'subjectAltName = @alt_names',
      '[alt_names]',
      'DNS.1 = localhost',
      'IP.1 = 127.0.0.1',
    ].join('\n'),
    'utf8'
  );

  execFileSync(
    openssl,
    [
      'req',
      '-x509',
      '-nodes',
      '-days',
      '365',
      '-newkey',
      'rsa:2048',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-config',
      opensslCfg,
    ],
    { stdio: 'inherit' }
  );

  return { keyPath, certPath };
}

function startServers() {
  const certPaths = ensureTlsCerts();
  const httpsEnabled = Boolean(certPaths);
  const app = createApp({ httpsEnabled });

  const httpServer = http.createServer(app);
  httpServer.listen(config.httpPort, config.host, () => {
    console.log(`[CloudVault] Mode=${config.mode} | HTTP listening on http://localhost:${config.httpPort}`);
  });

  let httpsServer = null;
  if (certPaths) {
    const tlsOptions = {
      key: fs.readFileSync(certPaths.keyPath),
      cert: fs.readFileSync(certPaths.certPath),
    };

    if (config.isHardened) {
      tlsOptions.minVersion = 'TLSv1.2';
      tlsOptions.maxVersion = 'TLSv1.3';
      tlsOptions.ciphers = [
        'TLS_AES_256_GCM_SHA384',
        'TLS_CHACHA20_POLY1305_SHA256',
        'ECDHE-RSA-AES256-GCM-SHA384',
        'ECDHE-RSA-AES128-GCM-SHA256',
      ].join(':');
      tlsOptions.honorCipherOrder = true;
    }

    httpsServer = https.createServer(tlsOptions, app);
    httpsServer.listen(config.httpsPort, config.host, () => {
      console.log(`[CloudVault] Mode=${config.mode} | HTTPS listening on https://localhost:${config.httpsPort}`);
    });
  }

  return { httpServer, httpsServer, app };
}

if (require.main === module) {
  startServers();
}

module.exports = { startServers };
