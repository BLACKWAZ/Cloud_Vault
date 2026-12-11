const crypto = require('crypto');
const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
const DEFAULT_WEAK_SECRET = 'cloudvault-dev-secret-2026';

function getConfig() {
  const mode = (process.env.APP_SECURITY_MODE || 'baseline').toLowerCase() === 'hardened'
    ? 'hardened'
    : 'baseline';
  const isHardened = mode === 'hardened';

  const envSecret = process.env.JWT_SECRET;
  const jwtSecret = isHardened
    ? (!envSecret || envSecret === DEFAULT_WEAK_SECRET
        ? crypto.randomBytes(32).toString('hex')
        : envSecret)
    : (envSecret || DEFAULT_WEAK_SECRET);

  const dataDir = path.resolve(ROOT_DIR, process.env.DATA_DIR || 'data');
  const uploadDir = path.join(dataDir, 'uploads');
  const certsDir = path.resolve(ROOT_DIR, process.env.CERTS_DIR || 'certs');

  return {
    rootDir: ROOT_DIR,
    mode,
    isHardened,
    host: process.env.HOST || '0.0.0.0',
    httpPort: Number(process.env.HTTP_PORT || 3000),
    httpsPort: Number(process.env.HTTPS_PORT || 3443),
    dataDir,
    uploadDir,
    certsDir,
    dbPath: path.join(dataDir, 'cloudvault.db'),
    jwtSecret,
    tokenTtl: isHardened ? '15m' : '7d',
    cookieMaxAgeMs: isHardened ? 15 * 60 * 1000 : 7 * 24 * 60 * 60 * 1000,
    maxUploadBytes: isHardened ? 5 * 1024 * 1024 : 25 * 1024 * 1024,
  };
}

module.exports = getConfig();
