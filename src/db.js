const fs = require('fs');
const { DatabaseSync } = require('node:sqlite');
const bcrypt = require('bcryptjs');
const config = require('./config');

fs.mkdirSync(config.dataDir, { recursive: true });
fs.mkdirSync(config.uploadDir, { recursive: true });

const db = new DatabaseSync(config.dbPath);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    classification TEXT NOT NULL DEFAULT 'Confidential',
    is_shared INTEGER NOT NULL DEFAULT 0,
    share_token TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL,
    original_name TEXT NOT NULL,
    stored_name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    username TEXT,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    ip_address TEXT,
    details TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
  );
`);

function seedDatabase() {
  const countRow = db.prepare('SELECT COUNT(*) AS cnt FROM users').get();
  if (countRow.cnt > 0) return;

  const insertUser = db.prepare(
    'INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)'
  );
  const adminRes = insertUser.run(
    'admin',
    'admin@cloudvault.local',
    bcrypt.hashSync('Admin@CloudVault2026!', 10),
    'admin'
  );
  const aliceRes = insertUser.run(
    'alice',
    'alice@cloudvault.local',
    bcrypt.hashSync('AlicePass123!', 10),
    'user'
  );
  const bobRes = insertUser.run(
    'bob',
    'bob@cloudvault.local',
    bcrypt.hashSync('BobPass123!', 10),
    'user'
  );

  const insertSecret = db.prepare(
    'INSERT INTO secrets (owner_id, title, content, classification, is_shared, share_token) VALUES (?, ?, ?, ?, ?, ?)'
  );
  insertSecret.run(
    aliceRes.lastInsertRowid,
    'Production AWS Backup Key',
    'AKIAIOSFODNN7EXAMPLE / backup-bucket-eu-west-2',
    'Restricted',
    0,
    null
  );
  insertSecret.run(
    aliceRes.lastInsertRowid,
    'Q4 Incident Response Runbook Link',
    'Internal bridge token: IR-2026-8841 (shared for SOC triage)',
    'Internal',
    1,
    'soc-triage-demo-token'
  );
  insertSecret.run(
    bobRes.lastInsertRowid,
    'Staging DB Connection String',
    'postgres://svc_cloudvault:StgPass#99@10.20.0.15:5432/vault_stg',
    'Confidential',
    0,
    null
  );
  insertSecret.run(
    adminRes.lastInsertRowid,
    'Root KMS Recovery Phrase',
    'vault-kms-recovery-slot-01-alpha-bravo-charlie',
    'Restricted',
    0,
    null
  );

  const insertLog = db.prepare(
    'INSERT INTO audit_logs (user_id, username, action, resource, ip_address, details) VALUES (?, ?, ?, ?, ?, ?)'
  );
  insertLog.run(
    adminRes.lastInsertRowid,
    'admin',
    'SYSTEM_INIT',
    '/api/system',
    '127.0.0.1',
    'Initialised CloudVault database and seeded default vault records'
  );
  insertLog.run(
    aliceRes.lastInsertRowid,
    'alice',
    'SECRET_CREATE',
    '/api/secrets/1',
    '127.0.0.1',
    'Created secret "Production AWS Backup Key"'
  );
}

seedDatabase();

function logAudit({ userId = null, username = 'anonymous', action, resource, ipAddress = 'unknown', details = '' }) {
  db.prepare(
    'INSERT INTO audit_logs (user_id, username, action, resource, ip_address, details) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(userId, username, action, resource, ipAddress, details);
}

module.exports = {
  db,
  logAudit,
};
