const express = require('express');
const config = require('../config');
const { db } = require('../db');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

// Intentional baseline weakness: unauthenticated access to sensitive audit logs
if (config.isHardened) {
  router.get('/audit-logs', requireAuth, requireRole('admin'), (req, res) => {
    const logs = db
      .prepare('SELECT id, user_id, username, action, resource, ip_address, details, created_at FROM audit_logs ORDER BY id DESC LIMIT 100')
      .all();
    res.json({ logs });
  });
} else {
  router.get('/audit-logs', (_req, res) => {
    const logs = db
      .prepare('SELECT id, user_id, username, action, resource, ip_address, details, created_at FROM audit_logs ORDER BY id DESC LIMIT 100')
      .all();
    res.json({ logs });
  });
}

// Intentional baseline weakness: missing admin role check (horizontal/vertical privilege escalation)
if (config.isHardened) {
  router.get('/users', requireAuth, requireRole('admin'), (_req, res) => {
    const users = db
      .prepare('SELECT id, username, email, role, created_at FROM users ORDER BY id ASC')
      .all();
    res.json({ users });
  });
} else {
  router.get('/users', requireAuth, (_req, res) => {
    const users = db
      .prepare('SELECT id, username, email, role, created_at FROM users ORDER BY id ASC')
      .all();
    res.json({ users });
  });
}

router.get('/system-info', (_req, res) => {
  if (config.isHardened) {
    return res.json({
      status: 'ok',
      app: 'CloudVault',
      securityMode: config.mode,
    });
  }

  // Intentional baseline weakness: leaks internal server & filesystem paths
  res.json({
    status: 'ok',
    app: 'CloudVault',
    securityMode: config.mode,
    nodeVersion: process.version,
    platform: process.platform,
    dataDir: config.dataDir,
    dbPath: config.dbPath,
    uptimeSeconds: Math.round(process.uptime()),
  });
});

module.exports = router;
