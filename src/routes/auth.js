const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const config = require('../config');
const { db, logAudit } = require('../db');
const {
  signSessionToken,
  setSessionCookie,
  clearSessionCookie,
  requireAuth,
  loginRateLimiter,
  recordLoginFailure,
  clearLoginFailures,
} = require('../middleware/auth');

const router = express.Router();

function isStrongPassword(pw) {
  return (
    typeof pw === 'string' &&
    pw.length >= 10 &&
    /[A-Z]/.test(pw) &&
    /[a-z]/.test(pw) &&
    /[0-9]/.test(pw) &&
    /[^A-Za-z0-9]/.test(pw)
  );
}

router.post('/register', (req, res) => {
  const { username, email, password, role } = req.body || {};

  if (!username || !email || !password) {
    return res.status(400).json({ error: 'Username, email, and password are required' });
  }

  const cleanUsername = String(username).trim();
  const cleanEmail = String(email).trim().toLowerCase();

  if (config.isHardened) {
    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(cleanUsername)) {
      return res.status(400).json({ error: 'Username must be 3-32 alphanumeric/._- characters' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return res.status(400).json({ error: 'Valid email address is required' });
    }
    if (!isStrongPassword(password)) {
      return res.status(400).json({
        error: 'Password must be >= 10 chars and include upper, lower, number, and symbol',
      });
    }
  } else if (String(password).length < 3) {
    return res.status(400).json({ error: 'Password must be at least 3 characters' });
  }

  const existing = db
    .prepare('SELECT id FROM users WHERE username = ? OR email = ?')
    .get(cleanUsername, cleanEmail);
  if (existing) {
    return res.status(409).json({ error: 'Username or email already registered' });
  }

  // Intentional baseline weakness: mass assignment allows client to request role='admin'
  const assignedRole = !config.isHardened && role === 'admin' ? 'admin' : 'user';
  const passwordHash = bcrypt.hashSync(String(password), 10);

  const result = db
    .prepare('INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)')
    .run(cleanUsername, cleanEmail, passwordHash, assignedRole);

  const user = db
    .prepare('SELECT id, username, email, role, created_at FROM users WHERE id = ?')
    .get(result.lastInsertRowid);

  logAudit({
    userId: user.id,
    username: user.username,
    action: 'USER_REGISTER',
    resource: '/api/auth/register',
    ipAddress: req.ip,
    details: `Registered account with role=${user.role}`,
  });

  const token = signSessionToken(user);
  setSessionCookie(req, res, token);

  res.status(201).json({ user, token });
});

router.post('/login', loginRateLimiter, (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required' });
  }

  const user = db
    .prepare('SELECT id, username, email, password_hash, role FROM users WHERE username = ?')
    .get(String(username).trim());

  const valid = user && bcrypt.compareSync(String(password), user.password_hash);
  if (!valid) {
    recordLoginFailure(req.rateLimitKey);
    logAudit({
      userId: user ? user.id : null,
      username: String(username).trim(),
      action: 'LOGIN_FAILED',
      resource: '/api/auth/login',
      ipAddress: req.ip,
      details: 'Invalid username or password',
    });
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  clearLoginFailures(req.rateLimitKey);

  const safeUser = {
    id: user.id,
    username: user.username,
    email: user.email,
    role: user.role,
  };

  const token = signSessionToken(safeUser);
  setSessionCookie(req, res, token);

  logAudit({
    userId: user.id,
    username: user.username,
    action: 'LOGIN_SUCCESS',
    resource: '/api/auth/login',
    ipAddress: req.ip,
    details: `Authenticated in ${config.mode} mode`,
  });

  res.json({ user: safeUser, token });
});

router.post('/logout', requireAuth, (req, res) => {
  if (config.isHardened && req.tokenPayload?.jti) {
    const exp = req.tokenPayload.exp || Math.floor(Date.now() / 1000) + 900;
    db.prepare('INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)').run(
      req.tokenPayload.jti,
      exp
    );
  }

  clearSessionCookie(res);

  logAudit({
    userId: req.user.id,
    username: req.user.username,
    action: 'LOGOUT',
    resource: '/api/auth/logout',
    ipAddress: req.ip,
    details: 'User logged out',
  });

  res.json({ message: 'Logged out' });
});

router.get('/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

module.exports = router;
