const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const config = require('../config');
const { db } = require('../db');

const failedAttempts = new Map();
const MAX_ATTEMPTS = 5;
const WINDOW_MS = 60 * 1000;

function extractToken(req) {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  if (req.cookies && req.cookies.cv_session) {
    return req.cookies.cv_session;
  }
  return null;
}

function signSessionToken(user) {
  const jti = crypto.randomUUID();
  return jwt.sign(
    {
      sub: user.id,
      username: user.username,
      role: user.role,
      jti,
    },
    config.jwtSecret,
    {
      algorithm: 'HS256',
      expiresIn: config.tokenTtl,
    }
  );
}

function setSessionCookie(req, res, token) {
  const cookieOptions = config.isHardened
    ? {
        httpOnly: true,
        sameSite: 'strict',
        secure: Boolean(req.secure || req.headers['x-forwarded-proto'] === 'https'),
        maxAge: config.cookieMaxAgeMs,
        path: '/',
      }
    : {
        // Intentional baseline weakness: cookie is readable via JS (XSS) and lacks Secure/Strict
        httpOnly: false,
        sameSite: 'lax',
        secure: false,
        maxAge: config.cookieMaxAgeMs,
        path: '/',
      };

  res.cookie('cv_session', token, cookieOptions);
}

function clearSessionCookie(res) {
  res.clearCookie('cv_session', { path: '/' });
}

function requireAuth(req, res, next) {
  const token = extractToken(req);
  if (!token) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  try {
    const verifyOptions = config.isHardened ? { algorithms: ['HS256'] } : {};
    const payload = jwt.verify(token, config.jwtSecret, verifyOptions);

    if (config.isHardened && payload.jti) {
      const revoked = db
        .prepare('SELECT jti FROM revoked_tokens WHERE jti = ?')
        .get(payload.jti);
      if (revoked) {
        return res.status(401).json({ error: 'Session has been revoked' });
      }
    }

    const user = db
      .prepare('SELECT id, username, email, role FROM users WHERE id = ?')
      .get(payload.sub);
    if (!user) {
      return res.status(401).json({ error: 'User no longer exists' });
    }

    req.user = user;
    req.tokenPayload = payload;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired session token' });
  }
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.user || req.user.role !== role) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }
    next();
  };
}

function loginRateLimiter(req, res, next) {
  if (!config.isHardened) {
    return next();
  }

  const key = `${req.ip}:${String(req.body?.username || '').toLowerCase()}`;
  const now = Date.now();
  const record = failedAttempts.get(key);

  if (record && now < record.resetAt) {
    if (record.count >= MAX_ATTEMPTS) {
      const retryAfterSec = Math.ceil((record.resetAt - now) / 1000);
      res.set('Retry-After', String(retryAfterSec));
      return res.status(429).json({
        error: `Too many failed login attempts. Try again in ${retryAfterSec}s.`,
      });
    }
  } else if (record && now >= record.resetAt) {
    failedAttempts.delete(key);
  }

  req.rateLimitKey = key;
  next();
}

function recordLoginFailure(key) {
  if (!config.isHardened || !key) return;
  const now = Date.now();
  const current = failedAttempts.get(key);
  if (!current || now >= current.resetAt) {
    failedAttempts.set(key, { count: 1, resetAt: now + WINDOW_MS });
  } else {
    current.count += 1;
  }
}

function clearLoginFailures(key) {
  if (key) {
    failedAttempts.delete(key);
  }
}

module.exports = {
  extractToken,
  signSessionToken,
  setSessionCookie,
  clearSessionCookie,
  requireAuth,
  requireRole,
  loginRateLimiter,
  recordLoginFailure,
  clearLoginFailures,
};
