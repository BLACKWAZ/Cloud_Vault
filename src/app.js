const path = require('path');
const express = require('express');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const config = require('./config');

const authRoutes = require('./routes/auth');
const secretsRoutes = require('./routes/secrets');
const filesRoutes = require('./routes/files');
const adminRoutes = require('./routes/admin');

function createApp({ httpsEnabled = false } = {}) {
  const app = express();

  if (config.isHardened) {
    app.disable('x-powered-by');

    if (httpsEnabled) {
      app.use((req, res, next) => {
        if (!req.secure && req.headers['x-forwarded-proto'] !== 'https') {
          const hostname = (req.headers.host || 'localhost').split(':')[0];
          return res.redirect(301, `https://${hostname}:${config.httpsPort}${req.originalUrl}`);
        }
        next();
      });
    }

    app.use(
      helmet({
        contentSecurityPolicy: {
          directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'"],
            styleSrc: ["'self'"],
            imgSrc: ["'self'", 'data:'],
            connectSrc: ["'self'"],
            objectSrc: ["'none'"],
            frameAncestors: ["'none'"],
            baseUri: ["'self'"],
            formAction: ["'self'"],
          },
        },
        hsts: {
          maxAge: 31536000,
          includeSubDomains: true,
        },
        frameguard: { action: 'deny' },
        referrerPolicy: { policy: 'no-referrer' },
      })
    );
  } else {
    // Intentional baseline weakness: overly permissive CORS & missing security headers
    app.use((req, res, next) => {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
      if (req.method === 'OPTIONS') {
        return res.sendStatus(204);
      }
      next();
    });
  }

  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false }));
  app.use(cookieParser());

  app.use(express.static(path.join(config.rootDir, 'public')));

  app.use('/api/auth', authRoutes);
  app.use('/api/secrets', secretsRoutes);
  app.use('/api/files', filesRoutes);
  app.use('/api/admin', adminRoutes);
  app.use('/api/system', adminRoutes);

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', mode: config.mode });
  });

  // 404 handler for API routes
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  // Error handler
  app.use((err, _req, res, _next) => {
    const status = err.status || 500;
    if (config.isHardened) {
      return res.status(status).json({ error: status >= 500 ? 'Internal server error' : err.message });
    }
    // Intentional baseline weakness: verbose stack trace exposure
    res.status(status).json({
      error: err.message || 'Internal server error',
      stack: err.stack,
    });
  });

  return app;
}

module.exports = { createApp };
