const crypto = require('crypto');
const express = require('express');
const config = require('../config');
const { db, logAudit } = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();
const ALLOWED_CLASSIFICATIONS = new Set(['Internal', 'Confidential', 'Restricted']);

router.get('/', requireAuth, (req, res) => {
  const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';

  if (!q) {
    const secrets = db
      .prepare(
        'SELECT id, owner_id, title, content, classification, is_shared, share_token, created_at FROM secrets WHERE owner_id = ? ORDER BY id DESC'
      )
      .all(req.user.id);
    return res.json({ secrets, query: q });
  }

  if (config.isHardened) {
    const likeTerm = `%${q}%`;
    const secrets = db
      .prepare(
        'SELECT id, owner_id, title, content, classification, is_shared, share_token, created_at FROM secrets WHERE owner_id = ? AND (title LIKE ? OR content LIKE ?) ORDER BY id DESC'
      )
      .all(req.user.id, likeTerm, likeTerm);
    return res.json({ secrets, query: q });
  }

  // Intentional baseline weakness: SQL string interpolation in search filter (SQLi)
  const sql = `SELECT id, owner_id, title, content, classification, is_shared, share_token, created_at FROM secrets WHERE owner_id = ${req.user.id} AND (title LIKE '%${q}%' OR content LIKE '%${q}%') ORDER BY id DESC`;
  const secrets = db.prepare(sql).all();
  res.json({ secrets, query: q });
});

router.get('/shared/:token', (req, res) => {
  const token = String(req.params.token || '');
  const secret = db
    .prepare(
      'SELECT id, title, content, classification, created_at FROM secrets WHERE share_token = ? AND is_shared = 1'
    )
    .get(token);

  if (!secret) {
    return res.status(404).json({ error: 'Shared secret not found' });
  }

  res.json({ secret });
});

router.get('/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ error: 'Invalid secret ID' });
  }

  // Intentional baseline weakness: IDOR - does not check owner_id === req.user.id
  const secret = config.isHardened
    ? db
        .prepare(
          'SELECT id, owner_id, title, content, classification, is_shared, share_token, created_at FROM secrets WHERE id = ? AND owner_id = ?'
        )
        .get(id, req.user.id)
    : db
        .prepare(
          'SELECT id, owner_id, title, content, classification, is_shared, share_token, created_at FROM secrets WHERE id = ?'
        )
        .get(id);

  if (!secret) {
    return res.status(404).json({ error: 'Secret not found' });
  }

  res.json({ secret });
});

router.post('/', requireAuth, (req, res) => {
  const { title, content, classification } = req.body || {};

  if (!title || !content) {
    return res.status(400).json({ error: 'Title and content are required' });
  }

  const cleanTitle = String(title).trim();
  const cleanContent = String(content).trim();
  const cleanClassification = ALLOWED_CLASSIFICATIONS.has(classification)
    ? classification
    : 'Confidential';

  if (config.isHardened && (cleanTitle.length > 120 || cleanContent.length > 4000)) {
    return res.status(400).json({ error: 'Secret exceeds maximum allowed length' });
  }

  const result = db
    .prepare(
      'INSERT INTO secrets (owner_id, title, content, classification) VALUES (?, ?, ?, ?)'
    )
    .run(req.user.id, cleanTitle, cleanContent, cleanClassification);

  const secret = db
    .prepare(
      'SELECT id, owner_id, title, content, classification, is_shared, share_token, created_at FROM secrets WHERE id = ?'
    )
    .get(result.lastInsertRowid);

  logAudit({
    userId: req.user.id,
    username: req.user.username,
    action: 'SECRET_CREATE',
    resource: `/api/secrets/${secret.id}`,
    ipAddress: req.ip,
    details: `Created secret (${cleanClassification})`,
  });

  res.status(201).json({ secret });
});

router.post('/:id/share', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ error: 'Invalid secret ID' });
  }

  const existing = config.isHardened
    ? db.prepare('SELECT id, owner_id FROM secrets WHERE id = ? AND owner_id = ?').get(id, req.user.id)
    : db.prepare('SELECT id, owner_id FROM secrets WHERE id = ?').get(id);

  if (!existing) {
    return res.status(404).json({ error: 'Secret not found' });
  }

  const shareToken = config.isHardened
    ? crypto.randomBytes(24).toString('hex')
    : `share-${id}`;

  db.prepare('UPDATE secrets SET is_shared = 1, share_token = ? WHERE id = ?').run(shareToken, id);

  logAudit({
    userId: req.user.id,
    username: req.user.username,
    action: 'SECRET_SHARE',
    resource: `/api/secrets/${id}/share`,
    ipAddress: req.ip,
    details: 'Generated external share link',
  });

  res.json({ shareToken, shareUrl: `/api/secrets/shared/${shareToken}` });
});

router.delete('/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ error: 'Invalid secret ID' });
  }

  const info = config.isHardened
    ? db.prepare('DELETE FROM secrets WHERE id = ? AND owner_id = ?').run(id, req.user.id)
    : db.prepare('DELETE FROM secrets WHERE id = ?').run(id);

  if (info.changes === 0) {
    return res.status(404).json({ error: 'Secret not found' });
  }

  logAudit({
    userId: req.user.id,
    username: req.user.username,
    action: 'SECRET_DELETE',
    resource: `/api/secrets/${id}`,
    ipAddress: req.ip,
    details: 'Deleted secret record',
  });

  res.json({ deleted: true });
});

module.exports = router;
