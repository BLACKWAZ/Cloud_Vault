const fs = require('fs');
const path = require('path');
const express = require('express');
const config = require('../config');
const { db, logAudit } = require('../db');
const { requireAuth } = require('../middleware/auth');
const { upload } = require('../middleware/upload');

const router = express.Router();

router.get('/', requireAuth, (req, res) => {
  const files = db
    .prepare(
      'SELECT id, owner_id, original_name, mime_type, size_bytes, created_at FROM files WHERE owner_id = ? ORDER BY id DESC'
    )
    .all(req.user.id);
  res.json({ files });
});

router.post('/upload', requireAuth, (req, res, next) => {
  upload.single('file')(req, res, (err) => {
    if (err) {
      return res.status(400).json({ error: err.message });
    }
    if (!req.file) {
      return res.status(400).json({ error: 'No file uploaded' });
    }

    const displayName = path.basename(req.file.originalname);
    const result = db
      .prepare(
        'INSERT INTO files (owner_id, original_name, stored_name, mime_type, size_bytes) VALUES (?, ?, ?, ?, ?)'
      )
      .run(
        req.user.id,
        displayName,
        req.file.filename,
        req.file.mimetype || 'application/octet-stream',
        req.file.size
      );

    const record = db
      .prepare(
        'SELECT id, owner_id, original_name, mime_type, size_bytes, created_at FROM files WHERE id = ?'
      )
      .get(result.lastInsertRowid);

    logAudit({
      userId: req.user.id,
      username: req.user.username,
      action: 'FILE_UPLOAD',
      resource: `/api/files/${record.id}`,
      ipAddress: req.ip,
      details: `Uploaded ${displayName} (${req.file.size} bytes)`,
    });

    res.status(201).json({ file: record });
  });
});

router.get('/:id/download', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ error: 'Invalid file ID' });
  }

  // Intentional baseline weakness: missing owner_id check (IDOR)
  const file = config.isHardened
    ? db.prepare('SELECT * FROM files WHERE id = ? AND owner_id = ?').get(id, req.user.id)
    : db.prepare('SELECT * FROM files WHERE id = ?').get(id);

  if (!file) {
    return res.status(404).json({ error: 'File not found' });
  }

  const resolvedPath = path.resolve(config.uploadDir, file.stored_name);
  if (!resolvedPath.startsWith(path.resolve(config.uploadDir) + path.sep)) {
    return res.status(403).json({ error: 'Invalid storage path' });
  }
  if (!fs.existsSync(resolvedPath)) {
    return res.status(404).json({ error: 'File payload missing from storage' });
  }

  if (config.isHardened) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.download(resolvedPath, path.basename(file.original_name));
  }

  // Intentional baseline weakness: serves uploaded file inline with client MIME type (stored XSS via HTML/SVG upload)
  res.setHeader('Content-Type', file.mime_type);
  res.sendFile(resolvedPath);
});

router.delete('/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ error: 'Invalid file ID' });
  }

  const file = config.isHardened
    ? db.prepare('SELECT * FROM files WHERE id = ? AND owner_id = ?').get(id, req.user.id)
    : db.prepare('SELECT * FROM files WHERE id = ?').get(id);

  if (!file) {
    return res.status(404).json({ error: 'File not found' });
  }

  db.prepare('DELETE FROM files WHERE id = ?').run(id);
  const resolvedPath = path.resolve(config.uploadDir, file.stored_name);
  if (resolvedPath.startsWith(path.resolve(config.uploadDir) + path.sep) && fs.existsSync(resolvedPath)) {
    fs.unlinkSync(resolvedPath);
  }

  logAudit({
    userId: req.user.id,
    username: req.user.username,
    action: 'FILE_DELETE',
    resource: `/api/files/${id}`,
    ipAddress: req.ip,
    details: `Deleted ${file.original_name}`,
  });

  res.json({ deleted: true });
});

module.exports = router;
