const crypto = require('crypto');
const path = require('path');
const multer = require('multer');
const config = require('../config');

const ALLOWED_EXTENSIONS = new Set(['.txt', '.pdf', '.png', '.jpg', '.jpeg', '.csv', '.json']);
const ALLOWED_MIME_TYPES = new Set([
  'text/plain',
  'application/pdf',
  'image/png',
  'image/jpeg',
  'text/csv',
  'application/json',
]);

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    cb(null, config.uploadDir);
  },
  filename: (_req, file, cb) => {
    if (config.isHardened) {
      const ext = path.extname(file.originalname).toLowerCase();
      cb(null, `${crypto.randomUUID()}${ext}`);
    } else {
      // Intentional baseline weakness: preserves client filename with weak sanitization
      const safeBase = file.originalname.replace(/\s+/g, '_');
      cb(null, `${Date.now()}-${safeBase}`);
    }
  },
});

function fileFilter(_req, file, cb) {
  if (!config.isHardened) {
    return cb(null, true);
  }

  const ext = path.extname(file.originalname).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext) || !ALLOWED_MIME_TYPES.has(file.mimetype)) {
    return cb(new Error('Unsupported file type. Allowed: .txt, .pdf, .png, .jpg, .jpeg, .csv, .json'));
  }
  cb(null, true);
}

const upload = multer({
  storage,
  limits: {
    fileSize: config.maxUploadBytes,
  },
  fileFilter,
});

module.exports = {
  upload,
  ALLOWED_EXTENSIONS,
};
