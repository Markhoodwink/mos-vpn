import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import {
  createUserStore,
  dummyVerify,
  hashAuthKey,
  isValidUsername,
  normalizeUsername,
  verifyAuthKey,
} from './storage.js';

export const VERSION = '0.5.2';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DOWNLOAD_FILENAME = 'mos-vpn-linux-amd64';
const MIRROR_DOWNLOAD_URL = 'https://vpn.mark-kun.ru/dl/mos-vpn';

const BOOTSTRAP_SCRIPT = `#!/bin/sh
set -eu

DL_URL="${MIRROR_DOWNLOAD_URL}"
DL_DIR="$HOME/Загрузки"
TARGET="$DL_DIR/${DOWNLOAD_FILENAME}"

echo "Скачивание MOS-VPN с быстрого зеркала..."
mkdir -p "$DL_DIR"
curl -fL# -o "$TARGET" "$DL_URL"
chmod +x "$TARGET"

if ! "$TARGET" --version >/dev/null 2>&1; then
  echo "Запуск из $DL_DIR недоступен (возможно, noexec). Копирование в /tmp/mos-vpn..."
  cp "$TARGET" /tmp/mos-vpn
  chmod +x /tmp/mos-vpn
  TARGET="/tmp/mos-vpn"
fi

echo "Запуск MOS-VPN..."
exec "$TARGET"
`;

const AUTH_KEY_RE = /^[A-Za-z0-9+/=_-]{32,512}$/;
const ALLOWED_VAULT_FORMATS = new Set(['mos-vpn-cloud-v1', 'mos-vpn-vault-v1']);
const DEFAULT_RATE_LIMIT_MAX = 30;
const DEFAULT_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;

function validateAuthKey(raw) {
  return typeof raw === 'string' && AUTH_KEY_RE.test(raw);
}

function validateEncryptedVault(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  if (!ALLOWED_VAULT_FORMATS.has(value.format)) {
    return false;
  }
  if (typeof value.nonce !== 'string' || value.nonce.trim().length === 0) {
    return false;
  }
  if (typeof value.ciphertext !== 'string' || value.ciphertext.trim().length === 0) {
    return false;
  }
  return true;
}

function timingSafeStringEqual(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseBoolEnv(val, defaultVal) {
  if (val === undefined || val === '') return defaultVal;
  const lower = String(val).trim().toLowerCase();
  if (lower === 'false' || lower === '0' || lower === 'no' || lower === 'off') return false;
  if (lower === 'true' || lower === '1' || lower === 'yes' || lower === 'on') return true;
  return defaultVal;
}

function parseIntEnv(val, defaultVal) {
  const n = Number.parseInt(String(val ?? ''), 10);
  if (!Number.isFinite(n) || n <= 0) return defaultVal;
  return n;
}

function createRateLimiter(maxRequests, windowMs) {
  const hits = new Map();

  function pruneExpired(now) {
    for (const [ip, entry] of hits.entries()) {
      if (now >= entry.resetAt) {
        hits.delete(ip);
      }
    }
  }

  return function rateLimitMiddleware(req, res, next) {
    const now = Date.now();
    if (hits.size > 1000) {
      pruneExpired(now);
    }
    const key = req.ip || req.socket?.remoteAddress || 'unknown';
    let entry = hits.get(key);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(key, entry);
    }
    entry.count += 1;
    if (entry.count > maxRequests) {
      return res.status(429).json({
        ok: false,
        error: 'Слишком много попыток. Повторите через 15 минут.',
      });
    }
    return next();
  };
}

export function createApp(options = {}) {
  const dataDir = options.dataDir ?? process.env.DATA_DIR ?? './data/runtime/users';
  const downloadsDir = options.downloadsDir ?? process.env.DOWNLOADS_DIR ?? path.resolve(__dirname, '../downloads');
  const maxUsers = options.maxUsers ?? parseIntEnv(process.env.MAX_USERS, 50);
  const allowRegister = options.allowRegister ?? parseBoolEnv(process.env.ALLOW_REGISTER, true);
  const inviteCode = typeof (options.inviteCode ?? process.env.INVITE_CODE) === 'string'
    ? (options.inviteCode ?? process.env.INVITE_CODE).trim()
    : '';
  const rateLimitMax = options.rateLimitMax ?? DEFAULT_RATE_LIMIT_MAX;
  const rateLimitWindowMs = options.rateLimitWindowMs ?? DEFAULT_RATE_LIMIT_WINDOW_MS;

  const store = createUserStore(dataDir);
  const authLimiter = createRateLimiter(rateLimitMax, rateLimitWindowMs);

  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(express.json({ limit: '2mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      service: 'mos-vpn-cloud',
      version: VERSION,
    });
  });

  async function handleBinaryDownload(_req, res, next) {
    try {
      const filePath = path.join(downloadsDir, DOWNLOAD_FILENAME);
      let stat;
      try {
        stat = await fsp.stat(filePath);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          return res.status(404).json({
            ok: false,
            error: 'Сборка mos-vpn-linux-amd64 ещё не загружена на зеркало',
          });
        }
        throw err;
      }
      if (!stat.isFile()) {
        return res.status(404).json({
          ok: false,
          error: 'Сборка mos-vpn-linux-amd64 ещё не загружена на зеркало',
        });
      }

      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Length', String(stat.size));
      res.setHeader('Content-Disposition', `attachment; filename="${DOWNLOAD_FILENAME}"`);
      res.setHeader('Cache-Control', 'no-cache');

      const stream = fs.createReadStream(filePath);
      stream.on('error', (streamErr) => {
        if (!res.headersSent) {
          return next(streamErr);
        }
        res.destroy(streamErr);
      });
      return stream.pipe(res);
    } catch (err) {
      return next(err);
    }
  }

  app.get('/dl/mos-vpn', handleBinaryDownload);
  app.get('/dl/mos-vpn-linux-amd64', handleBinaryDownload);

  app.get('/dl/info', async (_req, res, next) => {
    try {
      const filePath = path.join(downloadsDir, DOWNLOAD_FILENAME);
      let stat;
      try {
        stat = await fsp.stat(filePath);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          return res.json({
            ok: true,
            available: false,
            filename: DOWNLOAD_FILENAME,
            size_bytes: 0,
            size_mb: 0,
            updated_at: null,
          });
        }
        throw err;
      }
      if (!stat.isFile()) {
        return res.json({
          ok: true,
          available: false,
          filename: DOWNLOAD_FILENAME,
          size_bytes: 0,
          size_mb: 0,
          updated_at: null,
        });
      }
      const sizeBytes = stat.size;
      const sizeMB = Number((sizeBytes / (1024 * 1024)).toFixed(2));
      return res.json({
        ok: true,
        available: true,
        filename: DOWNLOAD_FILENAME,
        size_bytes: sizeBytes,
        size_mb: sizeMB,
        updated_at: stat.mtime.toISOString(),
      });
    } catch (err) {
      return next(err);
    }
  });

  app.get('/go', (_req, res) => {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    return res.send(BOOTSTRAP_SCRIPT);
  });

  app.post('/api/auth/register', authLimiter, async (req, res, next) => {
    try {
      if (!allowRegister) {
        return res.status(403).json({
          ok: false,
          error: 'Регистрация новых аккаунтов отключена администратором',
        });
      }

      const body = req.body && typeof req.body === 'object' ? req.body : {};
      if (inviteCode.length > 0) {
        const provided = typeof body.invite_code === 'string' ? body.invite_code.trim() : '';
        if (!provided || !timingSafeStringEqual(provided, inviteCode)) {
          return res.status(403).json({
            ok: false,
            error: 'Неверный код приглашения',
          });
        }
      }

      const username = normalizeUsername(body.username);
      if (!isValidUsername(username)) {
        return res.status(400).json({
          ok: false,
          error: 'Логин должен содержать 3–32 символа: латинские буквы (a-z), цифры, _ или -.',
        });
      }

      const authKey = body.auth_key;
      if (!validateAuthKey(authKey)) {
        return res.status(400).json({
          ok: false,
          error: 'Некорректный ключ аутентификации',
        });
      }

      let encryptedVault = null;
      if (body.encrypted_vault !== undefined && body.encrypted_vault !== null) {
        if (!validateEncryptedVault(body.encrypted_vault)) {
          return res.status(400).json({
            ok: false,
            error: 'Некорректный формат зашифрованного сейфа',
          });
        }
        encryptedVault = body.encrypted_vault;
      }

      const existing = await store.getUser(username);
      if (existing) {
        return res.status(409).json({
          ok: false,
          error: 'Этот логин уже занят. Выберите другой или войдите в аккаунт.',
        });
      }

      const currentCount = await store.countUsers();
      if (currentCount >= maxUsers) {
        return res.status(403).json({
          ok: false,
          error: 'Достигнут лимит аккаунтов на сервере',
        });
      }

      const { salt, hash } = hashAuthKey(authKey);
      const now = new Date().toISOString();
      const record = {
        username,
        auth_salt: salt,
        auth_hash: hash,
        encrypted_vault: encryptedVault,
        created_at: now,
        updated_at: now,
      };
      await store.saveUserAtomic(username, record);

      return res.status(201).json({
        ok: true,
        username,
        updated_at: now,
      });
    } catch (err) {
      return next(err);
    }
  });

  app.post('/api/auth/login', authLimiter, async (req, res, next) => {
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const username = normalizeUsername(body.username);
      const authKey = body.auth_key;

      if (!isValidUsername(username) || !validateAuthKey(authKey)) {
        return res.status(400).json({
          ok: false,
          error: 'Введите корректный логин и пароль',
        });
      }

      const user = await store.getUser(username);
      if (!user) {
        dummyVerify(authKey);
        return res.status(401).json({
          ok: false,
          error: 'Неверный логин или пароль',
        });
      }

      if (!verifyAuthKey(authKey, user.auth_salt, user.auth_hash)) {
        return res.status(401).json({
          ok: false,
          error: 'Неверный логин или пароль',
        });
      }

      return res.json({
        ok: true,
        username: user.username,
        encrypted_vault: user.encrypted_vault ?? null,
        updated_at: user.updated_at,
      });
    } catch (err) {
      return next(err);
    }
  });

  app.post('/api/vault/save', authLimiter, async (req, res, next) => {
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : {};
      const username = normalizeUsername(body.username);
      const authKey = body.auth_key;

      if (!isValidUsername(username) || !validateAuthKey(authKey)) {
        return res.status(400).json({
          ok: false,
          error: 'Некорректные данные авторизации',
        });
      }

      if (!validateEncryptedVault(body.encrypted_vault)) {
        return res.status(400).json({
          ok: false,
          error: 'Некорректный формат зашифрованного сейфа',
        });
      }

      const user = await store.getUser(username);
      if (!user) {
        dummyVerify(authKey);
        return res.status(401).json({
          ok: false,
          error: 'Неверный логин или пароль',
        });
      }

      if (!verifyAuthKey(authKey, user.auth_salt, user.auth_hash)) {
        return res.status(401).json({
          ok: false,
          error: 'Неверный логин или пароль',
        });
      }

      const now = new Date().toISOString();
      const updated = {
        ...user,
        encrypted_vault: body.encrypted_vault,
        updated_at: now,
      };
      await store.saveUserAtomic(username, updated);

      return res.json({
        ok: true,
        updated_at: now,
      });
    } catch (err) {
      return next(err);
    }
  });

  app.use((err, _req, res, _next) => {
    if (err && (err.type === 'entity.too.large' || err.status === 413)) {
      return res.status(413).json({
        ok: false,
        error: 'Размер данных превышает лимит 2 МБ',
      });
    }
    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
      return res.status(400).json({
        ok: false,
        error: 'Некорректный JSON-запрос',
      });
    }
    console.error('Ошибка сервера mos-vpn-cloud:', err?.message || 'неизвестная ошибка');
    return res.status(500).json({
      ok: false,
      error: 'Внутренняя ошибка облачного сервера',
    });
  });

  app.use((_req, res) => {
    res.status(404).json({
      ok: false,
      error: 'Маршрут не найден',
    });
  });

  return app;
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);
if (isMain) {
  const port = parseIntEnv(process.env.PORT, 3050);
  const app = createApp();
  app.listen(port, () => {
    console.log(`mos-vpn-cloud v${VERSION} запущен на порту ${port}`);
  });
}
