import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

export const USERNAME_RE = /^[a-z0-9_-]{3,32}$/;

const SCRYPT_KEYLEN = 32;
const SALT_BYTES = 16;
const DUMMY_SALT = crypto.randomBytes(SALT_BYTES).toString('hex');
const DUMMY_HASH = crypto.scryptSync('dummy-mos-vpn-auth-key', DUMMY_SALT, SCRYPT_KEYLEN).toString('hex');

export function normalizeUsername(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().toLowerCase();
}

export function isValidUsername(username) {
  return typeof username === 'string' && USERNAME_RE.test(username);
}

export function hashAuthKey(authKey) {
  const salt = crypto.randomBytes(SALT_BYTES).toString('hex');
  const hash = crypto.scryptSync(authKey, salt, SCRYPT_KEYLEN).toString('hex');
  return { salt, hash };
}

export function verifyAuthKey(authKey, saltHex, hashHex) {
  if (typeof authKey !== 'string' || typeof saltHex !== 'string' || typeof hashHex !== 'string') {
    return false;
  }
  let expectedBuf;
  try {
    expectedBuf = Buffer.from(hashHex, 'hex');
  } catch {
    return false;
  }
  if (expectedBuf.length !== SCRYPT_KEYLEN) {
    return false;
  }
  const actualBuf = crypto.scryptSync(authKey, saltHex, SCRYPT_KEYLEN);
  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

export function dummyVerify(authKey) {
  const safeKey = typeof authKey === 'string' ? authKey : '';
  verifyAuthKey(safeKey, DUMMY_SALT, DUMMY_HASH);
}

export function createUserStore(dataDir) {
  const baseDir = path.resolve(dataDir);

  function resolveUserPath(username) {
    if (!isValidUsername(username)) {
      throw new Error('Некорректное имя пользователя');
    }
    const target = path.resolve(baseDir, `${username}.json`);
    if (!target.startsWith(baseDir + path.sep)) {
      throw new Error('Недопустимый путь к файлу пользователя');
    }
    return target;
  }

  async function ensureDir() {
    await fs.mkdir(baseDir, { recursive: true, mode: 0o700 });
  }

  async function getUser(username) {
    const filePath = resolveUserPath(username);
    try {
      const raw = await fs.readFile(filePath, 'utf8');
      return JSON.parse(raw);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return null;
      }
      throw err;
    }
  }

  async function countUsers() {
    await ensureDir();
    const entries = await fs.readdir(baseDir, { withFileTypes: true });
    let count = 0;
    for (const entry of entries) {
      if (entry.isFile() && entry.name.endsWith('.json') && !entry.name.endsWith('.tmp')) {
        count += 1;
      }
    }
    return count;
  }

  async function saveUserAtomic(username, record) {
    await ensureDir();
    const target = resolveUserPath(username);
    const tmpPath = `${target}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    const body = JSON.stringify(record, null, 2);
    try {
      await fs.writeFile(tmpPath, body, { encoding: 'utf8', mode: 0o600 });
      await fs.rename(tmpPath, target);
    } catch (err) {
      await fs.unlink(tmpPath).catch(() => {});
      throw err;
    }
  }

  return {
    baseDir,
    resolveUserPath,
    getUser,
    countUsers,
    saveUserAtomic,
  };
}
