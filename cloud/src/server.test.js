import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { createApp, VERSION } from './server.js';

const AUTH_KEY_A = crypto.randomBytes(32).toString('hex');
const AUTH_KEY_B = crypto.randomBytes(32).toString('hex');

const SAMPLE_VAULT = {
  format: 'mos-vpn-cloud-v1',
  nonce: 'AAAAAAAAAAAAAAAA',
  ciphertext: 'c2VjcmV0LWNpcGhlcnRleHQ=',
};

async function withServer(options, fn) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'mos-vpn-cloud-test-'));
  const downloadsDir = await fs.mkdtemp(path.join(os.tmpdir(), 'mos-vpn-cloud-dl-'));
  const app = createApp({ dataDir: tmpDir, downloadsDir, ...options });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  async function postJSON(urlPath, body) {
    const resp = await fetch(`${baseUrl}${urlPath}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await resp.json();
    return { status: resp.status, data };
  }

  try {
    await fn({ baseUrl, tmpDir, downloadsDir, postJSON });
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await fs.rm(tmpDir, { recursive: true, force: true });
    await fs.rm(downloadsDir, { recursive: true, force: true });
  }
}

test('GET /api/health returns service info and version', async () => {
  await withServer({}, async ({ baseUrl }) => {
    const resp = await fetch(`${baseUrl}/api/health`);
    assert.equal(resp.status, 200);
    const data = await resp.json();
    assert.deepEqual(data, { ok: true, service: 'mos-vpn-cloud', version: VERSION });
  });
});

test('register -> duplicate reject -> login -> wrong password -> save vault -> re-login', async () => {
  await withServer({}, async ({ postJSON }) => {
    const reg1 = await postJSON('/api/auth/register', {
      username: 'Mark_Test',
      auth_key: AUTH_KEY_A,
    });
    assert.equal(reg1.status, 201);
    assert.equal(reg1.data.ok, true);
    assert.equal(reg1.data.username, 'mark_test');
    assert.ok(reg1.data.updated_at);

    // Дубликат
    const dup = await postJSON('/api/auth/register', {
      username: 'mark_test',
      auth_key: AUTH_KEY_B,
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.data.ok, false);

    // Успешный вход
    const login1 = await postJSON('/api/auth/login', {
      username: 'mark_test',
      auth_key: AUTH_KEY_A,
    });
    assert.equal(login1.status, 200);
    assert.equal(login1.data.ok, true);
    assert.equal(login1.data.encrypted_vault, null);

    // Неверный пароль
    const badLogin = await postJSON('/api/auth/login', {
      username: 'mark_test',
      auth_key: AUTH_KEY_B,
    });
    assert.equal(badLogin.status, 401);
    assert.equal(badLogin.data.error, 'Неверный логин или пароль');

    // Неверный пароль при сохранении сейфа
    const badSave = await postJSON('/api/vault/save', {
      username: 'mark_test',
      auth_key: AUTH_KEY_B,
      encrypted_vault: SAMPLE_VAULT,
    });
    assert.equal(badSave.status, 401);

    // Сохранение сейфа
    const saveRes = await postJSON('/api/vault/save', {
      username: 'mark_test',
      auth_key: AUTH_KEY_A,
      encrypted_vault: SAMPLE_VAULT,
    });
    assert.equal(saveRes.status, 200);
    assert.equal(saveRes.data.ok, true);
    assert.ok(saveRes.data.updated_at);

    // Повторный вход возвращает сохранённый сейф
    const login2 = await postJSON('/api/auth/login', {
      username: 'mark_test',
      auth_key: AUTH_KEY_A,
    });
    assert.equal(login2.status, 200);
    assert.deepEqual(login2.data.encrypted_vault, SAMPLE_VAULT);
  });
});

test('ALLOW_REGISTER=false blocks new registrations', async () => {
  await withServer({ allowRegister: false }, async ({ postJSON }) => {
    const res = await postJSON('/api/auth/register', {
      username: 'blocked_user',
      auth_key: AUTH_KEY_A,
    });
    assert.equal(res.status, 403);
    assert.equal(res.data.ok, false);
  });
});

test('INVITE_CODE check rejects missing/wrong and accepts matching code', async () => {
  await withServer({ inviteCode: 'SCHOOL-2026' }, async ({ postJSON }) => {
    const missing = await postJSON('/api/auth/register', {
      username: 'student1',
      auth_key: AUTH_KEY_A,
    });
    assert.equal(missing.status, 403);

    const wrong = await postJSON('/api/auth/register', {
      username: 'student1',
      auth_key: AUTH_KEY_A,
      invite_code: 'WRONG-CODE',
    });
    assert.equal(wrong.status, 403);

    const ok = await postJSON('/api/auth/register', {
      username: 'student1',
      auth_key: AUTH_KEY_A,
      invite_code: 'SCHOOL-2026',
      encrypted_vault: SAMPLE_VAULT,
    });
    assert.equal(ok.status, 201);
    assert.equal(ok.data.ok, true);
  });
});

test('MAX_USERS limit prevents creating extra accounts', async () => {
  await withServer({ maxUsers: 1 }, async ({ postJSON }) => {
    const first = await postJSON('/api/auth/register', {
      username: 'user_one',
      auth_key: AUTH_KEY_A,
    });
    assert.equal(first.status, 201);

    const second = await postJSON('/api/auth/register', {
      username: 'user_two',
      auth_key: AUTH_KEY_B,
    });
    assert.equal(second.status, 403);
    assert.equal(second.data.ok, false);
  });
});

test('invalid and path-traversal usernames are rejected with 400', async () => {
  await withServer({}, async ({ postJSON }) => {
    for (const badName of ['../etc/passwd', 'ab', 'bad name!', 'admin/root', '']) {
      const res = await postJSON('/api/auth/register', {
        username: badName,
        auth_key: AUTH_KEY_A,
      });
      assert.equal(res.status, 400, `expected 400 for username ${JSON.stringify(badName)}`);
    }
  });
});

test('GET /dl/mos-vpn and /dl/info handle absent and present binary', async () => {
  await withServer({}, async ({ baseUrl, downloadsDir }) => {
    const missingResp = await fetch(`${baseUrl}/dl/mos-vpn`);
    assert.equal(missingResp.status, 404);
    const missingJson = await missingResp.json();
    assert.equal(missingJson.ok, false);

    const infoMissingResp = await fetch(`${baseUrl}/dl/info`);
    assert.equal(infoMissingResp.status, 200);
    const infoMissing = await infoMissingResp.json();
    assert.equal(infoMissing.ok, true);
    assert.equal(infoMissing.available, false);
    assert.equal(infoMissing.filename, 'mos-vpn-linux-amd64');
    assert.equal(infoMissing.size_bytes, 0);

    const payload = crypto.randomBytes(1024);
    await fs.writeFile(path.join(downloadsDir, 'mos-vpn-linux-amd64'), payload);

    const dlResp = await fetch(`${baseUrl}/dl/mos-vpn`);
    assert.equal(dlResp.status, 200);
    assert.equal(dlResp.headers.get('content-type'), 'application/octet-stream');
    assert.equal(dlResp.headers.get('content-length'), String(payload.length));
    assert.equal(dlResp.headers.get('cache-control'), 'no-cache');
    assert.match(dlResp.headers.get('content-disposition') || '', /mos-vpn-linux-amd64/);
    const dlBuf = Buffer.from(await dlResp.arrayBuffer());
    assert.deepEqual(dlBuf, payload);

    const aliasResp = await fetch(`${baseUrl}/dl/mos-vpn-linux-amd64`);
    assert.equal(aliasResp.status, 200);
    assert.deepEqual(Buffer.from(await aliasResp.arrayBuffer()), payload);

    const infoResp = await fetch(`${baseUrl}/dl/info`);
    assert.equal(infoResp.status, 200);
    const info = await infoResp.json();
    assert.equal(info.ok, true);
    assert.equal(info.available, true);
    assert.equal(info.filename, 'mos-vpn-linux-amd64');
    assert.equal(info.size_bytes, payload.length);
    assert.ok(info.updated_at);
  });
});

test('GET /go returns POSIX bootstrap script with fast mirror and fallback', async () => {
  await withServer({}, async ({ baseUrl }) => {
    const resp = await fetch(`${baseUrl}/go`);
    assert.equal(resp.status, 200);
    assert.match(resp.headers.get('content-type') || '', /text\/plain/i);
    const text = await resp.text();
    assert.match(text, /https:\/\/vpn\.mark-kun\.ru\/dl\/mos-vpn/);
    assert.match(text, /curl -fL#/);
    assert.match(text, /\/tmp\/mos-vpn/);
  });
});
