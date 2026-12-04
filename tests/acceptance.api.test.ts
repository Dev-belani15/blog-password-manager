import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import request from 'supertest';
import { createApp } from '../src/server/app.js';
import { generateVaultSetup } from '../src/server/crypto/vault.js';
import { SqliteVaultStore } from '../src/server/db/sqliteStore.js';

function extractCookies(setCookieHeader: string | string[] | undefined): {
  cookieHeader: string;
  csrfToken: string;
} {
  const list = Array.isArray(setCookieHeader)
    ? setCookieHeader
    : setCookieHeader
      ? [setCookieHeader]
      : [];
  const pairs: string[] = [];
  let csrfToken = '';
  for (const raw of list) {
    const [kv] = raw.split(';');
    pairs.push(kv);
    if (kv.startsWith('bpm_csrf=')) {
      csrfToken = decodeURIComponent(kv.slice('bpm_csrf='.length));
    }
  }
  return { cookieHeader: pairs.join('; '), csrfToken };
}

describe('Blog Password Manager — Mandatory Acceptance Tests', () => {
  let store: SqliteVaultStore;
  let app: ReturnType<typeof createApp>;
  let readKey: string;
  let writeKey: string;

  const adminEmail = 'admin@company.com';
  const editorEmail = 'editor@company.com';
  const readerEmail = 'reader@company.com';
  const userPass = 'StrongPass!12345';

  before(async () => {
    store = new SqliteVaultStore(':memory:');
    const setup = await generateVaultSetup({ n: 1024, r: 8, p: 1 });
    readKey = setup.readKey;
    writeKey = setup.writeKey;
    await store.saveVaultConfig(setup.vaultConfig);

    await store.inviteUser({ email: adminEmail, role: 'admin', password: userPass });
    await store.inviteUser({ email: editorEmail, role: 'editor', password: userPass });
    await store.inviteUser({ email: readerEmail, role: 'reader', password: userPass });

    app = createApp(store);
  });

  after(() => {
    store.close();
  });

  async function loginAs(email: string) {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email, password: userPass });
    assert.equal(res.status, 200);
    assert.ok(res.headers['cache-control']?.includes('no-store'));
    return extractCookies(res.headers['set-cookie']);
  }

  it('blocks unauthenticated users and enforces role boundaries', async () => {
    const unauth = await request(app).post('/api/credentials/fetch').send({
      domains: ['example.com'],
      readKey
    });
    assert.ok([401, 403].includes(unauth.status));

    const readerSession = await loginAs(readerEmail);

    const readerCreate = await request(app)
      .post('/api/credentials')
      .set('Cookie', readerSession.cookieHeader)
      .set('X-CSRF-Token', readerSession.csrfToken)
      .send({
        domain: 'blocked.com',
        username: 'wp',
        password: 'pw',
        writeKey
      });
    assert.equal(readerCreate.status, 403);

    const readerAudit = await request(app)
      .get('/api/audit')
      .set('Cookie', readerSession.cookieHeader);
    assert.equal(readerAudit.status, 403);
  });

  it('enforces read/write key separation, bulk ordering, optimistic concurrency, and no-store headers', async () => {
    const editorSession = await loginAs(editorEmail);
    const readerSession = await loginAs(readerEmail);

    const writeWithReadKey = await request(app)
      .post('/api/credentials')
      .set('Cookie', editorSession.cookieHeader)
      .set('X-CSRF-Token', editorSession.csrfToken)
      .send({
        domain: 'site1.com',
        username: 'admin1',
        password: 'SecretValue1!',
        writeKey: readKey
      });
    assert.equal(writeWithReadKey.status, 403);

    const createRes = await request(app)
      .post('/api/credentials')
      .set('Cookie', editorSession.cookieHeader)
      .set('X-CSRF-Token', editorSession.csrfToken)
      .send({
        domain: 'https://www.site1.com/wp-admin',
        loginUrl: 'https://site1.com/wp-login.php',
        username: 'admin1',
        password: 'SecretValue1!',
        writeKey
      });
    assert.equal(createRes.status, 201);
    assert.equal(createRes.body.domain, 'site1.com');
    assert.equal(createRes.body.version, 1);
    assert.equal(JSON.stringify(createRes.body).includes('SecretValue1!'), false);
    assert.equal(JSON.stringify(createRes.body).includes(writeKey), false);
    assert.ok(createRes.headers['cache-control']?.includes('no-store'));

    const fetchWithWriteKey = await request(app)
      .post('/api/credentials/fetch')
      .set('Cookie', readerSession.cookieHeader)
      .set('X-CSRF-Token', readerSession.csrfToken)
      .send({
        domains: ['site1.com'],
        readKey: writeKey
      });
    assert.equal(fetchWithWriteKey.status, 403);

    const fetchRes = await request(app)
      .post('/api/credentials/fetch')
      .set('Cookie', readerSession.cookieHeader)
      .set('X-CSRF-Token', readerSession.csrfToken)
      .send({
        domains: ['missing.com', 'site1.com', 'https://www.site1.com'],
        readKey
      });
    assert.equal(fetchRes.status, 200);
    assert.ok(fetchRes.headers['cache-control']?.includes('no-store'));
    assert.equal(fetchRes.body.results.length, 2);
    assert.deepEqual(fetchRes.body.results[0], { domain: 'missing.com', status: 'not_found' });
    assert.equal(fetchRes.body.results[1].domain, 'site1.com');
    assert.equal(fetchRes.body.results[1].status, 'found');
    assert.equal(fetchRes.body.results[1].username, 'admin1');
    assert.equal(fetchRes.body.results[1].password, 'SecretValue1!');
    assert.equal(fetchRes.body.results[1].version, 1);

    const recordId = createRes.body.id as string;
    const updateOk = await request(app)
      .patch(`/api/credentials/${recordId}`)
      .set('Cookie', editorSession.cookieHeader)
      .set('X-CSRF-Token', editorSession.csrfToken)
      .send({
        newPassword: 'SecretValue2!',
        writeKey,
        expectedVersion: 1
      });
    assert.equal(updateOk.status, 200);
    assert.equal(updateOk.body.version, 2);

    const updateStale = await request(app)
      .patch(`/api/credentials/${recordId}`)
      .set('Cookie', editorSession.cookieHeader)
      .set('X-CSRF-Token', editorSession.csrfToken)
      .send({
        newPassword: 'SecretValue3!',
        writeKey,
        expectedVersion: 1
      });
    assert.equal(updateStale.status, 409);
  });

  it('audits sensitive operations without secrets and blocks disabled users', async () => {
    const adminSession = await loginAs(adminEmail);

    const inviteRes = await request(app)
      .post('/api/admin/users')
      .set('Cookie', adminSession.cookieHeader)
      .set('X-CSRF-Token', adminSession.csrfToken)
      .send({ email: 'temp@company.com', role: 'reader', password: userPass });
    assert.equal(inviteRes.status, 201);
    const tempId = inviteRes.body.user.userId as string;

    const tempSession = await loginAs('temp@company.com');

    const disableRes = await request(app)
      .post(`/api/admin/users/${tempId}/disable`)
      .set('Cookie', adminSession.cookieHeader)
      .set('X-CSRF-Token', adminSession.csrfToken);
    assert.equal(disableRes.status, 200);

    const blockedFetch = await request(app)
      .post('/api/credentials/fetch')
      .set('Cookie', tempSession.cookieHeader)
      .set('X-CSRF-Token', tempSession.csrfToken)
      .send({ domains: ['site1.com'], readKey });
    assert.equal(blockedFetch.status, 401);

    const auditRes = await request(app)
      .get('/api/audit')
      .set('Cookie', adminSession.cookieHeader);
    assert.equal(auditRes.status, 200);
    assert.ok(auditRes.body.items.length > 0);
    const auditDump = JSON.stringify(auditRes.body);
    assert.equal(auditDump.includes(readKey), false);
    assert.equal(auditDump.includes(writeKey), false);
    assert.equal(auditDump.includes('SecretValue'), false);
  });

  it('rate-limits repeated failed key attempts with 429', async () => {
    const readerSession = await loginAs(readerEmail);
    for (let i = 0; i < 5; i++) {
      const bad = await request(app)
        .post('/api/credentials/fetch')
        .set('Cookie', readerSession.cookieHeader)
        .set('X-CSRF-Token', readerSession.csrfToken)
        .send({ domains: ['site1.com'], readKey: 'wrong-key-attempt-123456' });
      assert.equal(bad.status, 403);
    }

    const throttled = await request(app)
      .post('/api/credentials/fetch')
      .set('Cookie', readerSession.cookieHeader)
      .set('X-CSRF-Token', readerSession.csrfToken)
      .send({ domains: ['site1.com'], readKey });
    assert.equal(throttled.status, 429);
  });
});
