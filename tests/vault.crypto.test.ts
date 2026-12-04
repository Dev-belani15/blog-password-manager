import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { describe, it } from 'node:test';
import { normalizeDomain, normalizeOptionalLoginUrl, parseBulkDomains } from '../src/server/crypto/normalize.js';
import {
  encryptAndSignCredential,
  generateVaultSetup,
  IntegrityVerificationError,
  InvalidVaultKeyError,
  rewrapVaultAccessKeys,
  unwrapReadPrivateKey,
  unwrapWritePrivateKey,
  verifyAndDecryptCredential
} from '../src/server/crypto/vault.js';

const FAST_KDF = { n: 1024, r: 8, p: 1 };

describe('Domain & URL normalization', () => {
  it('normalizes URLs, strips www, trims whitespace, and rejects credentials in URLs', () => {
    assert.equal(normalizeDomain('  HTTPS://WWW.ExampleBlog.COM/wp-admin  '), 'exampleblog.com');
    assert.equal(normalizeDomain('sub.blog.org'), 'sub.blog.org');
    assert.throws(() => normalizeDomain('https://user:pass@example.com'));
    assert.throws(() => normalizeDomain('not a domain'));
    assert.equal(
      normalizeOptionalLoginUrl('https://example.com/wp-login.php'),
      'https://example.com/wp-login.php'
    );
    assert.throws(() => normalizeOptionalLoginUrl('https://admin:secret@example.com/wp-login.php'));
  });

  it('deduplicates preserving order and enforces max unique limit', () => {
    const res = parseBulkDomains(
      ['https://www.a.com', 'a.com/login', 'b.com', 'invalid host', 'c.com'],
      100
    );
    assert.deepEqual(res.orderedUniqueDomains, ['a.com', 'b.com', 'c.com']);
    assert.equal(res.invalidEntries.length, 1);

    const tooMany = Array.from({ length: 101 }, (_, i) => `blog${i}.com`);
    assert.throws(() => parseBulkDomains(tooMany, 100), /Maximum 100/);
  });
});

describe('Two-key vault cryptography', () => {
  it('separates read and write keys and fails closed on tampering', async () => {
    const setup = await generateVaultSetup(FAST_KDF);
    const { vaultConfig, readKey, writeKey } = setup;

    await assert.rejects(unwrapReadPrivateKey(vaultConfig, writeKey), InvalidVaultKeyError);
    await assert.rejects(unwrapWritePrivateKey(vaultConfig, readKey), InvalidVaultKeyError);

    const sigPriv = await unwrapWritePrivateKey(vaultConfig, writeKey);
    const recordId = crypto.randomUUID();
    const secret = 'SuperSecretWordPressPass!2026';

    const encrypted = encryptAndSignCredential({
      vault: vaultConfig,
      signingPrivateKey: sigPriv,
      recordId,
      domain: 'alpha-blog.com',
      loginUrl: 'https://alpha-blog.com/wp-login.php',
      username: 'wpadmin',
      plaintextPassword: secret,
      version: 1
    });

    const serialized = JSON.stringify(encrypted) + JSON.stringify(vaultConfig);
    assert.equal(serialized.includes(secret), false);
    assert.equal(serialized.includes(readKey), false);
    assert.equal(serialized.includes(writeKey), false);

    const rsaPriv = await unwrapReadPrivateKey(vaultConfig, readKey);
    const decrypted = verifyAndDecryptCredential({
      vault: vaultConfig,
      encryptionPrivateKey: rsaPriv,
      record: encrypted
    });
    assert.equal(decrypted, secret);

    assert.throws(
      () =>
        verifyAndDecryptCredential({
          vault: vaultConfig,
          encryptionPrivateKey: rsaPriv,
          record: { ...encrypted, ciphertext: `${encrypted.ciphertext.slice(0, -2)}AA` }
        }),
      IntegrityVerificationError
    );

    assert.throws(
      () =>
        verifyAndDecryptCredential({
          vault: vaultConfig,
          encryptionPrivateKey: rsaPriv,
          record: { ...encrypted, domain: 'evil-blog.com' }
        }),
      IntegrityVerificationError
    );

    assert.throws(
      () =>
        verifyAndDecryptCredential({
          vault: vaultConfig,
          encryptionPrivateKey: rsaPriv,
          record: { ...encrypted, version: 2 }
        }),
      IntegrityVerificationError
    );
  });

  it('supports routine access key rotation via rewrap', async () => {
    const setup = await generateVaultSetup(FAST_KDF);
    const sigPriv = await unwrapWritePrivateKey(setup.vaultConfig, setup.writeKey);
    const encrypted = encryptAndSignCredential({
      vault: setup.vaultConfig,
      signingPrivateKey: sigPriv,
      recordId: crypto.randomUUID(),
      domain: 'rotate-test.com',
      loginUrl: null,
      username: 'editor1',
      plaintextPassword: 'OldPassword99!',
      version: 1
    });

    const rotated = await rewrapVaultAccessKeys({
      vault: setup.vaultConfig,
      currentReadKey: setup.readKey,
      currentWriteKey: setup.writeKey
    });

    await assert.rejects(
      unwrapReadPrivateKey(rotated.updatedVault, setup.readKey),
      InvalidVaultKeyError
    );

    const newRsaPriv = await unwrapReadPrivateKey(rotated.updatedVault, rotated.newReadKey);
    const plain = verifyAndDecryptCredential({
      vault: rotated.updatedVault,
      encryptionPrivateKey: newRsaPriv,
      record: encrypted
    });
    assert.equal(plain, 'OldPassword99!');
  });
});
