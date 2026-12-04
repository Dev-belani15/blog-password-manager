import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { KdfConcurrencyLimiter } from './kdfLimiter.js';

const scryptAsync = promisify(crypto.scrypt) as (
  password: crypto.BinaryLike,
  salt: crypto.BinaryLike,
  keylen: number,
  options: crypto.ScryptOptions
) => Promise<Buffer>;

export interface KdfParams {
  n: number;
  r: number;
  p: number;
}

export interface VaultConfigRecord {
  vaultId: string;
  keyVersion: number;
  encryptionPublicKey: string;
  signingPublicKey: string;
  wrappedEncryptionPrivateKey: string;
  encryptionKdfSalt: string;
  encryptionWrapNonce: string;
  encryptionWrapTag: string;
  wrappedSigningPrivateKey: string;
  signingKdfSalt: string;
  signingWrapNonce: string;
  signingWrapTag: string;
  kdfN: number;
  kdfR: number;
  kdfP: number;
}

export interface EncryptedCredentialPayload {
  id: string;
  vaultId: string;
  domain: string;
  loginUrl: string | null;
  username: string;
  ciphertext: string;
  nonce: string;
  authTag: string;
  wrappedDek: string;
  signature: string;
  keyVersion: number;
  version: number;
}

export class InvalidVaultKeyError extends Error {
  constructor(message = 'Invalid vault access key') {
    super(message);
    this.name = 'InvalidVaultKeyError';
  }
}

export class IntegrityVerificationError extends Error {
  constructor(message = 'Credential integrity verification failed') {
    super(message);
    this.name = 'IntegrityVerificationError';
  }
}

const kdfLimiter = new KdfConcurrencyLimiter(
  Number(process.env.MAX_CONCURRENT_KDF ?? 4)
);

function b64uEncode(buf: Buffer): string {
  return buf.toString('base64url');
}

function b64uDecode(str: string): Buffer {
  return Buffer.from(str, 'base64url');
}

function buildWrapAad(vaultId: string, purpose: 'read_key_wrap' | 'write_key_wrap', keyVersion: number): Buffer {
  return Buffer.from(`${vaultId}|${purpose}|${keyVersion}`, 'utf8');
}

function buildRecordAad(
  recordId: string,
  vaultId: string,
  domain: string,
  version: number,
  keyVersion: number
): Buffer {
  return Buffer.from(`${recordId}|${vaultId}|${domain}|${version}|${keyVersion}`, 'utf8');
}

function buildCanonicalEnvelope(params: {
  id: string;
  vaultId: string;
  domain: string;
  loginUrl: string | null;
  username: string;
  ciphertext: string;
  nonce: string;
  authTag: string;
  wrappedDek: string;
  version: number;
  keyVersion: number;
}): Buffer {
  return Buffer.from(
    JSON.stringify([
      params.id,
      params.vaultId,
      params.domain,
      params.loginUrl ?? '',
      params.username,
      params.ciphertext,
      params.nonce,
      params.authTag,
      params.wrappedDek,
      params.version,
      params.keyVersion
    ]),
    'utf8'
  );
}

async function deriveWrappingKey(
  accessKey: string,
  salt: Buffer,
  kdf: KdfParams
): Promise<Buffer> {
  if (!accessKey || accessKey.length < 16) {
    throw new InvalidVaultKeyError();
  }
  const keyBuf = Buffer.from(accessKey, 'utf8');
  try {
    // scrypt memory = 128 * N * r bytes; allow generous maxmem above 128 * 2^17 * 8 = 128 MiB
    const maxmem = Math.max(256 * 1024 * 1024, 256 * kdf.n * kdf.r);
    return await kdfLimiter.run(() =>
      scryptAsync(keyBuf, salt, 32, {
        N: kdf.n,
        r: kdf.r,
        p: kdf.p,
        maxmem
      })
    );
  } finally {
    keyBuf.fill(0);
  }
}

function wrapPrivateKey(
  privateKeyPem: string,
  wrappingKey: Buffer,
  aad: Buffer
): { ciphertext: string; nonce: string; authTag: string } {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', wrappingKey, nonce);
  cipher.setAAD(aad);
  const plainBuf = Buffer.from(privateKeyPem, 'utf8');
  try {
    const encrypted = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      ciphertext: b64uEncode(encrypted),
      nonce: b64uEncode(nonce),
      authTag: b64uEncode(authTag)
    };
  } finally {
    plainBuf.fill(0);
  }
}

function unwrapPrivateKey(
  wrappedCiphertext: string,
  nonceB64: string,
  authTagB64: string,
  wrappingKey: Buffer,
  aad: Buffer
): string {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    wrappingKey,
    b64uDecode(nonceB64)
  );
  decipher.setAAD(aad);
  decipher.setAuthTag(b64uDecode(authTagB64));
  try {
    const decrypted = Buffer.concat([
      decipher.update(b64uDecode(wrappedCiphertext)),
      decipher.final()
    ]);
    const pem = decrypted.toString('utf8');
    decrypted.fill(0);
    return pem;
  } catch {
    throw new InvalidVaultKeyError();
  }
}

export interface GeneratedVaultSetup {
  vaultConfig: VaultConfigRecord;
  readKey: string;
  writeKey: string;
}

/**
 * One-time trusted setup: generates independent 32-byte read/write keys,
 * RSA-3072 encryption pair, Ed25519 signing pair, and wraps both private keys.
 */
export async function generateVaultSetup(
  kdf: KdfParams = { n: 131072, r: 8, p: 1 },
  vaultId: string = crypto.randomUUID(),
  keyVersion = 1
): Promise<GeneratedVaultSetup> {
  const readKey = b64uEncode(crypto.randomBytes(32));
  const writeKey = b64uEncode(crypto.randomBytes(32));

  const rsaPair = crypto.generateKeyPairSync('rsa', {
    modulusLength: 3072,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });

  const edPair = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });

  const encSalt = crypto.randomBytes(32);
  const sigSalt = crypto.randomBytes(32);

  const encWrapKey = await deriveWrappingKey(readKey, encSalt, kdf);
  const sigWrapKey = await deriveWrappingKey(writeKey, sigSalt, kdf);

  try {
    const wrappedEnc = wrapPrivateKey(
      rsaPair.privateKey,
      encWrapKey,
      buildWrapAad(vaultId, 'read_key_wrap', keyVersion)
    );
    const wrappedSig = wrapPrivateKey(
      edPair.privateKey,
      sigWrapKey,
      buildWrapAad(vaultId, 'write_key_wrap', keyVersion)
    );

    return {
      readKey,
      writeKey,
      vaultConfig: {
        vaultId,
        keyVersion,
        encryptionPublicKey: rsaPair.publicKey,
        signingPublicKey: edPair.publicKey,
        wrappedEncryptionPrivateKey: wrappedEnc.ciphertext,
        encryptionKdfSalt: b64uEncode(encSalt),
        encryptionWrapNonce: wrappedEnc.nonce,
        encryptionWrapTag: wrappedEnc.authTag,
        wrappedSigningPrivateKey: wrappedSig.ciphertext,
        signingKdfSalt: b64uEncode(sigSalt),
        signingWrapNonce: wrappedSig.nonce,
        signingWrapTag: wrappedSig.authTag,
        kdfN: kdf.n,
        kdfR: kdf.r,
        kdfP: kdf.p
      }
    };
  } finally {
    encWrapKey.fill(0);
    sigWrapKey.fill(0);
  }
}

export async function unwrapReadPrivateKey(
  vault: VaultConfigRecord,
  readKey: string
): Promise<crypto.KeyObject> {
  const kdf: KdfParams = { n: vault.kdfN, r: vault.kdfR, p: vault.kdfP };
  const wrappingKey = await deriveWrappingKey(
    readKey,
    b64uDecode(vault.encryptionKdfSalt),
    kdf
  );
  try {
    const pem = unwrapPrivateKey(
      vault.wrappedEncryptionPrivateKey,
      vault.encryptionWrapNonce,
      vault.encryptionWrapTag,
      wrappingKey,
      buildWrapAad(vault.vaultId, 'read_key_wrap', vault.keyVersion)
    );
    const privKey = crypto.createPrivateKey(pem);
    // Verify derived public key matches trusted vault public key
    const derivedPub = crypto.createPublicKey(privKey).export({ type: 'spki', format: 'pem' });
    if (derivedPub !== vault.encryptionPublicKey) {
      throw new InvalidVaultKeyError();
    }
    return privKey;
  } finally {
    wrappingKey.fill(0);
  }
}

export async function unwrapWritePrivateKey(
  vault: VaultConfigRecord,
  writeKey: string
): Promise<crypto.KeyObject> {
  const kdf: KdfParams = { n: vault.kdfN, r: vault.kdfR, p: vault.kdfP };
  const wrappingKey = await deriveWrappingKey(
    writeKey,
    b64uDecode(vault.signingKdfSalt),
    kdf
  );
  try {
    const pem = unwrapPrivateKey(
      vault.wrappedSigningPrivateKey,
      vault.signingWrapNonce,
      vault.signingWrapTag,
      wrappingKey,
      buildWrapAad(vault.vaultId, 'write_key_wrap', vault.keyVersion)
    );
    const privKey = crypto.createPrivateKey(pem);
    const derivedPub = crypto.createPublicKey(privKey).export({ type: 'spki', format: 'pem' });
    if (derivedPub !== vault.signingPublicKey) {
      throw new InvalidVaultKeyError();
    }
    return privKey;
  } finally {
    wrappingKey.fill(0);
  }
}

export function encryptAndSignCredential(params: {
  vault: VaultConfigRecord;
  signingPrivateKey: crypto.KeyObject;
  recordId: string;
  domain: string;
  loginUrl: string | null;
  username: string;
  plaintextPassword: string;
  version: number;
}): EncryptedCredentialPayload {
  const dek = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const pwdBuf = Buffer.from(params.plaintextPassword, 'utf8');

  try {
    const aad = buildRecordAad(
      params.recordId,
      params.vault.vaultId,
      params.domain,
      params.version,
      params.vault.keyVersion
    );

    const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce);
    cipher.setAAD(aad);
    const encrypted = Buffer.concat([cipher.update(pwdBuf), cipher.final()]);
    const authTag = cipher.getAuthTag();

    const wrappedDekBuf = crypto.publicEncrypt(
      {
        key: params.vault.encryptionPublicKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256'
      },
      dek
    );

    const payloadBase = {
      id: params.recordId,
      vaultId: params.vault.vaultId,
      domain: params.domain,
      loginUrl: params.loginUrl,
      username: params.username,
      ciphertext: b64uEncode(encrypted),
      nonce: b64uEncode(nonce),
      authTag: b64uEncode(authTag),
      wrappedDek: b64uEncode(wrappedDekBuf),
      version: params.version,
      keyVersion: params.vault.keyVersion
    };

    const canonical = buildCanonicalEnvelope(payloadBase);
    const signatureBuf = crypto.sign(null, canonical, params.signingPrivateKey);

    return {
      ...payloadBase,
      signature: b64uEncode(signatureBuf)
    };
  } finally {
    dek.fill(0);
    pwdBuf.fill(0);
  }
}

export function verifyAndDecryptCredential(params: {
  vault: VaultConfigRecord;
  encryptionPrivateKey: crypto.KeyObject;
  record: EncryptedCredentialPayload;
}): string {
  const { record, vault, encryptionPrivateKey } = params;

  if (record.keyVersion !== vault.keyVersion) {
    throw new IntegrityVerificationError('Record key version mismatch');
  }

  const canonical = buildCanonicalEnvelope(record);
  const signatureOk = crypto.verify(
    null,
    canonical,
    vault.signingPublicKey,
    b64uDecode(record.signature)
  );
  if (!signatureOk) {
    throw new IntegrityVerificationError('Invalid record signature');
  }

  let dek: Buffer;
  try {
    dek = crypto.privateDecrypt(
      {
        key: encryptionPrivateKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256'
      },
      b64uDecode(record.wrappedDek)
    );
  } catch {
    throw new IntegrityVerificationError('Failed to unwrap DEK');
  }

  try {
    const aad = buildRecordAad(
      record.id,
      record.vaultId,
      record.domain,
      record.version,
      record.keyVersion
    );
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      dek,
      b64uDecode(record.nonce)
    );
    decipher.setAAD(aad);
    decipher.setAuthTag(b64uDecode(record.authTag));
    const plain = Buffer.concat([
      decipher.update(b64uDecode(record.ciphertext)),
      decipher.final()
    ]);
    const password = plain.toString('utf8');
    plain.fill(0);
    return password;
  } catch {
    throw new IntegrityVerificationError('Ciphertext or bound metadata verification failed');
  } finally {
    dek.fill(0);
  }
}

/**
 * Routine rotation: rewraps existing RSA & Ed25519 private keys under new access keys
 * without re-encrypting every credential record.
 */
export async function rewrapVaultAccessKeys(params: {
  vault: VaultConfigRecord;
  currentReadKey: string;
  currentWriteKey: string;
  newKdf?: KdfParams;
}): Promise<{
  updatedVault: VaultConfigRecord;
  newReadKey: string;
  newWriteKey: string;
}> {
  const encPriv = await unwrapReadPrivateKey(params.vault, params.currentReadKey);
  const sigPriv = await unwrapWritePrivateKey(params.vault, params.currentWriteKey);

  const encPem = encPriv.export({ type: 'pkcs8', format: 'pem' }).toString();
  const sigPem = sigPriv.export({ type: 'pkcs8', format: 'pem' }).toString();

  const kdf = params.newKdf ?? {
    n: params.vault.kdfN,
    r: params.vault.kdfR,
    p: params.vault.kdfP
  };

  const newReadKey = b64uEncode(crypto.randomBytes(32));
  const newWriteKey = b64uEncode(crypto.randomBytes(32));
  const newEncSalt = crypto.randomBytes(32);
  const newSigSalt = crypto.randomBytes(32);

  const encWrapKey = await deriveWrappingKey(newReadKey, newEncSalt, kdf);
  const sigWrapKey = await deriveWrappingKey(newWriteKey, newSigSalt, kdf);

  try {
    const wrappedEnc = wrapPrivateKey(
      encPem,
      encWrapKey,
      buildWrapAad(params.vault.vaultId, 'read_key_wrap', params.vault.keyVersion)
    );
    const wrappedSig = wrapPrivateKey(
      sigPem,
      sigWrapKey,
      buildWrapAad(params.vault.vaultId, 'write_key_wrap', params.vault.keyVersion)
    );

    return {
      newReadKey,
      newWriteKey,
      updatedVault: {
        ...params.vault,
        wrappedEncryptionPrivateKey: wrappedEnc.ciphertext,
        encryptionKdfSalt: b64uEncode(newEncSalt),
        encryptionWrapNonce: wrappedEnc.nonce,
        encryptionWrapTag: wrappedEnc.authTag,
        wrappedSigningPrivateKey: wrappedSig.ciphertext,
        signingKdfSalt: b64uEncode(newSigSalt),
        signingWrapNonce: wrappedSig.nonce,
        signingWrapTag: wrappedSig.authTag,
        kdfN: kdf.n,
        kdfR: kdf.r,
        kdfP: kdf.p
      }
    };
  } finally {
    encWrapKey.fill(0);
    sigWrapKey.fill(0);
  }
}
