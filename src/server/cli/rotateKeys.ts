import crypto from 'node:crypto';
import { config } from '../config.js';
import {
  encryptAndSignCredential,
  generateVaultSetup,
  rewrapVaultAccessKeys,
  unwrapReadPrivateKey,
  unwrapWritePrivateKey,
  verifyAndDecryptCredential
} from '../crypto/vault.js';
import { createVaultStore } from '../db/index.js';

function getArg(name: string): string | undefined {
  return process.argv.find((a) => a.startsWith(`--${name}=`))?.split('=').slice(1).join('=');
}

async function main() {
  const mode = getArg('mode') ?? 'rewrap';
  const readKey = getArg('read-key');
  const writeKey = getArg('write-key');

  if (!readKey || !writeKey) {
    console.error('Usage: npm run vault:rotate -- --mode=rewrap|compromised --read-key=<KEY> --write-key=<KEY>');
    process.exit(1);
  }

  const store = createVaultStore();
  try {
    const vault = await store.getVaultConfig();
    if (!vault) {
      throw new Error('Vault is not initialized');
    }

    if (mode === 'rewrap') {
      const rotated = await rewrapVaultAccessKeys({
        vault,
        currentReadKey: readKey,
        currentWriteKey: writeKey
      });
      await store.saveVaultConfig(rotated.updatedVault);
      console.log('\n=== ROUTINE ACCESS KEY REWRAP COMPLETE ===');
      console.log(`Vault ID      : ${rotated.updatedVault.vaultId}`);
      console.log(`Key Version   : ${rotated.updatedVault.keyVersion}`);
      console.log(`New Read Key  : ${rotated.newReadKey}`);
      console.log(`New Write Key : ${rotated.newWriteKey}`);
      console.log('==========================================\n');
      return;
    }

    if (mode === 'compromised') {
      const oldRsaPriv = await unwrapReadPrivateKey(vault, readKey);
      // Verify write key is also valid before starting migration
      await unwrapWritePrivateKey(vault, writeKey);

      const newKeyVersion = vault.keyVersion + 1;
      const newSetup = await generateVaultSetup(
        { n: config.scryptN, r: config.scryptR, p: config.scryptP },
        vault.vaultId,
        newKeyVersion
      );
      const newSignPriv = await unwrapWritePrivateKey(newSetup.vaultConfig, newSetup.writeKey);

      const allRecords = await store.listAllCredentials(vault.vaultId);
      const rotatedRecords = allRecords.map((rec) => {
        const plain = verifyAndDecryptCredential({
          vault,
          encryptionPrivateKey: oldRsaPriv,
          record: rec
        });
        const reEncrypted = encryptAndSignCredential({
          vault: newSetup.vaultConfig,
          signingPrivateKey: newSignPriv,
          recordId: rec.id,
          domain: rec.domain,
          loginUrl: rec.loginUrl,
          username: rec.username,
          plaintextPassword: plain,
          version: rec.version + 1
        });
        return {
          ...reEncrypted,
          updatedBy: rec.updatedBy
        };
      });

      await store.replaceRotatedVaultAndCredentials(newSetup.vaultConfig, rotatedRecords);
      await store.appendAuditEvent({
        actorId: null,
        actorEmail: 'cli-rotation',
        action: 'vault.compromised_rotation',
        targetIds: [vault.vaultId],
        targetCount: rotatedRecords.length,
        result: 'success',
        statusCode: 200,
        requestId: crypto.randomUUID()
      });

      console.log('\n=== COMPROMISED KEY PAIR ROTATION COMPLETE ===');
      console.log(`Vault ID         : ${newSetup.vaultConfig.vaultId}`);
      console.log(`New Key Version  : ${newKeyVersion}`);
      console.log(`Migrated Records : ${rotatedRecords.length}`);
      console.log(`New Read Key     : ${newSetup.readKey}`);
      console.log(`New Write Key    : ${newSetup.writeKey}`);
      console.log('==============================================\n');
      return;
    }

    throw new Error(`Unknown mode: ${mode}`);
  } finally {
    store.close?.();
  }
}

main().catch((err) => {
  console.error('Rotation failed:', err instanceof Error ? err.message : err);
  process.exit(1);
});
