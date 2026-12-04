import { config } from '../config.js';
import { generateVaultSetup } from '../crypto/vault.js';
import { createVaultStore } from '../db/index.js';

async function main() {
  const store = createVaultStore();
  try {
    const existing = await store.getVaultConfig();
    if (existing) {
      console.log(`Vault already initialized (vaultId=${existing.vaultId}, keyVersion=${existing.keyVersion}).`);
    } else {
      console.log(`Generating RSA-3072 + Ed25519 vault with scrypt(N=${config.scryptN}, r=${config.scryptR}, p=${config.scryptP})...`);
      const setup = await generateVaultSetup({
        n: config.scryptN,
        r: config.scryptR,
        p: config.scryptP
      });
      await store.saveVaultConfig(setup.vaultConfig);

      console.log('\n=== TRUSTED VAULT SETUP COMPLETE ===');
      console.log('Store these keys offline in separate custodian locations. They are NOT saved in the database.\n');
      console.log(`Vault ID  : ${setup.vaultConfig.vaultId}`);
      console.log(`Read Key  : ${setup.readKey}`);
      console.log(`Write Key : ${setup.writeKey}`);
      console.log('====================================\n');
    }

    // Optional initial admin bootstrap via CLI args: --admin-email=... --admin-password=...
    const emailArg = process.argv.find((a) => a.startsWith('--admin-email='))?.split('=')[1];
    const passArg = process.argv.find((a) => a.startsWith('--admin-password='))?.split('=')[1];

    if (emailArg) {
      const users = await store.listUsers();
      if (users.some((u) => u.email === emailArg.trim().toLowerCase())) {
        console.log(`Admin user ${emailArg} already exists.`);
      } else {
        const invited = await store.inviteUser({
          email: emailArg,
          role: 'admin',
          password: passArg
        });
        console.log(`Created admin user: ${invited.user.email}`);
        if (invited.temporaryPassword) {
          console.log(`Temporary password: ${invited.temporaryPassword}`);
        }
      }
    }
  } finally {
    store.close?.();
  }
}

main().catch((err) => {
  console.error('Vault setup failed:', err instanceof Error ? err.message : err);
  process.exit(1);
});
