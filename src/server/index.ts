import { createApp } from './app.js';
import { config } from './config.js';
import { createVaultStore } from './db/index.js';

const store = createVaultStore();
const app = createApp(store);

app.listen(config.port, () => {
  console.log(
    `Blog Password Manager API listening on http://localhost:${config.port} (store: ${store.mode})`
  );
});
