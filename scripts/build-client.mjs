import fs from 'node:fs';
import path from 'node:path';
import * as esbuild from 'esbuild';

const outDir = path.resolve('dist/client');
const assetsDir = path.join(outDir, 'assets');
fs.mkdirSync(assetsDir, { recursive: true });

await esbuild.build({
  entryPoints: ['src/client/main.tsx'],
  bundle: true,
  minify: true,
  sourcemap: false,
  format: 'esm',
  target: ['es2022'],
  outfile: path.join(assetsDir, 'app.js'),
  jsx: 'automatic',
  define: {
    'process.env.NODE_ENV': '"production"'
  }
});

const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Blog Password Manager</title>
    <link rel="stylesheet" href="/assets/app.css" />
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/assets/app.js"></script>
  </body>
</html>
`;

fs.writeFileSync(path.join(outDir, 'index.html'), html, 'utf8');
console.log('Built React client to dist/client');
