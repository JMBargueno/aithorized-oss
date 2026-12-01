// Bundle the CLI into one file, dist/cli.mjs, with its code inlined so bin/aithorized.js runs with Node alone.
import { build } from 'esbuild';
import { cpSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

await build({
  absWorkingDir: root,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  legalComments: 'none',
  // Inlined CommonJS dependencies may still call require() for Node built-ins.
  banner: { js: "import { createRequire as __azRequire } from 'node:module'; const require = __azRequire(import.meta.url);" },
  define: { __AITHORIZED_VERSION__: JSON.stringify(version) },
  entryPoints: ['src/main.ts'],
  outfile: 'dist/cli.mjs',
  logLevel: 'warning'
});

// Bundle the Hermes Agent Python plugin so `aithorized install --hermes` works from the npm package alone.
const hermesSrc = join(root, '..', 'hermes', 'aithorized');
const hermesDest = join(root, 'dist', 'hermes', 'aithorized');
if (existsSync(hermesSrc)) {
  mkdirSync(hermesDest, { recursive: true });
  for (const file of ['__init__.py', 'plugin.yaml']) {
    cpSync(join(hermesSrc, file), join(hermesDest, file));
  }
}
