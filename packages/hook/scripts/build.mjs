// Bundle the hook into one file, dist/hook.mjs, with every dependency inlined (@aithorized/sdk, core, …).
// At run time the hook then needs only Node: no tsx loader and no src/ or node_modules tree that an agent with
// file access could edit to change what the hook decides (docs/05-threat-model.md, T-26).
import { build } from 'esbuild';
import { readFileSync } from 'node:fs';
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
  entryPoints: ['src/cli.ts'],
  outfile: 'dist/hook.mjs',
  logLevel: 'warning'
});
