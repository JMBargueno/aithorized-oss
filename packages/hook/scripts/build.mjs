// Bundle the hook into one file, dist/hook.mjs, with every dependency inlined (@aithorized/sdk, core, …).
// At run time the hook then needs only Node: no tsx loader and no src/ or node_modules tree that an agent with
// file access could edit to change what the hook decides (docs/05-threat-model.md, T-26).
// dist/admin.mjs is the `aithorized` admin command (install --system, doctor, uninstall).
import { build } from 'esbuild';
import { cpSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const common = {
  absWorkingDir: root,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  legalComments: 'none',
  // Inlined CommonJS dependencies may still call require() for Node built-ins.
  banner: { js: "import { createRequire as __azRequire } from 'node:module'; const require = __azRequire(import.meta.url);" },
  define: { __AITHORIZED_VERSION__: JSON.stringify(version) },
  logLevel: 'warning'
};

await build({ ...common, entryPoints: ['src/cli.ts'], outfile: 'dist/hook.mjs' });
await build({ ...common, entryPoints: ['src/admin/main.ts'], outfile: 'dist/admin.mjs' });

// Bundle the Hermes Agent Python plugin so `aithorized install --hermes` works from the npm package alone.
const hermesSrc = join(root, '..', 'hermes', 'aithorized');
const hermesDest = join(root, 'dist', 'hermes', 'aithorized');
if (existsSync(hermesSrc)) {
  mkdirSync(hermesDest, { recursive: true });
  for (const file of ['__init__.py', 'plugin.yaml']) {
    cpSync(join(hermesSrc, file), join(hermesDest, file));
  }
}
