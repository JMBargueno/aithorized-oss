// Bundle the plugin into dist/index.js with @aithorized/sdk, core and hook inlined, so OpenClaw loads one file.
// `openclaw/*` stays external: the host provides it at run time (peer dependency).
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';

await build({
  absWorkingDir: fileURLToPath(new URL('..', import.meta.url)),
  entryPoints: ['src/index.ts'],
  outfile: 'dist/index.js',
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  external: ['openclaw', 'openclaw/*'],
  legalComments: 'none',
  banner: { js: "import { createRequire as __azRequire } from 'node:module'; const require = __azRequire(import.meta.url);" },
  logLevel: 'warning'
});
