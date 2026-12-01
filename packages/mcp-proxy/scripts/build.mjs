// Bundle the MCP broker and its agent-side bridge into dist/, with every dependency inlined, so the agent container
// runs them with Node alone: no tsx loader and no src/ or node_modules tree (docs/05 T-38).
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';

const common = {
  absWorkingDir: fileURLToPath(new URL('..', import.meta.url)),
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  legalComments: 'none',
  banner: { js: "import { createRequire as __azRequire } from 'node:module'; const require = __azRequire(import.meta.url);" },
  logLevel: 'warning'
};

// dist/cli.mjs is what the published `aithorized-mcp-proxy` command runs (bin/mcp-proxy.js).
await build({ ...common, entryPoints: ['src/cli.ts'], outfile: 'dist/cli.mjs' });
await build({ ...common, entryPoints: ['src/broker-cli.ts'], outfile: 'dist/broker.mjs' });
await build({ ...common, entryPoints: ['src/connect.ts'], outfile: 'dist/connect.mjs' });
