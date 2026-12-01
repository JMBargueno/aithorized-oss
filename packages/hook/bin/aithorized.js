#!/usr/bin/env node
// aithorized — administer a system install: `install --system`, `doctor`, `uninstall --system`.
import('../dist/admin.mjs')
  .then((admin) => admin.main(process.argv.slice(2)))
  .then((code) => process.exit(code))
  .catch((err) => {
    process.stderr.write(`aithorized: ${err && err.message ? err.message : err}\n`);
    process.exit(1);
  });
