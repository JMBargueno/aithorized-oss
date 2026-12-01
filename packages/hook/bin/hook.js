#!/usr/bin/env node
// aithorized-hook — the Claude Code PreToolUse hook.
//
// Runs the bundled build (dist/hook.mjs, from `npm run build`) in this process.
//
// Fail closed: Claude Code blocks a tool call only on exit code 2, and lets it run on any other failure. The
// bundle turns its own errors into exit 2; this catch covers the bundle being missing or failing to load.
import('../dist/hook.mjs')
  .then((hook) => hook.main(process.argv.slice(2)))
  .catch((err) => {
    process.stderr.write(`[aithorized] The hook could not start (${err && err.message ? err.message : err}). The call was not executed.\n`);
    process.exit(2);
  });
