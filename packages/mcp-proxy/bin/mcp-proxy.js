#!/usr/bin/env node
// aithorized-mcp-proxy — launch the MCP proxy.
//
// Runs the bundled build (dist/cli.mjs, from `npm run build`) in this process, with every dependency inlined:
// the installed package needs only Node. argv and the environment pass straight through (the environment is
// where the downstream credentials live, for credential isolation).
//
// If the bundle is missing or the arguments are wrong, the proxy does not start, so the MCP client gets no tools.
const fail = (message) => {
  process.stderr.write(`[aithorized-mcp-proxy] ${message}\n`);
  process.exit(1);
};
const text = (err) => (err && err.message ? err.message : String(err));

let cli;
try {
  cli = await import('../dist/cli.mjs');
} catch (err) {
  fail(`could not load the proxy (${text(err)}). In a checkout, run the package's build first.`);
}
try {
  cli.runCli(process.argv.slice(2));
} catch (err) {
  fail(text(err));
}
