# @aithorized/openclaw

OpenClaw plugin for aithorized: a `before_tool_call` policy hook. Every tool call is checked against your signed
policy and, when a rule says so, waits for a signed human approval on a phone. Fail closed.

Docs: https://docs.aithorized.dev/integrations/openclaw

- `src/guard-hook.ts`: the handler (pure, tested without OpenClaw).
- `src/plugin.ts`: config (plugin config, then `AITHORIZED_*`), registration, fail-closed when unconfigured.
- `src/index.ts`: the `definePluginEntry` entry OpenClaw loads (`openclaw` is provided by the host at run time).
- `npm run build` bundles everything but `openclaw/*` into `dist/index.js`.

Requires raising OpenClaw's wait for the hook: `plugins.entries.aithorized.hooks.timeouts.before_tool_call: 600000`.
