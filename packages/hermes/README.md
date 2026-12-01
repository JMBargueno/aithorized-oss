# aithorized for Hermes Agent

Python plugin (`aithorized/`: `plugin.yaml` + `__init__.py`) that registers a `pre_tool_call` hook and, for each tool
call, runs `aithorized-hook generic` from `@aithorized/hook`, which does all the policy and signature work. Anything
but a well-formed decision blocks the call.

Docs: https://docs.aithorized.dev/integrations/hermes

Install: copy `aithorized/` into `~/.hermes/plugins/`, `hermes plugins enable aithorized`, and set
`plugins.hook_callback_timeout: 600` in Hermes's `config.yaml`.

Tests: `npm test` (runs `python -m unittest` with python3, python or `uv run`).
