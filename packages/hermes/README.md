# aithorized for Hermes Agent

Python plugin (`aithorized/`: `plugin.yaml` + `__init__.py`) that registers a `pre_tool_call` hook and, for each tool
call, runs `aithorized-hook generic` from `@aithorized/hook`, which does all the policy and signature work. Anything
but a well-formed decision blocks the call.

Docs: https://docs.aithorized.dev/integrations/hermes

Install: `npm install -g @aithorized/hook @aithorized/cli`, save the dashboard env block to `./agent.env`, run `aithorized install --hermes --env-file ./agent.env` (add `--systemd` for `hermes-serve` / `hermes-gateway`), `rm ./agent.env`, `hermes plugins enable aithorized`, and verify with `aithorized doctor --hermes`.

Tests: `npm test` (runs `python -m unittest` with python3, python or `uv run`).
