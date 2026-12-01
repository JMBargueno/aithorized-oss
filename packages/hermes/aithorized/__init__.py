"""aithorized for Hermes Agent.

Registers a ``pre_tool_call`` hook. For every tool call it runs ``aithorized-hook generic`` (the npm package
``@aithorized/hook``), which checks the signed policy, waits for a signed human approval on a phone when a rule says
so, verifies it, and answers with one decision. The verification lives in that one place; this file only translates.

Fail closed: if the hook cannot start, fails, times out or answers anything but a well-formed decision, the call is
blocked. Hermes must give the hook time to wait for a human: set ``plugins.hook_callback_timeout: 600`` in
config.yaml (the default 30 s blocks every call that needs an approval).
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from typing import Any, Callable, Optional

#: Hermes waits at most 600 s for a pre_tool_call callback; we give up 10 s earlier so the denial is ours.
DEFAULT_BUDGET_SECONDS = 590
DEFAULT_COMMAND = "aithorized-hook generic"
ENV_KEYS = (
    "AITHORIZED_AGENT_KEY",
    "AITHORIZED_AGENT_ID",
    "AITHORIZED_TENANT_ID",
    "AITHORIZED_POLICY_KEY",
    "AITHORIZED_BASE_URL",
    "AITHORIZED_ENVIRONMENT",
    "AITHORIZED_SESSION_ID",
    "AITHORIZED_TOOLS_JSON",
)


def _block(message: str) -> dict:
    return {"action": "block", "message": message}


def _secret(name: str) -> Optional[str]:
    """Secrets declared in plugin.yaml (requires_env) come from Hermes's secret scope, then the environment."""
    try:
        from agent.secret_scope import get_secret  # type: ignore[import-not-found]

        value = get_secret(name)
        if value:
            return value
    except Exception:
        pass
    return os.environ.get(name)


def resolve_command(command: str) -> list:
    """Split the configured command and resolve its program on PATH (or common user npm-global/local bin dirs)."""
    windows = os.name == "nt"
    # Non-POSIX splitting keeps Windows backslashes, but also the quotes around a token: drop those.
    parts = [p[1:-1] if windows and len(p) >= 2 and p[0] == p[-1] == '"' else p for p in shlex.split(command, posix=not windows)]
    if not parts:
        raise ValueError("empty hook command")
    found = shutil.which(parts[0])
    if not found and not windows and os.path.sep not in parts[0]:
        # Systemd user services (e.g. hermes-serve) often run with a minimal PATH that omits user npm-global bins.
        for directory in ("~/.npm-global/bin", "~/.local/bin", "/usr/local/bin"):
            candidate = os.path.join(os.path.expanduser(directory), parts[0])
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                found = candidate
                break
    if found:
        parts[0] = found
    return parts


def make_pre_tool_call(
    command: str = DEFAULT_COMMAND,
    budget_seconds: float = DEFAULT_BUDGET_SECONDS,
    run: Callable[..., Any] = subprocess.run,
    secret: Callable[[str], Optional[str]] = _secret,
) -> Callable[..., Optional[dict]]:
    """Build the pre_tool_call callback. Returns None (no directive: the call runs), a modify or a block."""

    def pre_tool_call(tool_name: str = "", args: Optional[dict] = None, session_id: Optional[str] = None, **_kwargs: Any) -> Optional[dict]:
        payload: dict = {"tool_name": tool_name, "args": args if isinstance(args, dict) else {}}
        if session_id:
            payload["session_id"] = session_id
        env = dict(os.environ)
        for key in ENV_KEYS:
            value = secret(key)
            if value:
                env[key] = value
        try:
            argv = resolve_command(command)
            # The hook decides 10 s before this budget, so it answers before we would kill it (docs/05 T-33).
            if not any(a == "--timeout" or a.startswith("--timeout=") for a in argv):
                argv += ["--timeout", str(int(budget_seconds))]
            proc = run(
                argv,
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=budget_seconds,
                env=env,
            )
        except subprocess.TimeoutExpired:
            return _block("[aithorized] No human decision arrived in time. The action was not executed.")
        except (OSError, ValueError) as err:
            return _block(f"[aithorized] The approval hook could not start ({err}). The action was not executed.")

        if proc.returncode != 0:
            detail = (proc.stderr or "").strip().splitlines()
            reason = detail[-1] if detail else f"exit code {proc.returncode}"
            return _block(reason if reason.startswith("[aithorized]") else f"[aithorized] {reason}. The action was not executed.")

        try:
            decision = json.loads((proc.stdout or "").strip().splitlines()[-1])
        except (ValueError, IndexError):
            return _block("[aithorized] The approval hook gave no readable decision. The action was not executed.")

        kind = decision.get("decision") if isinstance(decision, dict) else None
        if kind in ("allow", "none"):
            return None
        if kind == "modify" and isinstance(decision.get("args"), dict):
            return {"action": "modify", "args": decision["args"]}
        if kind == "deny":
            reason = decision.get("reason")
            return _block(reason if isinstance(reason, str) and reason else "[aithorized] The action was not executed.")
        return _block("[aithorized] The approval hook gave an unknown decision. The action was not executed.")

    return pre_tool_call


def register(ctx: Any) -> None:
    """Called once by Hermes at startup. Never raises: a plugin that failed to load would leave the agent unguarded."""
    command = DEFAULT_COMMAND
    budget = float(DEFAULT_BUDGET_SECONDS)
    try:
        configured = ctx.get_config("hook_command", default=None)
        if isinstance(configured, str) and configured.strip():
            command = configured
        seconds = ctx.get_config("decision_budget_seconds", default=None)
        if isinstance(seconds, (int, float)) and 1 <= seconds <= DEFAULT_BUDGET_SECONDS:
            budget = float(seconds)
    except Exception:
        pass
    ctx.register_hook("pre_tool_call", make_pre_tool_call(command=command, budget_seconds=budget))
