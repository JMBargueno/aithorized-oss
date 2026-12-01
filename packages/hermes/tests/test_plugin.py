"""Tests for the aithorized Hermes Agent plugin. Run: node scripts/test.mjs (or python -m unittest discover -s tests)."""

import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import aithorized  # noqa: E402

HOOK_BIN = os.path.abspath(os.path.join(HERE, "..", "..", "hook", "bin", "hook.js"))


def completed(stdout="", stderr="", code=0):
    return subprocess.CompletedProcess(args=[], returncode=code, stdout=stdout, stderr=stderr)


def runner(result, seen=None):
    def run(cmd, **kwargs):
        if seen is not None:
            seen.append((cmd, kwargs))
        if isinstance(result, Exception):
            raise result
        return result

    return run


def no_secrets(_name):
    return None


class Decisions(unittest.TestCase):
    def call(self, result, **kw):
        hook = aithorized.make_pre_tool_call(command="aithorized-hook generic", run=runner(result), secret=no_secrets)
        return hook(tool_name="terminal", args={"command": "ls"}, task_id="t1", **kw)

    def test_allow_and_paused_give_no_directive(self):
        self.assertIsNone(self.call(completed('{"decision":"allow"}\n')))
        self.assertIsNone(self.call(completed('{"decision":"none"}\n')))

    def test_modify_passes_the_approved_args(self):
        result = self.call(completed(json.dumps({"decision": "modify", "args": {"command": "ls -la"}})))
        self.assertEqual(result, {"action": "modify", "args": {"command": "ls -la"}})

    def test_deny_blocks_with_the_reason(self):
        result = self.call(completed(json.dumps({"decision": "deny", "reason": "[aithorized] Rejected. Feedback: no"})))
        self.assertEqual(result, {"action": "block", "message": "[aithorized] Rejected. Feedback: no"})

    def test_every_failure_blocks(self):
        failures = [
            completed(stderr="[aithorized] The hook could not decide on this call (x). It was not executed.\n", code=2),
            completed(code=1),
            completed(stdout="not json"),
            completed(stdout=""),
            completed(stdout='{"decision":"maybe"}'),
            completed(stdout='{"decision":"modify","args":[1]}'),
            FileNotFoundError("aithorized-hook"),
            subprocess.TimeoutExpired(cmd="aithorized-hook", timeout=1),
        ]
        for failure in failures:
            with self.subTest(failure=repr(failure)):
                result = self.call(failure)
                self.assertEqual(result["action"], "block")
                self.assertTrue(result["message"].startswith("[aithorized]"))

    def test_payload_and_secrets_reach_the_hook(self):
        seen = []
        secrets = {"AITHORIZED_AGENT_KEY": "ak_test", "AITHORIZED_AGENT_ID": "agt_1"}
        hook = aithorized.make_pre_tool_call(run=runner(completed('{"decision":"allow"}'), seen), secret=secrets.get, budget_seconds=42)
        hook(tool_name="write_file", args={"path": "a.txt"}, session_id="s1", task_id="t1", turn_id="x")
        cmd, kwargs = seen[0]
        self.assertEqual(json.loads(kwargs["input"]), {"tool_name": "write_file", "args": {"path": "a.txt"}, "session_id": "s1"})
        self.assertEqual(kwargs["env"]["AITHORIZED_AGENT_KEY"], "ak_test")
        self.assertEqual(kwargs["timeout"], 42)
        # The hook gets the budget as its host timeout, so it decides before this process would be killed.
        self.assertEqual(cmd[-3:], ["generic", "--timeout", "42"])

    def test_an_explicit_timeout_in_the_command_is_kept(self):
        seen = []
        hook = aithorized.make_pre_tool_call(command="aithorized-hook generic --timeout 300", run=runner(completed('{"decision":"allow"}'), seen), secret=no_secrets)
        hook(tool_name="terminal", args={})
        self.assertEqual(seen[0][0][-3:], ["generic", "--timeout", "300"])


class RealSubprocess(unittest.TestCase):
    """Real processes: a fake hook that never answers, and the real aithorized-hook."""

    def test_a_hook_that_never_answers_is_killed_and_the_call_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            slow = os.path.join(tmp, "slow.py")
            with open(slow, "w") as f:
                f.write("import time\ntime.sleep(30)\nprint('{\"decision\":\"allow\"}')\n")
            hook = aithorized.make_pre_tool_call(command=f'"{sys.executable}" "{slow}"', budget_seconds=1, secret=no_secrets)
            result = hook(tool_name="terminal", args={"command": "rm -rf /"})
        self.assertEqual(result["action"], "block")
        self.assertIn("No human decision arrived in time", result["message"])

    @unittest.skipUnless(os.path.exists(os.path.join(os.path.dirname(HOOK_BIN), "..", "dist", "hook.mjs")), "build @aithorized/hook first")
    def test_real_aithorized_hook_without_config_blocks(self):
        env_backup = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("AITHORIZED_")}
        try:
            hook = aithorized.make_pre_tool_call(command=f'node "{HOOK_BIN}" generic', budget_seconds=30, secret=no_secrets)
            result = hook(tool_name="terminal", args={"command": "ls"})
        finally:
            os.environ.update(env_backup)
        self.assertEqual(result["action"], "block")
        self.assertIn("AITHORIZED_AGENT_KEY is required", result["message"])


class Register(unittest.TestCase):
    def test_registers_pre_tool_call_and_never_raises(self):
        class Ctx:
            def __init__(self, config):
                self.config, self.hooks = config, {}

            def get_config(self, key, default=None):
                if self.config is None:
                    raise RuntimeError("no config store")
                return self.config.get(key, default)

            def register_hook(self, name, callback):
                self.hooks[name] = callback

        for config in ({}, None, {"decision_budget_seconds": 120, "hook_command": "npx --no-install aithorized-hook generic"}):
            with self.subTest(config=config):
                ctx = Ctx(config)
                aithorized.register(ctx)
                self.assertIn("pre_tool_call", ctx.hooks)


if __name__ == "__main__":
    unittest.main()
