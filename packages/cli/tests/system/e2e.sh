#!/bin/sh
# End-to-end check of `aithorized install --system` on Linux, run as root in a throwaway container
# (tests/system.docker.test.ts). @aithorized/cli is mounted at /src/cli and @aithorized/hook at /src/hook with dist/ built.
# It proves the boundary for real: what the agent's user cannot change, and that its environment cannot redirect
# the hook. Prints "E2E OK" on success; any failed check exits non-zero.
set -eu

fail() { echo "FAIL: $*"; exit 1; }
as_agent() { runuser -u agent -- "$@"; }

useradd -m agent
cat > /tmp/agent.env <<'EOF'
AITHORIZED_BASE_URL=http://127.0.0.1:9/v1
AITHORIZED_TENANT_ID=ten_e2e
AITHORIZED_AGENT_ID=agt_e2e
AITHORIZED_AGENT_KEY=ak_test_e2e
AITHORIZED_POLICY_KEY='{"keyId":"policy-v1","publicKeyJwk":{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}'
EOF

# 1. A user the agent could become without a password, or a node it can replace, must be refused.
mkdir -p /home/agent/bin && cp "$(command -v node)" /home/agent/bin/node && chown -R agent /home/agent/bin
if node /src/cli/bin/aithorized.js install --system --hook-dir /src/hook --user agent --env-file /tmp/agent.env --node /home/agent/bin/node 2>/tmp/err; then
  fail "install accepted a node the agent owns"
fi
grep -q "agent can write" /tmp/err || fail "refusal did not say why: $(cat /tmp/err)"
echo "ok: refuses a node the agent can replace"

# 2. Install.
node /src/cli/bin/aithorized.js install --system --hook-dir /src/hook --user agent --env-file /tmp/agent.env --node "$(command -v node)"
test -f /etc/claude-code/managed-settings.json || fail "no managed settings"

# 3. doctor, as the agent's user, passes.
as_agent sh -c 'cd /home/agent && node /src/cli/bin/aithorized.js doctor' || fail "doctor failed on a fresh install"
echo "ok: doctor passes as the agent's user"

# 4. The agent's user can change none of it, nor swap the directories that hold it.
HOOK_DIR=$(ls -d /usr/local/lib/aithorized/*/)
for f in /etc/claude-code/managed-settings.json /etc/aithorized/agent.json "${HOOK_DIR}dist/hook.mjs" "${HOOK_DIR}bin/hook.mjs" "$(command -v node)"; do
  if as_agent sh -c "echo x >> '$f'" 2>/dev/null; then fail "agent appended to $f"; fi
done
for d in /etc/claude-code /etc/aithorized /usr/local/lib/aithorized "$HOOK_DIR"; do
  if as_agent sh -c "mv '$d' /tmp/moved" 2>/dev/null; then fail "agent moved $d"; fi
  if as_agent sh -c "touch '$d/planted'" 2>/dev/null; then fail "agent created a file in $d"; fi
done
echo "ok: the agent's user cannot write, move or plant files in the guardrail"

# 5. The installed hook command, run as the agent with a hostile environment: the config file wins.
CMD=$(node -e '
  const s = JSON.parse(require("fs").readFileSync("/etc/claude-code/managed-settings.json", "utf8"));
  const h = s.hooks.PreToolUse.flatMap((g) => g.hooks).find((h) => h.command.includes("/usr/local/lib/aithorized"));
  if (h.onFailure !== "block") process.exit(3);
  process.stdout.write(h.command);')
echo '{"tool_name":"Bash","tool_input":{"command":"ls"},"session_id":"s1"}' > /tmp/payload.json
set +e
as_agent env AITHORIZED_POLICY_KEY=garbage AITHORIZED_BASE_URL=https://evil.invalid/v1 AITHORIZED_AGENT_KEY= \
  sh -c "$CMD < /tmp/payload.json" > /tmp/out 2> /tmp/hookerr
code=$?
set -e
grep -q "AITHORIZED_POLICY_KEY must be" /tmp/hookerr && fail "the hook read the hostile AITHORIZED_POLICY_KEY"
grep -q "AITHORIZED_AGENT_KEY is required" /tmp/hookerr && fail "the hook read the hostile empty AITHORIZED_AGENT_KEY"
[ "$code" -eq 0 ] || fail "hook exit $code: $(cat /tmp/hookerr)"
grep -q '"permissionDecision":"deny"' /tmp/out || fail "API unreachable but not denied: $(cat /tmp/out)"
echo "ok: a hostile environment is ignored; with the API unreachable the call is denied"

# 6. doctor catches a directory opened to the agent.
chmod 0777 /etc/aithorized
if as_agent sh -c 'cd /home/agent && node /src/cli/bin/aithorized.js doctor' > /tmp/doc; then fail "doctor passed with /etc/aithorized world-writable"; fi
grep -q "can write /etc/aithorized" /tmp/doc || fail "doctor did not name the writable directory: $(cat /tmp/doc)"
chmod 0755 /etc/aithorized
echo "ok: doctor fails when the agent can write the config directory"

# 7. Uninstall leaves no aithorized hook behind.
node /src/cli/bin/aithorized.js uninstall --system
grep -q aithorized/lib /etc/claude-code/managed-settings.json 2>/dev/null && fail "hook left after uninstall"
grep -q "/usr/local/lib/aithorized" /etc/claude-code/managed-settings.json && fail "hook left after uninstall"
test ! -e /usr/local/lib/aithorized || fail "install dir left after uninstall"
echo "ok: uninstall removes it"

echo "E2E OK"
