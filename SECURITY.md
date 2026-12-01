# Security

## Reporting a vulnerability

Please report it privately, not in a public issue:

- GitHub: **Security → Report a vulnerability** on this repository.
- Email: hello@aithorized.dev, with "security" in the subject.

Include what you found, how to reproduce it and what an attacker gains.

## What matters most here

These packages decide whether an agent's tool call runs. The most serious problems are the ones where a call runs without a verified human approval:

- a decision or policy bundle accepted with a wrong, missing or replayed signature;
- a payload that differs from the one the human signed and still runs;
- an error, timeout or malformed answer that lets the call through instead of blocking it;
- a way for the agent to turn the hook, the proxy or a plugin off from inside its own session, in a setup the docs describe as protected.
