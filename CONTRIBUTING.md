# Contributing

Issues and pull requests are welcome.

## How a pull request lands

This repository is a mirror of the open-source packages in aithorized's main repository, and every sync overwrites its files. A pull request is therefore not merged here with the merge button:

1. You open the pull request here and it is reviewed here.
2. Once approved, a maintainer applies the change in the main repository, with you as the author of the commit.
3. The next sync brings it here, and the pull request is closed with a link to that sync.

## Before you open one

```bash
pnpm install
pnpm typecheck && pnpm lint && pnpm test
```

- A change to hashing, canonical JSON or signature formats needs a test vector in `packages/core/test-vectors` (`pnpm vectors` regenerates them). Other implementations check against those files.
- Everything fails closed: an error, a timeout or an answer that cannot be verified must end with the call not running. A change that adds a path where a call runs without a verified approval will not be accepted.
- Security problems go through [SECURITY.md](SECURITY.md), not a pull request.
