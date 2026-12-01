import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { resolveHookPackage } from '../src/main.js';

/**
 * The real boundary of a system install, on Linux as root in a throwaway container (tests/system/e2e.sh). Opt in with
 * AITHORIZED_DOCKER_E2E=1 (needs Docker and the node:22-bookworm-slim image); unit tests cover the logic elsewhere.
 */
const CLI_PKG = fileURLToPath(new URL('..', import.meta.url)).replace(/\\/g, '/');
const HOOK_PKG = resolveHookPackage().packageDir.replace(/\\/g, '/');

describe.skipIf(process.env.AITHORIZED_DOCKER_E2E !== '1')('system install end to end (Docker, Linux)', () => {
  it('install, doctor, tamper attempts, hostile environment, uninstall', () => {
    const r = spawnSync('docker', ['run', '--rm', '-v', `${CLI_PKG}:/src/cli:ro`, '-v', `${HOOK_PKG}:/src/hook:ro`, 'node:22-bookworm-slim', 'sh', '/src/cli/tests/system/e2e.sh'], {
      encoding: 'utf8',
      timeout: 300_000
    });
    if (r.status !== 0) console.error(r.stdout, r.stderr);
    expect(r.stdout).toContain('E2E OK');
    expect(r.status).toBe(0);
  }, 320_000);
});
