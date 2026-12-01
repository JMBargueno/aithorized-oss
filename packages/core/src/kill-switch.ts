/**
 * The local kill-switch of spec 005, kept only to explain why it no longer works.
 *
 * `.aithorized.json` with `"enabled": false` (in the project or any folder above it) and `AITHORIZED_ENABLED=false`
 * used to pause the guardrail. Both live where the agent's own user can write, so a prompt-injected agent could
 * switch its guardrail off (docs/05 T-30). Pausing is now a STRONG-signed action from an OWNER or ADMIN phone,
 * carried in the signed policy bundle (see policy/pause.ts). The file and the variable are ignored: the hook,
 * proxy and SDK only print the notice below so a human who set them knows where pausing went.
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

export const KILL_SWITCH_FILE = '.aithorized.json';
export const KILL_SWITCH_ENV = 'AITHORIZED_ENABLED';

const NOTICE =
  'is ignored: a local file or variable can no longer pause aithorized, because the agent could change it. ' +
  'Pause from the aithorized app (OWNER or ADMIN), which signs it. The guardrail stays ON.';

/** Walk up from `start` to the filesystem root and return the first `.aithorized.json` found, or undefined. */
export function findKillSwitchFile(start: string): string | undefined {
  let dir = resolve(start);
  for (;;) {
    const candidate = join(dir, KILL_SWITCH_FILE);
    if (existsSync(candidate)) return candidate;
    const parent = dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

/**
 * A notice to print when a local switch asks to pause (`AITHORIZED_ENABLED=false|0`, or the nearest
 * `.aithorized.json` with `"enabled": false`), or undefined. Never changes whether the guardrail runs.
 */
export function ignoredLocalPauseNotice(cwd: string = process.cwd(), env: NodeJS.ProcessEnv = process.env): string | undefined {
  const raw = env[KILL_SWITCH_ENV]?.trim().toLowerCase();
  if (raw === 'false' || raw === '0') return `[aithorized] ${KILL_SWITCH_ENV}=${raw} ${NOTICE}`;
  const file = findKillSwitchFile(cwd);
  if (file === undefined) return undefined;
  try {
    const parsed = JSON.parse(readFileSync(file, 'utf8')) as unknown;
    if (parsed !== null && typeof parsed === 'object' && (parsed as { enabled?: unknown }).enabled === false) {
      return `[aithorized] "enabled": false in ${file} ${NOTICE}`;
    }
  } catch {
    // An unreadable file pauses nothing either.
  }
  return undefined;
}
