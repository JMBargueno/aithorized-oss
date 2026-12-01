import { join, posix } from 'node:path';

/**
 * Where a system install lives (docs/05 T-28, T-29). Claude Code reads managed settings from a fixed system path
 * (code.claude.com/docs/en/managed-settings); the hook and its agent config go to root-owned directories next to it.
 * Linux and macOS only: Windows is covered by the container template for now.
 */
export interface SystemPaths {
  managedSettings: string;
  installRoot: string;
  configFile: string;
}

export function systemPaths(platform: NodeJS.Platform): SystemPaths {
  if (platform === 'linux') {
    return {
      managedSettings: '/etc/claude-code/managed-settings.json',
      installRoot: '/usr/local/lib/aithorized',
      configFile: '/etc/aithorized/agent.json'
    };
  }
  if (platform === 'darwin') {
    return {
      managedSettings: '/Library/Application Support/ClaudeCode/managed-settings.json',
      installRoot: '/Library/Application Support/aithorized/lib',
      configFile: '/Library/Application Support/aithorized/agent.json'
    };
  }
  throw new Error(
    `a system install is not supported on ${platform} yet: run the agent in the container template instead (docs.aithorized.dev/integrations/claude-code)`
  );
}

/** Map a system path under a test root (so tests can run the real install code against a temporary directory). */
export function under(root: string | undefined, systemPath: string): string {
  return root ? join(root, systemPath) : systemPath;
}

/** `path` and every directory above it, up to `/`. */
export function chainOf(path: string): string[] {
  const out: string[] = [];
  let current = posix.normalize(path);
  for (;;) {
    out.push(current);
    const parent = posix.dirname(current);
    if (parent === current) return out;
    current = parent;
  }
}
