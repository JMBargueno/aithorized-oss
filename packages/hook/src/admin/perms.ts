import { execFileSync } from 'node:child_process';
import { existsSync, realpathSync, statSync } from 'node:fs';
import { chainOf } from './platform.js';

/** The user the agent runs as: who must NOT be able to change the guardrail. */
export interface Principal {
  name: string;
  uid: number;
  gids: number[];
}

export interface StatLike {
  uid: number;
  gid: number;
  mode: number;
}

/** POSIX write permission for `who` on a file or directory with these owner, group and mode bits. */
export function writableBy(st: StatLike, who: Principal): boolean {
  if (who.uid === 0) return true;
  if (st.uid === who.uid) return (st.mode & 0o200) !== 0;
  if (who.gids.includes(st.gid)) return (st.mode & 0o020) !== 0;
  return (st.mode & 0o002) !== 0;
}

export interface FsProbe {
  exists(path: string): boolean;
  stat(path: string): StatLike;
  realpath(path: string): string;
}

export const realFs: FsProbe = {
  exists: (p) => existsSync(p),
  stat: (p) => {
    const s = statSync(p);
    return { uid: s.uid, gid: s.gid, mode: s.mode };
  },
  realpath: (p) => realpathSync(p)
};

/**
 * Every existing path among `paths` and the directories above them that `who` can write. Writing a parent directory
 * is enough to swap the file inside it (rename), so the whole chain must be closed. Symlinks are resolved first.
 */
export function writableInChain(paths: string[], who: Principal, fs: FsProbe = realFs): string[] {
  const offenders = new Set<string>();
  for (const path of paths) {
    const target = fs.exists(path) ? fs.realpath(path) : path;
    for (const link of chainOf(target)) {
      if (!fs.exists(link)) continue;
      if (writableBy(fs.stat(link), who)) offenders.add(link);
    }
  }
  return [...offenders];
}

/** Look up a user's uid and groups with `id` (Linux and macOS). */
export function principalFor(name: string): Principal {
  const uid = Number(execFileSync('id', ['-u', name], { encoding: 'utf8' }).trim());
  const gids = execFileSync('id', ['-G', name], { encoding: 'utf8' })
    .trim()
    .split(/\s+/)
    .map(Number)
    .filter((n) => Number.isInteger(n));
  if (!Number.isInteger(uid)) throw new Error(`unknown user: ${name}`);
  return { name, uid, gids };
}
