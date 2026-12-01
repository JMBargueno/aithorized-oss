// Run the Python tests with the first interpreter found: python3, python, then `uv run` (Windows without Python).
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const cwd = fileURLToPath(new URL('..', import.meta.url));
const args = ['-m', 'unittest', 'discover', '-s', 'tests', '-v'];
const candidates = [
  ['python3', args],
  ['python', args],
  ['uv', ['run', '--no-project', '--python', '3.12', 'python', ...args]]
];
for (const [cmd, cmdArgs] of candidates) {
  const probe = spawnSync(cmd, cmd === 'uv' ? ['--version'] : ['-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'], { encoding: 'utf8', shell: false });
  if (probe.status !== 0) continue;
  const r = spawnSync(cmd, cmdArgs, { cwd, stdio: 'inherit' });
  process.exit(r.status ?? 1);
}
console.error('No Python 3.9+ found (python3, python or uv).');
process.exit(1);
