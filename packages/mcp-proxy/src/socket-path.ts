import { join } from 'node:path';
import process from 'node:process';

/** The socket the broker listens on for a server (a named pipe on Windows, where the broker runs only in tests). */
export function socketPath(socketDir: string, name: string): string {
  const path = join(socketDir, `${name}.sock`);
  return process.platform === 'win32' ? `\\\\?\\pipe\\${path}` : path;
}
