import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Shared test vector loading (checklist C-03).
 *
 * The backend (NestJS) and the mobile app MUST import these same JSON
 * files in CI and assert byte-identical results. The core test suite
 * already does this.
 */

const VECTORS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'test-vectors');

export function listVectorFiles(): string[] {
  return readdirSync(VECTORS_DIR)
    .filter((f) => f.endsWith('.json'))
    .sort();
}

export function vectorPath(name: string): string {
  if (!/^[a-z0-9-]+$/.test(name)) throw new Error(`invalid vector name: ${name}`);
  return join(VECTORS_DIR, `${name}.json`);
}

export function loadVector<T = unknown>(name: string): T {
  return JSON.parse(readFileSync(vectorPath(name), 'utf8')) as T;
}
