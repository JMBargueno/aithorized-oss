import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { main } from '../src/main.js';

const temps: string[] = [];

afterEach(() => {
  while (temps.length > 0) {
    rmSync(temps.pop()!, { recursive: true, force: true });
  }
});

describe('CLI policy & packs commands', () => {
  it('lists policy packs in JSON format', async () => {
    const lines: string[] = [];
    const code = await main(['packs', 'list', '--json'], (l) => lines.push(l));
    expect(code).toBe(0);
    const parsed = JSON.parse(lines.join('\n')) as Array<{ id: string }>;
    expect(parsed.map((p) => p.id)).toContain('coding-agent');
  });

  it('applies a policy pack to a JSON file and tests a command against it', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'aithorized-cli-policy-'));
    temps.push(dir);
    const policyPath = join(dir, 'policy.json');

    const applyLines: string[] = [];
    const applyCode = await main(['packs', 'apply', '--pack', 'coding-agent', '--policy', policyPath], (l) => applyLines.push(l));
    expect(applyCode).toBe(0);
    expect(applyLines.join('\n')).toContain('added 4 rules');

    const saved = JSON.parse(readFileSync(policyPath, 'utf8')) as { rules: Array<{ id: string }> };
    expect(saved.rules.length).toBe(4);

    const testLines: string[] = [];
    const testCode = await main(
      ['policy', 'test', '--policy', policyPath, '--tool', 'bash', '--command', 'git push --force origin main', '--json'],
      (l) => testLines.push(l)
    );
    expect(testCode).toBe(0);
    const explanation = JSON.parse(testLines.join('\n')) as { result: { effect: string; ruleId: string } };
    expect(explanation.result.effect).toBe('REQUIRE_APPROVAL');
    expect(explanation.result.ruleId).toBe('pack-coding-high-git-force');
  });
});
