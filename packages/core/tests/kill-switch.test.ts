import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ignoredLocalPauseNotice } from '../src/kill-switch.js';

/** docs/05 T-30: a local switch the agent can write must not pause the guardrail; it only earns a notice. */
describe('local kill-switch is ignored (T-30)', () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aithorized-ks-'));
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  it('says nothing when there is no file and no variable', () => {
    expect(ignoredLocalPauseNotice(root, {})).toBeUndefined();
  });

  it('flags "enabled": false in the project, without pausing anything', () => {
    writeFileSync(join(root, '.aithorized.json'), JSON.stringify({ enabled: false, profile: 'balanced' }));
    expect(ignoredLocalPauseNotice(root, {})).toMatch(/is ignored.*app/);
  });

  it('flags a file in a folder above the project (the lookup walks up)', () => {
    writeFileSync(join(root, '.aithorized.json'), JSON.stringify({ enabled: false }));
    const nested = join(root, 'a', 'b');
    mkdirSync(nested, { recursive: true });
    expect(ignoredLocalPauseNotice(nested, {})).toMatch(/is ignored/);
  });

  it('flags AITHORIZED_ENABLED=false and =0', () => {
    expect(ignoredLocalPauseNotice(root, { AITHORIZED_ENABLED: 'false' })).toMatch(/AITHORIZED_ENABLED=false is ignored/);
    expect(ignoredLocalPauseNotice(root, { AITHORIZED_ENABLED: '0' })).toMatch(/is ignored/);
  });

  it('says nothing for enabled: true, other values or a corrupt file', () => {
    writeFileSync(join(root, '.aithorized.json'), JSON.stringify({ enabled: true }));
    expect(ignoredLocalPauseNotice(root, {})).toBeUndefined();
    writeFileSync(join(root, '.aithorized.json'), JSON.stringify({ enabled: 'false' }));
    expect(ignoredLocalPauseNotice(root, {})).toBeUndefined();
    writeFileSync(join(root, '.aithorized.json'), '{ not json');
    expect(ignoredLocalPauseNotice(root, {})).toBeUndefined();
  });
});
