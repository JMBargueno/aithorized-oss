import { describe, expect, it } from 'vitest';
import { redactForPreview, REDACTED_VALUE, payloadHash } from '../src/index.js';

describe('payload redaction (T-16)', () => {
  it('redacts secret-looking keys by default', () => {
    const result = redactForPreview({ chargeId: 'ch_1', password: 'hunter2', apiKey: 'sk_live_123' });
    const paths = new Map(result.fields.map((f) => [f.path, f]));
    expect(paths.get('/password')?.value).toBe(REDACTED_VALUE);
    expect(paths.get('/password')?.redacted).toBe(true);
    expect(paths.get('/apiKey')?.value).toBe(REDACTED_VALUE);
    expect(paths.get('/chargeId')?.value).toBe('ch_1');
    expect(paths.get('/chargeId')?.redacted).toBeUndefined();
  });

  it('does not expand the children of a redacted object', () => {
    const result = redactForPreview({ secret: { a: 1, b: { c: 2 } }, visible: 1 });
    const paths = result.fields.map((f) => f.path);
    expect(paths).toContain('/secret');
    expect(paths).not.toContain('/secret/a');
    expect(paths).not.toContain('/secret/b/c');
    expect(result.redactedPaths).toContain('/secret');
  });

  it('redacts by explicit JSON pointer', () => {
    const result = redactForPreview({ account: '4111111111111111', note: 'ok' }, { paths: ['/account'] });
    const field = result.fields.find((f) => f.path === '/account')!;
    expect(field.value).toBe(REDACTED_VALUE);
    expect(field.redacted).toBe(true);
  });

  it('redacts string values matching a regex', () => {
    const result = redactForPreview(
      { note: 'use card 4111 1111 1111 1111 for testing' },
      { valueRegexes: ['\\b4111 \\d{4} \\d{4} \\d{4}\\b'] }
    );
    expect(result.redactedPaths).toEqual(['/note']);
  });

  it('truncates long values in the preview', () => {
    const result = redactForPreview({ long: 'x'.repeat(300) }, { maxValueLength: 100 });
    const field = result.fields.find((f) => f.path === '/long')!;
    expect(field.value.length).toBeLessThanOrEqual(101); // head + ellipsis + tail
    expect(field.value).toContain('…');
  });

  it('the hash is computed over the full unredacted payload (the preview is display-only)', () => {
    const payload = { chargeId: 'ch_1', password: 'hunter2' };
    const original = payloadHash(payload);
    redactForPreview(payload);
    // Redaction must never mutate the executable payload.
    expect(payloadHash(payload)).toBe(original);
    const redactedCopy = { chargeId: 'ch_1', password: REDACTED_VALUE };
    expect(payloadHash(redactedCopy)).not.toBe(original);
  });

  it('throws on an invalid value regex', () => {
    expect(() => redactForPreview({ a: 1 }, { valueRegexes: ['(' ] })).toThrowError(/valueRegex/);
  });

  it('redacts secret keys case-insensitively and redacts common secret tokens in values (PG-06)', () => {
    const result = redactForPreview({
      PASSWORD: 'secret',
      API_KEY: 'abc',
      Authorization: 'Basic xyz',
      Cookie: 'sid=123',
      cmd1: 'curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig" https://api.example.com',
      cmd2: 'export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
      cmd3: 'echo "-----BEGIN PRIVATE KEY-----\\nabc"',
      safe: 'ls -la /workspace'
    });
    const paths = new Map(result.fields.map((f) => [f.path, f]));
    expect(paths.get('/PASSWORD')?.value).toBe(REDACTED_VALUE);
    expect(paths.get('/API_KEY')?.value).toBe(REDACTED_VALUE);
    expect(paths.get('/Authorization')?.value).toBe(REDACTED_VALUE);
    expect(paths.get('/Cookie')?.value).toBe(REDACTED_VALUE);
    expect(paths.get('/cmd1')?.value).toBe(REDACTED_VALUE);
    expect(paths.get('/cmd2')?.value).toBe(REDACTED_VALUE);
    expect(paths.get('/cmd3')?.value).toBe(REDACTED_VALUE);
    expect(paths.get('/safe')?.value).toBe('ls -la /workspace');
  });
});
