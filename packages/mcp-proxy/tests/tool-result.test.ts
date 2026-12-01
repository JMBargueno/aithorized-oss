import { describe, expect, it } from 'vitest';
import { AithorizedExpiredError, AithorizedRejectedError } from '@aithorized/sdk';
import { rejectedToolResult, withModificationNote } from '../src/index.js';

describe('rejectedToolResult', () => {
  it('maps a rejection to isError with the feedback and status', () => {
    const err = new AithorizedRejectedError('sql.execute', 'Take a backup first.');
    const result = rejectedToolResult(err);
    expect(result.isError).toBe(true);
    expect(result.content[0]?.type).toBe('text');
    expect(result.content[0]?.text).toContain('REJECTED');
    expect(result.content[0]?.text).toContain('Take a backup first.');
    expect(result._meta?.aithorized.status).toBe('REJECTED');
  });

  it('maps expiry and carries the requestId', () => {
    const err = new AithorizedExpiredError('stripe.refund', 'req_123');
    const result = rejectedToolResult(err);
    expect(result.isError).toBe(true);
    expect(result._meta?.aithorized.status).toBe('EXPIRED');
    expect(result._meta?.aithorized.requestId).toBe('req_123');
    expect(result.content[0]?.text).toContain('not executed');
  });
});

describe('withModificationNote', () => {
  it('prepends a note listing the changed fields before the upstream content', () => {
    const upstream = { content: [{ type: 'text', text: 'Refunded 200.00 EUR' }] };
    const result = withModificationNote(upstream, ['/amount'], { chargeId: 'c', amount: 45000 }, { chargeId: 'c', amount: 20000 }) as {
      content: { type: string; text: string }[];
    };
    expect(result.content).toHaveLength(2);
    expect(result.content[0]?.text).toContain('modifications: /amount changed from 45000 to 20000');
    expect(result.content[1]?.text).toBe('Refunded 200.00 EUR');
  });

  it('preserves non-content upstream fields (structuredContent)', () => {
    const upstream = { content: [], structuredContent: { ok: true } };
    const result = withModificationNote(upstream, ['/x'], { x: 1 }, { x: 2 }) as Record<string, unknown>;
    expect(result.structuredContent).toEqual({ ok: true });
  });
});
