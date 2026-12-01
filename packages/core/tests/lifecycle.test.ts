import { describe, expect, it } from 'vitest';
import {
  createLocalDeadline,
  shouldRetryCreate,
  awaitResolutionBeforeDeadline,
  CLOCK_SKEW_ALLOWANCE_MS
} from '../src/index.js';

const T0 = Date.parse('2026-11-27T10:20:00.120Z');
const T0_ISO = new Date(T0).toISOString();

describe('local deadline (fail-closed backstop)', () => {
  it('deadline = expiresAt + 5 s clock skew allowance', () => {
    const deadline = createLocalDeadline(T0_ISO);
    expect(deadline.deadlineMs).toBe(T0 + CLOCK_SKEW_ALLOWANCE_MS);
  });

  it('expired boundary semantics', () => {
    const deadline = createLocalDeadline(T0_ISO);
    expect(deadline.expired(T0 + CLOCK_SKEW_ALLOWANCE_MS - 1)).toBe(false);
    expect(deadline.expired(T0 + CLOCK_SKEW_ALLOWANCE_MS)).toBe(true);
    expect(deadline.msRemaining(T0)).toBe(CLOCK_SKEW_ALLOWANCE_MS);
    expect(deadline.msRemaining(T0 + 100000)).toBe(0);
  });

  it('throws on an invalid expiresAt', () => {
    expect(() => createLocalDeadline('not-a-date')).toThrowError(/invalid expiresAt/);
  });

  it('resolution before the deadline wins', async () => {
    const d = createLocalDeadline(new Date(Date.now() + 1000).toISOString());
    const result = await awaitResolutionBeforeDeadline(Promise.resolve('APPROVED'), d);
    expect(result).toEqual({ resolved: true, value: 'APPROVED' });
  });

  it('deadline before resolution -> expired (nothing executed)', async () => {
    // clockSkewAllowanceMs: 0 keeps this test fast (no 5 s skew wait).
    const d = createLocalDeadline(new Date(Date.now() + 50).toISOString(), { clockSkewAllowanceMs: 0 });
    const result = await awaitResolutionBeforeDeadline(new Promise(() => {}), d);
    expect(result).toEqual({ resolved: false, expired: true });
  });

  it('already-past deadline -> expired immediately', async () => {
    // expiresAt far enough in the past that even the 5 s skew is past.
    const d = createLocalDeadline(new Date(Date.now() - CLOCK_SKEW_ALLOWANCE_MS - 1000).toISOString());
    const result = await awaitResolutionBeforeDeadline(Promise.resolve('LATE'), d);
    expect(result).toEqual({ resolved: false, expired: true });
  });
});

describe('create retry policy (docs/03 section 7)', () => {
  const now = 1_000_000;
  const deadline = 2_000_000;

  it('allows up to 3 attempts within the deadline', () => {
    expect(shouldRetryCreate(1, now, deadline)).toBe(true);
    expect(shouldRetryCreate(2, now, deadline)).toBe(true);
    expect(shouldRetryCreate(3, now, deadline)).toBe(false);
  });

  it('stops retrying once the deadline passes', () => {
    expect(shouldRetryCreate(1, deadline + 1, deadline)).toBe(false);
  });
});
