import {
  CLOCK_SKEW_ALLOWANCE_MS,
  activePause,
  createLocalDeadline,
  evaluatePolicy,
  jcs,
  payloadHash,
  redactForPreview,
  runPreviewProviders,
  shouldRetryCreate,
  toolMatches,
  verifyDecisionBundle,
  type EffectivePolicy,
  type EditableField,
  type EvalInput,
  type EvalResult,
  type LocalDeadline,
  type PreviewProvider,
  type RedactionConfig,
  type RiskLevel
} from '@aithorized/core';
import { ignoredLocalPauseNotice } from '@aithorized/core/kill-switch';
import { randomUUID } from 'node:crypto';
import {
  AithorizedCircuitBrokenError,
  AithorizedDeniedError,
  AithorizedExpiredError,
  AithorizedHttpError,
  AithorizedKillSwitchError,
  AithorizedSuspendedError,
  AithorizedRejectedError,
  AithorizedVerificationError,
  AithorizedWaitTooLongError,
  isRetryableCreateError,
  type PermissionHint
} from './errors.js';
import { PolicySource } from './policy-source.js';
import { ObservationQueue } from './observations.js';
import { HttpTransport, type AithorizedTransport } from './transport.js';
import type {
  AithorizedConfig,
  AgentEvent,
  CreateRequestBody,
  CreateResult,
  DryRunPreview,
  GuardOutcome,
  Observation
} from './types.js';
import { toCorePinnedKeys } from './types.js';

/** Kept equal to package.json's version: sent to the backend in `X-Aithorized-SDK` and `X-Aithorized-Client`. */
const SDK_VERSION = '0.4.2';
const DEFAULT_BASE_URL = 'https://api.aithorized.dev/v1';

export interface GuardCallOptions {
  /** Adapter dry-run preview (trusted, docs/02 section 3.5 step 3). */
  dryRun?: (args: unknown) => DryRunPreview | Promise<DryRunPreview>;
  /** Pluggable client-side PreviewProviders used when `dryRun` is omitted. */
  previewProviders?: PreviewProvider[];
  /** LLM-authored reason, rendered as untrusted data (never affects policy). */
  reason?: string;
  environment?: string;
  sessionId?: string;
  editableFields?: EditableField[];
  /** Bypass the policy bundle cache for this call. */
  forcePolicyRefresh?: boolean;
  /** Per-call override of `AithorizedConfig.maxWaitMs`. */
  maxWaitMs?: number;
}

export interface WithApprovalConfig {
  /** Verified tool identifier (set by the integration, not the LLM). */
  action: string;
  /** Editable fields the approver may modify (docs/03 section 2.1). */
  editableFields?: EditableField[];
}

function toRecord(value: unknown): Record<string, unknown> {
  if (value && typeof value === 'object' && !Array.isArray(value)) return value as Record<string, unknown>;
  return {};
}

function argShape(value: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of Object.keys(toRecord(value))) {
    const v = toRecord(value)[key];
    if (Array.isArray(v)) out[key] = 'array';
    else if (v === null) out[key] = 'null';
    else out[key] = typeof v;
  }
  return out;
}

function secretKeyNames(config?: RedactionConfig): string[] {
  return config?.keyGlobs ?? ['*password*', '*secret*', '*token*', '*credential*', '*apiKey*', '*api_key*', '*privateKey*'];
}

/** Shallow redacted sample of first-level args (docs/03 section 2.5). */
function buildSample(value: unknown, config?: RedactionConfig): Record<string, unknown> {
  const record = toRecord(value);
  const globs = secretKeyNames(config);
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(record)) {
    const v = record[key];
    if (globs.some((g) => toolMatches(g, key))) {
      out[key] = '[REDACTED]';
    } else if (typeof v === 'string' && v.length > 120) {
      out[key] = `${v.slice(0, 120)}…`;
    } else {
      out[key] = v;
    }
  }
  return out;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function valuesEqual(a: unknown, b: unknown): boolean {
  try {
    return jcs(a) === jcs(b);
  } catch {
    return a === b;
  }
}

function escapePointer(segment: string): string {
  return segment.replace(/~/g, '~0').replace(/\//g, '~1');
}

/** Deepest JSON-pointer paths that differ between two values. */
function collectChangedPaths(a: unknown, b: unknown, prefix: string, out: string[]): void {
  if (isPlainObject(a) && isPlainObject(b)) {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const key of keys) {
      if (!(key in a) || !(key in b) || !valuesEqual(a[key], b[key])) {
        collectChangedPaths(a[key], b[key], `${prefix}/${escapePointer(key)}`, out);
      }
    }
    return;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) {
      out.push(prefix);
      return;
    }
    for (let i = 0; i < a.length; i++) {
      if (!valuesEqual(a[i], b[i])) collectChangedPaths(a[i], b[i], `${prefix}/${i}`, out);
    }
    return;
  }
  if (!valuesEqual(a, b)) out.push(prefix);
}

function simpleOutcome<TArgs>(args: TArgs, degraded: boolean, decision: 'ALLOW' | 'OBSERVE'): GuardOutcome {
  const outcome: GuardOutcome = { decision, finalArgs: args, degraded };
  return outcome;
}

function buildObservation(
  nowMs: number,
  tool: string,
  args: unknown,
  redaction: RedactionConfig | undefined,
  environment: string | undefined,
  ruleId: string | undefined
): Observation {
  const observation: Observation = {
    ts: new Date(nowMs).toISOString(),
    tool,
    argsShape: argShape(args),
    sample: buildSample(args, redaction)
  };
  if (environment) observation.environment = environment;
  if (ruleId) observation.wouldMatchRuleId = ruleId;
  return observation;
}

/**
 * The aithorized SDK client (docs/02 section 3.2).
 *
 * `guard` evaluates local policy and, when approval is required, runs the
 * full fail-closed lifecycle and returns the verified final args.
 * `withApproval` wraps a function so it only runs with the approved args.
 */
export class Aithorized {
  private readonly transport: AithorizedTransport;
  private readonly policySource: PolicySource;
  private readonly observations: ObservationQueue;
  private readonly now: () => number;
  private readonly redaction: RedactionConfig | undefined;
  private readonly clockSkewAllowanceMs: number;
  /**
   * Local monotonic consumption of auto-rules, keyed `${policyVersion}:${autoRuleId}`.
   * `evaluatePolicy` trusts the `uses` field signed in the bundle, which the
   * server never advances in place; this counter enforces `maxUses` so a
   * re-served same-version bundle cannot reset the budget (fail-closed).
   */
  private readonly autoRuleUses = new Map<string, number>();
  private readonly sessionTaints = new Map<string, Map<string, number>>();
  private readonly policyWatchAbort: AbortController | null = null;

  constructor(private readonly config: AithorizedConfig) {
    this.now = config.now ?? (() => Date.now());
    this.clockSkewAllowanceMs = config.clockSkewAllowanceMs ?? CLOCK_SKEW_ALLOWANCE_MS;
    this.redaction = config.redaction;
    this.transport =
      config.transport ??
      new HttpTransport({
        baseUrl: config.baseUrl ?? DEFAULT_BASE_URL,
        agentKey: config.agentKey,
        sdkVersion: SDK_VERSION,
        ...(config.traceparent ? { traceparent: config.traceparent } : {}),
        ...(config.fetchImpl ? { fetchImpl: config.fetchImpl } : {}),
        onPolicyVersion: (version) => this.policySource.invalidate(version)
      });
    this.policySource = new PolicySource(
      this.transport,
      config.pinnedPolicyKey ?? null,
      config.localPolicy ?? null,
      this.now,
      config.policyRefreshMs
    );
    this.observations = new ObservationQueue(this.transport, config.agentId, 5000, this.now);
    // The local kill-switch of spec 005 no longer pauses anything (docs/05 T-30): say so to whoever set it.
    const notice = ignoredLocalPauseNotice();
    if (notice) process.stderr.write(`${notice}
`);
    if (config.livePolicyUpdates && this.transport.policyEvents) {
      this.policyWatchAbort = new AbortController();
      void this.watchPolicyEvents(this.policyWatchAbort.signal);
    }
  }

  /** Force an immediate re-fetch and verification of the signed policy bundle. */
  async refreshPolicy(): Promise<void> {
    this.policySource.invalidate();
    await this.policySource.getEffective(true);
  }

  /** Release background resources (e.g. the live policy SSE subscription) and flush pending observations. */
  close(): void {
    this.policyWatchAbort?.abort();
    void this.observations.flush();
  }

  /** Background SSE listener for policy invalidations (only active when `livePolicyUpdates` is enabled). */
  private async watchPolicyEvents(signal: AbortSignal): Promise<void> {
    const policyEvents = this.transport.policyEvents;
    if (!policyEvents) return;
    let backoffMs = 1_000;
    const maxBackoffMs = 30_000;

    while (!signal.aborted) {
      try {
        for await (const ev of policyEvents.call(this.transport, signal)) {
          if (signal.aborted) return;
          backoffMs = 1_000;
          if (ev.event === 'policy.updated') {
            const version =
              ev.data && typeof ev.data === 'object' && typeof (ev.data as { version?: unknown }).version === 'number'
                ? (ev.data as { version: number }).version
                : undefined;
            this.policySource.invalidate(version);
            void this.policySource.getEffective(true).catch(() => {});
          }
        }
      } catch (err) {
        if (signal.aborted) return;
        if (err instanceof AithorizedHttpError && (err.status === 401 || err.status === 403)) {
          this.policySource.invalidate();
          return;
        }
      }
      if (signal.aborted) return;
      const jitter = Math.floor(Math.random() * 500);
      await sleepAbortable(backoffMs + jitter, signal);
      backoffMs = Math.min(backoffMs * 2, maxBackoffMs);
    }
  }

  /**
   * Evaluate policy for a tool call and run the lifecycle if approval is
   * required. Resolves to the verified outcome when the action may
   * proceed; throws (fail-closed) when it must not.
   */
  async guard<TArgs = Record<string, unknown>>(
    action: string,
    args: TArgs,
    options: GuardCallOptions = {}
  ): Promise<GuardOutcome> {
    const effective = await this.policySource.getEffective(options.forcePolicyRefresh);
    const nowMs = this.now();
    // A human-signed pause from the verified bundle (never from a degraded policy).
    const pause = activePause(effective, this.config.agentId, nowMs);
    if (pause && (!pause.mode || pause.mode === 'PASSTHROUGH')) {
      return { decision: 'PAUSED', finalArgs: args, degraded: false, pausedUntil: pause.until };
    }
    const effectiveForEval = this.effectiveWithLocalUses(effective);
    const environment = options.environment ?? this.config.environment;
    const sessionId = options.sessionId ?? this.config.sessionId;
    const activeTaints = sessionId ? this.activeSessionTaints(sessionId, nowMs) : [];
    const evalInput: EvalInput = {
      tool: action,
      args: toRecord(args),
      agentId: this.config.agentId,
      nowMs,
      ...(activeTaints.length > 0 ? { activeTaints } : {})
    };
    if (environment) evalInput.environment = environment;
    const result = evaluatePolicy(effectiveForEval, evalInput, {});
    if (sessionId && result.addedTaints && result.addedTaints.length > 0) {
      this.recordSessionTaints(sessionId, result.addedTaints, nowMs);
    }

    switch (result.effect) {
      case 'ALLOW':
        if (result.reason === 'AUTO_RULE' && result.autoRuleId) {
          this.recordAutoRuleUse(effective.version, result.autoRuleId);
        }
        return simpleOutcome(args, result.degraded === true, 'ALLOW');
      case 'OBSERVE':
        this.observations.record(
          buildObservation(nowMs, action, args, this.redaction, environment, result.ruleId)
        );
        return simpleOutcome(args, result.degraded === true, 'OBSERVE');
      case 'DENY':
        if (result.reason === 'KILL_SWITCH') throw new AithorizedKillSwitchError(action);
        if (result.reason === 'CIRCUIT_BREAKER') throw new AithorizedCircuitBrokenError(action);
        throw new AithorizedDeniedError(action, result.ruleId, permissionHintFor(args, result));
      case 'REQUIRE_APPROVAL':
        if (pause?.mode === 'AUTO_DENY') {
          throw new AithorizedDeniedError(action, 'auto-deny');
        }
        if (pause?.mode === 'AUTO_APPROVE' && (result.riskLevel !== 'CRITICAL' || pause.includeCritical === true)) {
          return simpleOutcome(args, false, 'ALLOW');
        }
        return this.approvalFlow<TArgs>(action, args, options, result, effective);
    }
  }

  /**
   * Wrap a function so it only runs with human-approved (or modified)
   * arguments. Resolves to the function's result on approval; throws the
   * matching fail-closed error on rejection/expiry/etc.
   */
  withApproval<TArgs = Record<string, unknown>, TResult = unknown>(
    approvalConfig: WithApprovalConfig,
    fn: (args: TArgs) => Promise<TResult> | TResult,
    options: GuardCallOptions = {}
  ): (args: TArgs) => Promise<TResult> {
    return async (args: TArgs): Promise<TResult> => {
      const callOptions: GuardCallOptions = { ...options };
      const editableFields = options.editableFields ?? approvalConfig.editableFields;
      if (editableFields) callOptions.editableFields = editableFields;
      const outcome = await this.guard<TArgs>(approvalConfig.action, args, callOptions);
      const startedMs = this.now();
      try {
        const result = await fn(outcome.finalArgs as TArgs);
        if (outcome.requestId) {
          await this.reportSafe(outcome.requestId, {
            executed: true,
            finalPayloadHash: payloadHash(outcome.finalArgs),
            outcome: 'SUCCESS',
            durationMs: this.now() - startedMs
          });
        }
        return result;
      } catch (err) {
        if (outcome.requestId) {
          await this.reportSafe(outcome.requestId, {
            executed: true,
            finalPayloadHash: payloadHash(outcome.finalArgs),
            outcome: 'FAILURE',
            durationMs: this.now() - startedMs,
            errorCode: err instanceof Error ? err.message : String(err)
          });
        }
        throw err;
      }
    };
  }

  /** Flush pending Shadow-Mode observations (audit only, never blocks). */
  async flushObservations(): Promise<void> {
    await this.observations.flush();
  }

  private async reportSafe(requestId: string, report: Parameters<AithorizedTransport['reportExecution']>[1]): Promise<void> {
    try {
      await this.transport.reportExecution(requestId, report);
    } catch {
      // Reporting is audit-only; a failure must never affect the outcome.
    }
  }

  private recordAutoRuleUse(version: number | undefined, autoRuleId: string): void {
    const key = `${version ?? 0}:${autoRuleId}`;
    this.autoRuleUses.set(key, (this.autoRuleUses.get(key) ?? 0) + 1);
  }

  /**
   * Project this SDK instance's auto-rule consumption into the policy's `uses`
   * fields so `evaluatePolicy` enforces `maxUses`. Only rules with a finite
   * `maxUses` and non-zero local consumption are rewritten; the original policy
   * object is returned when nothing has been consumed.
   */
  private activeSessionTaints(sessionId: string, nowMs: number): string[] {
    const map = this.sessionTaints.get(sessionId);
    if (!map) return [];
    const active: string[] = [];
    for (const [taint, expiresAt] of map.entries()) {
      if (expiresAt > nowMs) active.push(taint);
      else map.delete(taint);
    }
    return active;
  }

  private recordSessionTaints(sessionId: string, taints: readonly string[], nowMs: number, ttlMs = 15 * 60 * 1000): void {
    let map = this.sessionTaints.get(sessionId);
    if (!map) {
      map = new Map<string, number>();
      this.sessionTaints.set(sessionId, map);
    }
    const expiresAt = nowMs + ttlMs;
    for (const taint of taints) map.set(taint, expiresAt);
  }

  private effectiveWithLocalUses(effective: EffectivePolicy): EffectivePolicy {
    const autoRules = effective.autoRules;
    if (!autoRules.length) return effective;
    const version = effective.version ?? 0;
    let changed = false;
    const projected = autoRules.map((rule) => {
      if (rule.maxUses === undefined) return rule;
      const local = this.autoRuleUses.get(`${version}:${rule.id}`) ?? 0;
      if (local === 0) return rule;
      changed = true;
      return { ...rule, uses: (rule.uses ?? 0) + local };
    });
    return changed ? { ...effective, autoRules: projected } : effective;
  }

  private async approvalFlow<TArgs>(
    action: string,
    args: TArgs,
    options: GuardCallOptions,
    result: EvalResult,
    effective: EffectivePolicy
  ): Promise<GuardOutcome> {
    const payloadHashValue = payloadHash(args);
    const preview = redactForPreview(args, this.redaction ?? {});
    let dryRunPreview: DryRunPreview | null = null;
    if (options.dryRun) {
      dryRunPreview = await options.dryRun(args);
    } else if (options.previewProviders && options.previewProviders.length > 0) {
      const vp = await runPreviewProviders(options.previewProviders, action, toRecord(args));
      if (vp) {
        dryRunPreview = { kind: vp.kind, title: vp.title, summary: vp } as unknown as DryRunPreview;
      }
    }
    const editableFields = options.editableFields ?? [];

    const ttlSeconds = result.ttlSeconds ?? effective.defaults.ttlSeconds;
    // The host may kill this process at its own timeout and then run the call (docs/05 T-33): never wait past it.
    const maxWaitMs = options.maxWaitMs ?? this.config.maxWaitMs;
    if (maxWaitMs !== undefined && ttlSeconds * 1000 > maxWaitMs) throw new AithorizedWaitTooLongError(action, ttlSeconds, maxWaitMs);
    const startedMs = this.now();
    const approversRequired = result.approversRequired ?? 1;
    const riskLevel: RiskLevel = result.riskLevel ?? 'HIGH';
    const idempotencyKey = randomUUID();
    const sessionId = options.sessionId ?? this.config.sessionId;

    const policy: CreateRequestBody['policy'] = {};
    if (result.ruleId) policy.ruleId = result.ruleId;
    if (effective.version !== undefined) policy.version = effective.version;

    const context: Record<string, unknown> = { framework: 'sdk' };
    const environment = options.environment ?? this.config.environment;
    if (environment) context.environment = environment;

    const body: CreateRequestBody = {
      agentId: this.config.agentId,
      ...(sessionId ? { sessionId } : {}),
      action,
      payload: args,
      payloadHash: payloadHashValue,
      payloadPreview: { redactedPaths: preview.redactedPaths, fields: preview.fields },
      dryRunPreview,
      diffPreview: null,
      editableFields,
      ...(options.reason ? { reason: options.reason } : {}),
      riskLevel,
      approversRequired,
      ttlSeconds,
      policy,
      context
    };

    // Create with retry on 5xx within the estimated deadline, same Idempotency-Key.
    const estimatedDeadlineMs = this.now() + ttlSeconds * 1000 + this.clockSkewAllowanceMs;
    let create: CreateResult;
    for (let attempt = 1; ; attempt++) {
      try {
        create = await this.transport.createRequest(body, idempotencyKey);
        break;
      } catch (err) {
        if (isRetryableCreateError(err) && shouldRetryCreate(attempt, this.now(), estimatedDeadlineMs)) continue;
        throw this.mapCreateFailure(err, action);
      }
    }

    // createLocalDeadline adds the skew allowance, so cap expiresAt that much before the integration's limit.
    let expiresAt = create.expiresAt;
    if (maxWaitMs !== undefined) {
      const capMs = startedMs + maxWaitMs - this.clockSkewAllowanceMs;
      if (Date.parse(expiresAt) > capMs) expiresAt = new Date(capMs).toISOString();
    }
    const deadline = createLocalDeadline(expiresAt, { clockSkewAllowanceMs: this.clockSkewAllowanceMs, now: this.now });
    const terminal = await this.waitForTerminal(create.id, deadline);
    const hint = permissionHintFor(args, result);
    if (terminal.event === 'expired') throw new AithorizedExpiredError(action, create.id, hint);
    if (terminal.event === 'killed') throw new AithorizedKillSwitchError(action, create.id);

    const bundle = await this.transport.decisionBundle(create.id);
    if (bundle.status === 'REJECTED') throw new AithorizedRejectedError(action, bundle.rejectionFeedback ?? '', create.id);
    if (bundle.status === 'EXPIRED') throw new AithorizedExpiredError(action, create.id, hint);
    if (bundle.status === 'CIRCUIT_BROKEN') throw new AithorizedCircuitBrokenError(action, create.id);
    if (bundle.status !== 'APPROVED' && bundle.status !== 'MODIFIED_APPROVED') {
      throw new AithorizedVerificationError(action, 'BAD_STATUS', create.id);
    }

    const verification = verifyDecisionBundle(bundle, {
      originalPayload: args,
      editableFields,
      approversRequired: create.approversRequired,
      riskLevel,
      tenantId: this.config.tenantId,
      requestId: create.id,
      // C-07: with a pinned server key, only a directory signed by it (for this tenant) is trusted.
      ...(this.config.pinnedPolicyKey
        ? {
            pinnedDirectoryKey: toCorePinnedKeys(this.config.pinnedPolicyKey)
          }
        : {})
    });
    if (!verification.ok) throw new AithorizedVerificationError(action, verification.error.code, create.id);

    const modifiedPaths: string[] = [];
    collectChangedPaths(args, verification.finalPayload, '', modifiedPaths);
    const decision = bundle.status === 'MODIFIED_APPROVED' ? 'MODIFIED_APPROVED' : 'APPROVED';
    const outcome: GuardOutcome = {
      decision,
      finalArgs: verification.finalPayload,
      requestId: create.id,
      degraded: result.degraded === true
    };
    if (effective.version !== undefined) outcome.policyVersion = effective.version;
    if (decision === 'MODIFIED_APPROVED') outcome.modifiedPaths = modifiedPaths;
    return outcome;
  }

  /** Wait for a terminal SSE event (resolved/killed) or the local deadline. */
  private async waitForTerminal(requestId: string, deadline: LocalDeadline): Promise<AgentEvent | { event: 'expired' }> {
    let lastEventId: string | undefined;
    for (;;) {
      if (deadline.expired()) return { event: 'expired' };
      // The stream is raced against the deadline: a connection that stalls without data or end must not keep the
      // caller waiting past it (a hook killed by its host at that point lets the call run, docs/05 T-33).
      const iterator = this.transport.events(requestId, lastEventId)[Symbol.asyncIterator]();
      const consume = async (): Promise<AgentEvent | undefined> => {
        try {
          for (;;) {
            const next = await iterator.next();
            if (next.done) return undefined;
            const event = next.value;
            if (event.id) lastEventId = event.id;
            if (event.event === 'resolved' || event.event === 'killed') return event;
          }
        } catch {
          return undefined; // Connection dropped: reconnect with the last seen event id.
        }
      };
      const outcome = await Promise.race([consume(), deadline.wait().then(() => 'deadline' as const)]);
      if (outcome === 'deadline') {
        void iterator.return?.(undefined)?.catch(() => {});
        return { event: 'expired' };
      }
      if (outcome) return outcome;
      // Stream ended without a terminal event: wait out the deadline, then
      // loop (which returns expired once the deadline has passed).
      await deadline.wait();
    }
  }

  /** Map a create failure to the SDK error it should surface (docs/03 §7). */
  private mapCreateFailure(err: unknown, action: string): AithorizedHttpError | AithorizedCircuitBrokenError | AithorizedKillSwitchError | AithorizedSuspendedError {
    if (err instanceof AithorizedHttpError) {
      if (err.code === 'CIRCUIT_BROKEN') return new AithorizedCircuitBrokenError(action);
      if (err.code === 'KILL_SWITCH_ACTIVE') return new AithorizedKillSwitchError(action);
      if (err.code === 'TENANT_SUSPENDED') return new AithorizedSuspendedError(action);
    }
    if (err instanceof AithorizedHttpError) return err;
    return new AithorizedHttpError(0, 'UNAVAILABLE', `create request failed: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function permissionHintFor(args: unknown, result: EvalResult): PermissionHint {
  const argKeys = args !== null && typeof args === 'object' && !Array.isArray(args) ? Object.keys(args) : undefined;
  return {
    reason: result.reason,
    ...(result.ruleId ? { ruleId: result.ruleId } : {}),
    ...(result.riskLevel ? { riskLevel: result.riskLevel } : {}),
    ...(argKeys && argKeys.length > 0 ? { argKeys } : {}),
    ...(result.degraded ? { degraded: true } : {})
  };
}

function sleepAbortable(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}
