import type { PolicyBundle } from '@aithorized/core';
import type {
  AgentEvent,
  CreateRequestBody,
  CreateResult,
  DecisionBundle,
  ExecutionReport,
  ObservationsBatch
} from './types.js';
import { AithorizedHttpError } from './errors.js';

/**
 * Transport abstraction between the SDK and the aithorized API
 * (docs/03). The HTTP implementation uses global `fetch`; tests inject a
 * mock. Every failure path throws an `AithorizedHttpError` (or, for the
 * decision bundle / SSE, the caller treats the error as fail-closed).
 */
export interface AithorizedTransport {
  /** POST /v1/requests. The idempotency key is reused across retries. */
  createRequest(body: CreateRequestBody, idempotencyKey: string): Promise<CreateResult>;
  /** GET /v1/requests/{id}/events (SSE). Yields parsed events until the stream ends. */
  events(requestId: string, lastEventId?: string): AsyncGenerator<AgentEvent, void, unknown>;
  /** GET /v1/requests/{id}/decision-bundle. */
  decisionBundle(requestId: string): Promise<DecisionBundle>;
  /** POST /v1/requests/{id}/execution (audit only). */
  reportExecution(requestId: string, report: ExecutionReport): Promise<void>;
  /** GET /v1/policies/bundle. Returns null on 404. */
  policyBundle(): Promise<PolicyBundle | null>;
  /** GET /v1/policies/events (SSE). Yields policy invalidation hints until closed or aborted. */
  policyEvents?(signal?: AbortSignal): AsyncGenerator<AgentEvent, void, unknown>;
  /** POST /v1/observations (Shadow Mode, batch). */
  observations(batch: ObservationsBatch): Promise<void>;
}

export interface HttpTransportConfig {
  baseUrl: string;
  agentKey: string;
  sdkVersion: string;
  traceparent?: string;
  fetchImpl?: typeof globalThis.fetch;
  /** Invoked when a backend response advertises `X-Aithorized-Policy-Version`. */
  onPolicyVersion?: (version: number) => void;
}

/**
 * `X-Aithorized-Client`: the SDK version, the JavaScript runtime and the OS, shown to the workspace as the agent's
 * "last seen" and stamped on its audit events. Informational only; nothing here is secret or used to authorize.
 */
export function clientHeader(sdkVersion: string): string {
  const parts = [`app=@aithorized/sdk/${sdkVersion}`];
  const proc = (globalThis as { process?: { versions?: { node?: string; bun?: string }; platform?: string } }).process;
  const deno = (globalThis as { Deno?: { version?: { deno?: string } } }).Deno;
  if (proc?.versions?.bun) parts.push(`runtime=bun/${proc.versions.bun}`);
  else if (deno?.version?.deno) parts.push(`runtime=deno/${deno.version.deno}`);
  else if (proc?.versions?.node) parts.push(`runtime=node/${proc.versions.node}`);
  if (proc?.platform) parts.push(`os=${proc.platform}`);
  return parts.join('; ');
}

function baseHeaders(config: HttpTransportConfig, extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${config.agentKey}`,
    'X-Aithorized-SDK': `ts/${config.sdkVersion}`,
    'X-Aithorized-Client': clientHeader(config.sdkVersion),
    ...extra
  };
  if (config.traceparent) headers['traceparent'] = config.traceparent;
  return headers;
}

async function readErrorBody(res: Response): Promise<unknown> {
  try {
    return await res.json();
  } catch {
    return undefined;
  }
}

function toHttpError(status: number, errorBody: unknown): AithorizedHttpError {
  const err = (errorBody as { error?: { code?: unknown; message?: unknown } } | undefined)?.error;
  const code = typeof err?.code === 'string' ? err.code : 'UNKNOWN';
  const message = typeof err?.message === 'string' ? err.message : `HTTP ${status}`;
  return new AithorizedHttpError(status, code, message, errorBody);
}

export class HttpTransport implements AithorizedTransport {
  private readonly fetchImpl: typeof globalThis.fetch;

  constructor(private readonly config: HttpTransportConfig) {
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private url(path: string): string {
    return this.config.baseUrl.replace(/\/$/, '') + path;
  }

  private notifyPolicyVersion(res: Response): void {
    const raw = res.headers?.get?.('x-aithorized-policy-version');
    if (!raw) return;
    const version = Number(raw);
    if (Number.isSafeInteger(version) && version > 0) {
      this.config.onPolicyVersion?.(version);
    }
  }

  async createRequest(body: CreateRequestBody, idempotencyKey: string): Promise<CreateResult> {
    const res = await this.fetchImpl(this.url('/requests'), {
      method: 'POST',
      headers: baseHeaders(this.config, {
        'Content-Type': 'application/json; charset=utf-8',
        'Idempotency-Key': idempotencyKey,
        'X-Aithorized-Policy-Version': String(body.policy.version ?? 0)
      }),
      body: JSON.stringify(body)
    });
    this.notifyPolicyVersion(res);
    if (res.status === 201) return (await res.json()) as CreateResult;
    throw toHttpError(res.status, await readErrorBody(res));
  }

  async *events(requestId: string, lastEventId?: string): AsyncGenerator<AgentEvent, void, unknown> {
    const headers = baseHeaders(this.config, { Accept: 'text/event-stream' });
    if (lastEventId) headers['Last-Event-ID'] = lastEventId;
    const res = await this.fetchImpl(this.url(`/requests/${requestId}/events`), { headers });
    if (!res.ok || !res.body) throw toHttpError(res.status, await readErrorBody(res));
    yield* parseSse(res.body);
  }

  async decisionBundle(requestId: string): Promise<DecisionBundle> {
    const res = await this.fetchImpl(this.url(`/requests/${requestId}/decision-bundle`), {
      headers: baseHeaders(this.config)
    });
    if (!res.ok) throw toHttpError(res.status, await readErrorBody(res));
    return (await res.json()) as DecisionBundle;
  }

  async reportExecution(requestId: string, report: ExecutionReport): Promise<void> {
    const res = await this.fetchImpl(this.url(`/requests/${requestId}/execution`), {
      method: 'POST',
      headers: baseHeaders(this.config, { 'Content-Type': 'application/json; charset=utf-8' }),
      body: JSON.stringify(report)
    });
    if (!res.ok) throw toHttpError(res.status, await readErrorBody(res));
  }

  private cachedBundle: { etag: string; bundle: PolicyBundle } | null = null;

  async policyBundle(): Promise<PolicyBundle | null> {
    const extra: Record<string, string> = {};
    if (this.cachedBundle) extra['If-None-Match'] = this.cachedBundle.etag;
    const res = await this.fetchImpl(this.url('/policies/bundle'), { headers: baseHeaders(this.config, extra) });
    if (res.status === 304 && this.cachedBundle) return this.cachedBundle.bundle;
    if (res.status === 404) {
      this.cachedBundle = null;
      return null;
    }
    if (!res.ok) throw toHttpError(res.status, await readErrorBody(res));
    const bundle = (await res.json()) as PolicyBundle;
    const etag = res.headers?.get?.('etag');
    if (etag) this.cachedBundle = { etag, bundle };
    return bundle;
  }

  async *policyEvents(signal?: AbortSignal): AsyncGenerator<AgentEvent, void, unknown> {
    const headers = baseHeaders(this.config, { Accept: 'text/event-stream' });
    const res = await this.fetchImpl(this.url('/policies/events'), { headers, ...(signal ? { signal } : {}) });
    if (!res.ok || !res.body) throw toHttpError(res.status, await readErrorBody(res));
    yield* parseSse(res.body);
  }

  async observations(batch: ObservationsBatch): Promise<void> {
    const res = await this.fetchImpl(this.url('/observations'), {
      method: 'POST',
      headers: baseHeaders(this.config, { 'Content-Type': 'application/json; charset=utf-8' }),
      body: JSON.stringify(batch)
    });
    this.notifyPolicyVersion(res);
    if (!res.ok) throw toHttpError(res.status, await readErrorBody(res));
  }
}

/**
 * Minimal SSE parser (docs/03 section 2.2). Handles `id:`, `event:`,
 * `data:` fields, blank-line event boundaries, and `:` comments (pings).
 */
export async function* parseSse(stream: ReadableStream<Uint8Array>): AsyncGenerator<AgentEvent, void, unknown> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let eventId: string | undefined;
  let eventName = 'message';
  let dataLines: string[] = [];

  const flush = (): AgentEvent | null => {
    if (dataLines.length === 0) {
      eventName = 'message';
      eventId = undefined;
      return null;
    }
    const data = dataLines.join('\n');
    let parsed: unknown;
    try {
      parsed = JSON.parse(data);
    } catch {
      parsed = data;
    }
    const event: AgentEvent = { event: eventName, data: parsed };
    if (eventId !== undefined) event.id = eventId;
    eventName = 'message';
    eventId = undefined;
    dataLines = [];
    return event;
  };

  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let idx: number;
    while ((idx = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, idx).replace(/\r$/, '');
      buffer = buffer.slice(idx + 1);
      if (line === '') {
        const event = flush();
        if (event) yield event;
      } else if (line.startsWith(':')) {
        // comment / ping; ignored
      } else if (line.startsWith('id:')) {
        eventId = line.slice(3).trim();
      } else if (line.startsWith('event:')) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trim());
      }
    }
  }
  const event = flush();
  if (event) yield event;
}
