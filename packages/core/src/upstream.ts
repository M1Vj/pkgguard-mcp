import {
  OperationalFetchError,
  UpstreamBlockedError,
  type FetchLike,
} from "./types.ts";

export const ALLOWED_UPSTREAM_HOSTS: ReadonlySet<string> = new Set([
  "api.osv.dev",
  "api.deps.dev",
  "registry.npmjs.org",
  "pypi.org",
  "crates.io",
]);

export const PKGGUARD_USER_AGENT =
  "PkgGuard-MCP/1.0 (+https://github.com/M1Vj/pkgguard-mcp)" as const;

export const MAX_UPSTREAM_RESPONSE_BYTES = 4 * 1024 * 1024; // 4 MiB
export const DEFAULT_UPSTREAM_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_REDIRECTS = 3;
export const DEFAULT_MAX_RETRIES = 2;
export const DEFAULT_RETRY_BASE_DELAY_MS = 250;
const MAX_RETRY_WAIT_MS = 2_000;

export function assertAllowedUpstreamUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new UpstreamBlockedError(`Malformed upstream URL rejected: '${rawUrl}'`);
  }

  if (parsed.protocol !== "https:") {
    throw new UpstreamBlockedError(
      `Upstream protocol '${parsed.protocol}' is blocked; only https: is permitted.`,
    );
  }

  if (parsed.username || parsed.password) {
    throw new UpstreamBlockedError("Credentials in upstream URLs are forbidden.");
  }

  if (parsed.port !== "" && parsed.port !== "443") {
    throw new UpstreamBlockedError(
      `Custom upstream port '${parsed.port}' is forbidden; only default HTTPS port 443 is allowed.`,
    );
  }

  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_UPSTREAM_HOSTS.has(host)) {
    throw new UpstreamBlockedError(
      `Upstream host '${host}' is not on the PkgGuard allowlist.`,
    );
  }

  return parsed;
}

export interface UpstreamFetchOptions {
  method?: "GET" | "POST";
  body?: string;
  headers?: Record<string, string>;
  fetchImpl?: FetchLike;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  maxRetries?: number;
  retryBaseDelayMs?: number;
  allowNotFound?: boolean;
}

export interface UpstreamJsonResult<T = unknown> {
  status: number;
  notFound: boolean;
  data: T | null;
  url: string;
}

function parseRetryAfterMs(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (Number.isFinite(seconds) && seconds >= 0) {
      return Math.min(Math.round(seconds * 1_000), MAX_RETRY_WAIT_MS);
    }
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    const delta = dateMs - Date.now();
    if (delta > 0) {
      return Math.min(delta, MAX_RETRY_WAIT_MS);
    }
  }
  return null;
}

function sleepWithinDeadline(ms: number, deadlineMs: number): Promise<void> {
  const remaining = deadlineMs - Date.now();
  if (remaining <= 0) {
    return Promise.reject(
      new OperationalFetchError("Upstream request deadline exceeded during retry backoff", 504),
    );
  }
  const delay = Math.max(0, Math.min(ms, remaining));
  if (delay === 0) return Promise.resolve();
  return new Promise((resolve) => {
    setTimeout(resolve, delay);
  });
}

async function readBoundedText(
  response: Response,
  maxBytes: number,
  url: string,
  deadlineMs: number,
  controller: AbortController,
): Promise<string> {
  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      void response.body?.cancel().catch(() => {});
      throw new OperationalFetchError(
        `Upstream response from ${url} exceeds ${maxBytes} byte cap (Content-Length: ${declared})`,
        502,
      );
    }
  }

  if (!response.body) {
    const text = await response.text();
    const byteLen = new TextEncoder().encode(text).byteLength;
    if (byteLen > maxBytes) {
      throw new OperationalFetchError(
        `Upstream response from ${url} exceeds ${maxBytes} byte cap`,
        502,
      );
    }
    return text;
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      if (Date.now() > deadlineMs) {
        controller.abort();
        void reader.cancel().catch(() => {});
        throw new OperationalFetchError(`Upstream read timed out for ${url}`, 504);
      }

      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        void reader.cancel().catch(() => {});
        throw new OperationalFetchError(
          `Upstream response from ${url} exceeded ${maxBytes} byte cap`,
          502,
        );
      }
      chunks.push(value);
    }
  } catch (error) {
    if (error instanceof OperationalFetchError) {
      throw error;
    }
    if (controller.signal.aborted || Date.now() > deadlineMs) {
      throw new OperationalFetchError(`Upstream read timed out for ${url}`, 504);
    }
    const message = error instanceof Error ? error.message : String(error);
    throw new OperationalFetchError(`Upstream stream read failed for ${url}: ${message}`, 502);
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return new TextDecoder("utf-8", { fatal: false }).decode(merged);
}

export async function fetchAllowlistedJson<T = unknown>(
  rawUrl: string,
  options: UpstreamFetchOptions = {},
): Promise<UpstreamJsonResult<T>> {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new OperationalFetchError("No fetch implementation available for upstream query", 502);
  }

  const method = options.method ?? "GET";
  const timeoutMs = options.timeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? MAX_UPSTREAM_RESPONSE_BYTES;
  const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
  const retryBaseDelayMs = options.retryBaseDelayMs ?? DEFAULT_RETRY_BASE_DELAY_MS;
  const deadlineMs = Date.now() + timeoutMs;

  let currentUrl = assertAllowedUpstreamUrl(rawUrl).toString();
  let attempt = 0;

  while (true) {
    let redirectsFollowed = 0;
    let hopUrl = currentUrl;

    while (true) {
      const remainingMs = deadlineMs - Date.now();
      if (remainingMs <= 0) {
        throw new OperationalFetchError(
          `Upstream request timed out after ${timeoutMs}ms for ${hopUrl}`,
          504,
        );
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), remainingMs);

      const headers: Record<string, string> = {
        Accept: "application/json",
        "User-Agent": PKGGUARD_USER_AGENT,
        ...(options.headers ?? {}),
      };
      if (options.body !== undefined && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
      }

      let response: Response;
      try {
        response = await fetchImpl(hopUrl, {
          method,
          headers,
          body: options.body,
          redirect: "manual",
          signal: controller.signal,
        });
      } catch (error) {
        clearTimeout(timer);
        if (controller.signal.aborted || Date.now() >= deadlineMs) {
          throw new OperationalFetchError(`Upstream request timed out for ${hopUrl}`, 504);
        }
        const message = error instanceof Error ? error.message : String(error);
        throw new OperationalFetchError(`Upstream fetch failed for ${hopUrl}: ${message}`, 502);
      }

      // Handle redirects manually and re-verify target host against strict allowlist
      if (
        response.status === 301 ||
        response.status === 302 ||
        response.status === 303 ||
        response.status === 307 ||
        response.status === 308
      ) {
        clearTimeout(timer);
        void response.body?.cancel().catch(() => {});
        const location = response.headers.get("location");
        if (!location) {
          throw new OperationalFetchError(
            `Upstream ${hopUrl} returned redirect HTTP ${response.status} without Location header`,
            502,
          );
        }
        if (redirectsFollowed >= maxRedirects) {
          throw new OperationalFetchError(
            `Upstream ${hopUrl} exceeded maximum redirect limit (${maxRedirects})`,
            502,
          );
        }
        const nextUrl = new URL(location, hopUrl).toString();
        hopUrl = assertAllowedUpstreamUrl(nextUrl).toString();
        redirectsFollowed++;
        continue;
      }

      // Polite retry/backoff on 429 and 503
      if (response.status === 429 || response.status === 503) {
        clearTimeout(timer);
        void response.body?.cancel().catch(() => {});
        if (attempt < maxRetries) {
          const retryAfter = parseRetryAfterMs(response.headers.get("retry-after"));
          const backoff =
            retryAfter ?? Math.min(retryBaseDelayMs * Math.pow(2, attempt), MAX_RETRY_WAIT_MS);
          attempt++;
          await sleepWithinDeadline(backoff, deadlineMs);
          break; // restart outer retry loop
        }
        throw new OperationalFetchError(
          `Upstream ${hopUrl} returned HTTP ${response.status} after ${attempt + 1} attempt(s)`,
          502,
        );
      }

      if (response.status === 404 && options.allowNotFound) {
        clearTimeout(timer);
        void response.body?.cancel().catch(() => {});
        return {
          status: 404,
          notFound: true,
          data: null,
          url: hopUrl,
        };
      }

      if (response.status < 200 || response.status >= 300) {
        clearTimeout(timer);
        void response.body?.cancel().catch(() => {});
        throw new OperationalFetchError(
          `Upstream ${hopUrl} returned HTTP ${response.status}`,
          502,
        );
      }

      let bodyText: string;
      try {
        bodyText = await readBoundedText(response, maxBytes, hopUrl, deadlineMs, controller);
      } finally {
        clearTimeout(timer);
      }

      try {
        const parsed = bodyText.trim().length === 0 ? ({} as T) : (JSON.parse(bodyText) as T);
        return {
          status: response.status,
          notFound: false,
          data: parsed,
          url: hopUrl,
        };
      } catch {
        throw new OperationalFetchError(
          `Upstream ${hopUrl} returned malformed JSON`,
          502,
        );
      }
    }
  }
}

export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const limit = Math.max(1, Math.min(concurrency, items.length));
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  async function runWorker(): Promise<void> {
    while (true) {
      const idx = nextIndex++;
      if (idx >= items.length) return;
      results[idx] = await worker(items[idx]!, idx);
    }
  }

  await Promise.all(Array.from({ length: limit }, () => runWorker()));
  return results;
}
