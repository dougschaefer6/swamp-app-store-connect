import { z } from "npm:zod@4.3.6";

/**
 * Shared client, schema, and context types for the
 * `@dougschaefer/app-store-connect` model.
 *
 * The App Store Connect API is rooted at `https://api.appstoreconnect.apple.com`
 * and is JSON:API-shaped like the Apple Business API: every response is
 * `{ data, links, meta }`, every resource is `{ id, type, attributes,
 * relationships }`, and collections page through `links.next`. The resources
 * this model wraps:
 *
 *   /v1/users                team members, their roles and provisioning access
 *   /v1/userInvitations      pending invitations (create, list, cancel)
 *   /v1/devices              registered development devices
 *   /v1/certificates         signing certificates and their expiry
 *   /v1/profiles             provisioning profiles, state and expiry
 *   /v1/bundleIds            registered bundle identifiers
 *
 * Authentication is simpler than Apple Business Manager: there is no OAuth
 * exchange. The ES256-signed JWT itself is the bearer token. A team key's JWT
 * carries the Issuer ID as `iss`, the Key ID as the `kid` header, the audience
 * `appstoreconnect-v1`, and may live at most 20 minutes. Signing is local and
 * free, so tokens are cached in-process only and re-minted near expiry.
 *
 * Credentials belong in vault:
 *
 *   issuerId:   ${{ vault.get(<vault>, asc-issuer-id) }}
 *   keyId:      ${{ vault.get(<vault>, asc-key-id) }}
 *   privateKey: ${{ vault.get(<vault>, asc-private-key) }}
 *
 * Plain `fetch` plus WebCrypto is used, so the bundle has no native deps and no
 * JWT library.
 */

/** Connection + credentials for one App Store Connect team key. */
export const AppStoreConnectGlobalArgsSchema = z.object({
  issuerId: z.string().default("").describe(
    "Issuer ID from Users and Access > Integrations > App Store Connect API (a UUID). Use: ${{ vault.get(<vault>, asc-issuer-id) }}",
  ),
  keyId: z.string().default("").describe(
    "Key ID of the team API key — becomes the JWT `kid` header",
  ),
  privateKey: z.string().default("").meta({ sensitive: true }).describe(
    "The AuthKey_<keyId>.p8 contents (EC P-256, PKCS#8 PEM). Use: ${{ vault.get(<vault>, asc-private-key) }}",
  ),
  apiBaseUrl: z.string().default("https://api.appstoreconnect.apple.com")
    .describe(
      "API root. Must be https; the bearer token is never sent over plain http",
    ),
  tokenTtlSeconds: z.number().int().min(60).max(1200).default(1140).describe(
    "Lifetime of each signed token. Apple rejects anything over 20 minutes (1200s); the 1140s default leaves a minute of headroom for clock skew",
  ),
  timeoutMs: z.number().int().default(60000).describe(
    "Per-request timeout in milliseconds",
  ),
  maxRetries: z.number().int().min(0).max(10).default(3).describe(
    "Retries for 429 (any verb) and 5xx (GET, HEAD, PUT and PATCH only), using Retry-After when Apple supplies it",
  ),
});

/** Resolved connection + credentials for one App Store Connect team key. */
export type AppStoreConnectGlobalArgs = z.infer<
  typeof AppStoreConnectGlobalArgsSchema
>;

/** One JSON:API resource object as returned by the App Store Connect API. */
export interface AppleResource {
  id: string;
  type: string;
  attributes?: Record<string, unknown>;
  relationships?: Record<string, unknown>;
  links?: Record<string, unknown>;
}

/** Minimal LogTape-shaped logger; only the levels this client emits. */
export interface ClientLogger {
  debug: (msg: string, props?: Record<string, unknown>) => void;
  info: (msg: string, props?: Record<string, unknown>) => void;
}

/** Base64url encode bytes or a UTF-8 string, without padding. */
function b64url(input: Uint8Array | string): string {
  const bytes = typeof input === "string"
    ? new TextEncoder().encode(input)
    : input;
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Strip PEM armour and decode the base64 body to DER bytes. */
function pemToDer(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  if (!body) {
    throw new Error(
      "privateKey is empty — set it from vault, e.g. ${{ vault.get(app-store-connect, asc-private-key) }}",
    );
  }
  let bin: string;
  try {
    bin = atob(body);
  } catch {
    throw new Error("privateKey is not valid base64 inside its PEM armour");
  }
  const der = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) der[i] = bin.charCodeAt(i);
  return der;
}

/** Cached `CryptoKey` per private key, so repeated calls skip the import. */
const keyCache = new Map<string, CryptoKey>();

/**
 * Import the `.p8` key Apple issues (PKCS#8, EC P-256) as a WebCrypto signing
 * key.
 */
export async function importSigningKey(pem: string): Promise<CryptoKey> {
  const cached = keyCache.get(pem);
  if (cached) return cached;
  const der = pemToDer(pem);
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey(
      "pkcs8",
      der as unknown as ArrayBuffer,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Could not import the private key as ECDSA P-256 PKCS#8: ${detail}. ` +
        "Confirm the vault holds the whole AuthKey_<keyId>.p8 including its BEGIN/END lines.",
    );
  }
  keyCache.set(pem, key);
  return key;
}

/** A signed token plus the epoch second it stops being usable. */
interface CachedToken {
  token: string;
  expiresAt: number;
}

const tokenCache = new Map<string, CachedToken>();

/**
 * Return a signed team-key JWT, reusing the cached one until it is within a
 * minute of expiry.
 */
export async function getToken(g: AppStoreConnectGlobalArgs): Promise<string> {
  if (!g.issuerId) {
    throw new Error(
      "issuerId is not set — it is shown above the Team Keys list under Users and Access > Integrations",
    );
  }
  if (!g.keyId) throw new Error("keyId is not set");
  const cacheKey = `${g.issuerId}|${g.keyId}`;
  const now = Math.floor(Date.now() / 1000);
  const cached = tokenCache.get(cacheKey);
  if (cached && cached.expiresAt - 60 > now) return cached.token;

  const exp = now + g.tokenTtlSeconds;
  const header = { alg: "ES256", kid: g.keyId, typ: "JWT" };
  const payload = {
    iss: g.issuerId,
    iat: now,
    exp,
    aud: "appstoreconnect-v1",
  };
  const signingInput = `${b64url(JSON.stringify(header))}.${
    b64url(JSON.stringify(payload))
  }`;
  const key = await importSigningKey(g.privateKey);
  // WebCrypto emits the raw r||s pair ECDSA JWS wants, not a DER SEQUENCE.
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(signingInput) as unknown as ArrayBuffer,
  );
  const token = `${signingInput}.${b64url(new Uint8Array(signature))}`;
  tokenCache.set(cacheKey, { token, expiresAt: exp });
  return token;
}

/** Result of one API call: the decoded body plus the HTTP status. */
export interface ApiResult {
  status: number;
  data: unknown;
}

/** A non-2xx response, carrying the status so callers can branch on it. */
export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
    this.name = "ApiError";
  }
}

/** Turn Apple's JSON:API error envelope into a single readable line. */
function describeErrors(status: number, body: unknown, raw: string): string {
  const errors = (body as { errors?: Array<Record<string, unknown>> })?.errors;
  if (Array.isArray(errors) && errors.length > 0) {
    const parts = errors.map((e) => {
      const title = String(e.code ?? e.title ?? "error");
      const detail = e.detail ? `: ${e.detail}` : "";
      return `${title}${detail}`;
    });
    return `${status} ${parts.join("; ")}`;
  }
  return `${status} ${raw.slice(0, 300)}`;
}

/** Sleep for `ms`, or reject early if the caller aborts. */
export function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("aborted"));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error("aborted"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/** Longest wait honoured from a Retry-After header, so one reply can't stall a run. */
export const MAX_RETRY_AFTER_MS = 60_000;

/**
 * Verbs whose 5xx responses are retried. A POST (or DELETE through the
 * passthrough) that Apple committed before failing must not be sent twice:
 * a second invitation email or a second device slot cannot be taken back.
 */
const RETRY_5XX_METHODS = new Set(["GET", "HEAD", "PUT", "PATCH"]);

/**
 * Whether a response status is worth retrying for this verb: 429 always (Apple
 * rejects before doing any work), 5xx only for the idempotent verbs.
 */
export function isRetryable(method: string, status: number): boolean {
  if (status === 429) return true;
  return status >= 500 && RETRY_5XX_METHODS.has(method.toUpperCase());
}

/**
 * Milliseconds to wait before retry `attempt` (0-based): the Retry-After value
 * in seconds when present and positive, else exponential backoff, both capped
 * at {@link MAX_RETRY_AFTER_MS}.
 */
export function retryWaitMs(
  retryAfter: string | null,
  attempt: number,
): number {
  const seconds = Number(retryAfter);
  const ms = retryAfter !== null && Number.isFinite(seconds) && seconds > 0
    ? seconds * 1000
    : 2 ** attempt * 1000;
  return Math.min(ms, MAX_RETRY_AFTER_MS);
}

/**
 * Perform one authenticated request against the App Store Connect API.
 *
 * `path` is API-relative and begins with `/v1`, or may be an absolute URL — the
 * `links.next` values Apple returns are absolute, so paging can feed them
 * straight back in. Refuses any non-https `apiBaseUrl`. Retries 429 for every
 * verb and 5xx for idempotent verbs only, up to `maxRetries`, honouring a
 * capped `Retry-After`, and re-signs the token once on a 401.
 */
export async function apiFetch(
  g: AppStoreConnectGlobalArgs,
  method: string,
  path: string,
  opts: {
    query?: Record<string, string | number | boolean | undefined>;
    body?: unknown;
    signal?: AbortSignal;
    logger?: ClientLogger;
  } = {},
): Promise<ApiResult> {
  const base = g.apiBaseUrl.replace(/\/+$/, "");
  let baseUrl: URL;
  try {
    baseUrl = new URL(base);
  } catch {
    throw new Error(`apiBaseUrl "${g.apiBaseUrl}" is not a valid URL`);
  }
  if (baseUrl.protocol !== "https:") {
    throw new Error(
      `Refusing to send the App Store Connect token over ${baseUrl.protocol} — apiBaseUrl must be https`,
    );
  }
  const url = path.startsWith("http")
    ? new URL(path)
    : new URL(`${base}${path}`);
  // Absolute URLs exist for links.next, which Apple serves from the API's own
  // origin. Anything else would be handed the bearer token, so refuse it.
  if (url.origin !== baseUrl.origin) {
    throw new Error(
      `Refusing to send the App Store Connect token to ${url.origin}; only ${baseUrl.origin} is allowed`,
    );
  }
  if (opts.query) {
    for (const [k, v] of Object.entries(opts.query)) {
      if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
    }
  }

  let resignedOn401 = false;
  for (let attempt = 0;; attempt++) {
    const token = await getToken(g);
    const headers: Record<string, string> = {
      accept: "application/json",
      authorization: `Bearer ${token}`,
    };
    let payload: string | undefined;
    if (opts.body !== undefined) {
      headers["content-type"] = "application/json";
      payload = JSON.stringify(opts.body);
    }

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), g.timeoutMs);
    const onAbort = () => ctrl.abort();
    opts.signal?.addEventListener("abort", onAbort, { once: true });
    let res: Response;
    let raw: string;
    try {
      res = await fetch(url, {
        method,
        headers,
        body: payload,
        signal: ctrl.signal,
      });
      // The timeout also bounds the body read, so a stalled stream can't hang.
      raw = await res.text();
    } catch (err) {
      const detail = err instanceof Error
        ? `${err.name}: ${err.message}`
        : String(err);
      throw new Error(`${method} ${url.pathname} failed: ${detail}`);
    } finally {
      clearTimeout(timer);
      opts.signal?.removeEventListener("abort", onAbort);
    }

    let data: unknown = null;
    if (raw) {
      try {
        data = JSON.parse(raw);
      } catch {
        data = raw;
      }
    }

    if (res.ok) return { status: res.status, data };

    // A 401 can mean the cached token crossed its expiry mid-run; drop it and
    // sign a fresh one once before giving up.
    if (res.status === 401 && !resignedOn401) {
      resignedOn401 = true;
      tokenCache.delete(`${g.issuerId}|${g.keyId}`);
      continue;
    }

    if (isRetryable(method, res.status) && attempt < g.maxRetries) {
      const waitMs = retryWaitMs(res.headers.get("retry-after"), attempt);
      opts.logger?.info(
        "App Store Connect returned {status}; retrying in {waitMs}ms",
        { status: res.status, waitMs },
      );
      await delay(waitMs, opts.signal);
      continue;
    }

    if (res.status === 401) {
      throw new ApiError(
        `${method} ${url.pathname} — ${
          describeErrors(res.status, data, raw)
        }\n` +
          "Hint: a 401 that survives a re-sign means the Issuer ID, Key ID, or key don't belong together, or the key was revoked.",
        res.status,
      );
    }
    if (res.status === 403) {
      throw new ApiError(
        `${method} ${url.pathname} — ${
          describeErrors(res.status, data, raw)
        }\n` +
          "Hint: 403 is a role problem, not a bad token. Users, invitations, and provisioning endpoints need a team key with the Admin role.",
        res.status,
      );
    }
    throw new ApiError(
      `${method} ${url.pathname} — ${describeErrors(res.status, data, raw)}`,
      res.status,
    );
  }
}

/** A collection page: the resources plus the absolute URL of the next page. */
interface Page {
  resources: AppleResource[];
  next?: string;
}

/** Pull one page out of Apple's JSON:API envelope. */
function readPage(data: unknown): Page {
  const body = data as {
    data?: AppleResource[] | AppleResource;
    links?: { next?: string };
  };
  const raw = body?.data;
  const resources = Array.isArray(raw) ? raw : raw ? [raw] : [];
  return { resources, next: body?.links?.next };
}

/**
 * Read every page of a collection, following `links.next` until it runs out or
 * `maxPages` is reached. App Store Connect caps `limit` at 200.
 */
export async function fetchAllPages(
  g: AppStoreConnectGlobalArgs,
  path: string,
  opts: {
    query?: Record<string, string | number | boolean | undefined>;
    maxPages?: number;
    signal?: AbortSignal;
    logger?: ClientLogger;
  } = {},
): Promise<{ resources: AppleResource[]; pages: number; truncated: boolean }> {
  const maxPages = opts.maxPages ?? 50;
  const resources: AppleResource[] = [];
  let target = path;
  let query = opts.query;
  let pages = 0;

  while (pages < maxPages) {
    const { data } = await apiFetch(g, "GET", target, {
      query,
      signal: opts.signal,
      logger: opts.logger,
    });
    const page = readPage(data);
    resources.push(...page.resources);
    pages++;
    if (!page.next) return { resources, pages, truncated: false };
    // links.next already carries every query parameter, so don't re-append.
    target = page.next;
    query = undefined;
  }
  opts.logger?.info(
    "Stopped paging {path} at the {maxPages}-page ceiling; results are partial",
    { path, maxPages },
  );
  return { resources, pages, truncated: true };
}

/**
 * Flatten a JSON:API resource into `{ id, type, ...attributes }` so CEL
 * selectors and report pipelines can reach fields without walking `attributes`.
 */
export function flatten(r: AppleResource): Record<string, unknown> {
  return { id: r.id, type: r.type, ...(r.attributes ?? {}) };
}

/** Count occurrences of each value a field takes across a set of records. */
export function tally(
  records: Array<Record<string, unknown>>,
  field: string,
): Record<string, number> {
  const out: Record<string, number> = {};
  for (const r of records) {
    const key = r[field] === undefined || r[field] === null
      ? "UNKNOWN"
      : String(r[field]);
    out[key] = (out[key] ?? 0) + 1;
  }
  return out;
}

/**
 * Whole days from now until an ISO timestamp, negative once it has passed, or
 * null when the value is missing or unparseable.
 */
export function daysUntil(iso: unknown): number | null {
  if (typeof iso !== "string" || !iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  return Math.floor((t - Date.now()) / 86_400_000);
}
