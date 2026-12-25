import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { posix as posixPath } from "node:path";

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const INT_FIELDS = new Set(["amount_minor", "est_cost_minor"]);
const BANNED_KEYS = new Set(["__proto__", "prototype", "constructor"]);
const MAX_SCALAR_BYTES = 1024;

/**
- Zero-dependency Express middleware for Markov v0.2.
- Syncs GET /v1/routes/manifest via ETag 304 polling, extracts only mapped fields,
- and enforces a strict fail-open ceiling on POST /v1/evaluate.
 *
- @param {object} options
- @param {string} options.url                     Markov base URL (e.g. "http://127.0.0.1:8080")
- @param {string} options.apiKey                  MARKOV_API_KEY value
- @param {number} [options.timeoutMs]             Hard fail-open ceiling (defaults to manifest default_timeout_ms or 150)
- @param {number} [options.manifestTimeoutMs=2000] Timeout for background manifest sync
- @param {number} [options.pollIntervalMs=30000]  Manifest ETag poll interval in ms (0 disables polling)
- @param {boolean} [options.trustCloudflare=true] Trust CF-Connecting-IP / True-Client-IP headers
- @param {number} [options.trustedProxyHops=1]    Number of trusted reverse proxies appending to XFF (1 = AWS App Runner/ALB)
- @param {(req: any) => string|undefined} [options.getUserId]   Fallback account_id extractor (e.g. req => req.user?.id)
- @param {(req: any) => string|undefined} [options.getTenantId] Optional multi-tenant ID extractor
- @param {(req: any, res: any, decision: object, route: object) => void} [options.onBlock]
- @param {(req: any, res: any, next: Function, decision: object, route: object) => void} [options.onStepUp]
- @param {(req: any, decision: object, route: object) => void} [options.onDecision]
- @param {(err: Error, ctx: object) => void} [options.onError]
 */
export function markovGuard(options) {
  if (typeof fetch !== "function") {
    throw new Error("markovGuard requires Node.js 18+ with native fetch()");
  }
  if (!options?.url || typeof options.url !== "string") {
    throw new Error("markovGuard: options.url is required");
  }
  if (!options?.apiKey || typeof options.apiKey !== "string") {
    throw new Error("markovGuard: options.apiKey is required");
  }

  const baseUrl = options.url.replace(/\/+$/, "");
  const manifestUrl = `${baseUrl}/v1/routes/manifest`;
  const evaluateUrl = `${baseUrl}/v1/evaluate`;
  const apiKey = options.apiKey;
  const manifestTimeoutMs = positiveInt(options.manifestTimeoutMs, 2000);
  const pollIntervalMs = nonNegInt(options.pollIntervalMs, 30_000);
  const trustCloudflare = options.trustCloudflare !== false;
  const trustedProxyHops = nonNegInt(options.trustedProxyHops, 1);

  const state = {
    etag: "",
    mode: "shadow",
    defaultTimeoutMs: positiveInt(options.timeoutMs, 150),
    hasExplicitTimeout: Number.isInteger(options.timeoutMs) && options.timeoutMs > 0,
    table: emptyRouteTable(),
    lastSyncAt: null,
    syncInFlight: null,
    closed: false,
  };

  const reportError = (err, ctx) => {
    if (typeof options.onError === "function") {
      try {
        options.onError(err, ctx);
      } catch {
        // Never allow user error hooks to crash the request pipeline.
      }
    }
  };

  async function syncManifest() {
    if (state.closed) return false;
    if (state.syncInFlight) return state.syncInFlight;

    state.syncInFlight = (async () => {
      const headers = {
        "X-Markov-Key": apiKey,
        Accept: "application/json",
      };
      if (state.etag) {
        headers["If-None-Match"] = state.etag;
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), manifestTimeoutMs);
      timer.unref?.();

      try {
        const res = await fetch(manifestUrl, {
          method: "GET",
          headers,
          signal: controller.signal,
        });

        if (res.status === 304) {
          state.lastSyncAt = new Date().toISOString();
          return true;
        }
        if (!res.ok) {
          throw new Error(`manifest sync failed with HTTP ${res.status}`);
        }

        const manifest = await res.json();
        if (!manifest || !Array.isArray(manifest.routes)) {
          throw new Error("manifest response missing routes array");
        }

        state.table = compileRouteTable(manifest);
        state.mode = manifest.mode === "enforce" ? "enforce" : "shadow";
        if (!state.hasExplicitTimeout && Number.isInteger(manifest.default_timeout_ms) && manifest.default_timeout_ms > 0) {
          state.defaultTimeoutMs = manifest.default_timeout_ms;
        }
        const newEtag = res.headers.get("etag") || (manifest.checksum ? `"${manifest.checksum}"` : "");
        if (newEtag) state.etag = newEtag;
        state.lastSyncAt = new Date().toISOString();
        return true;
      } catch (err) {
        reportError(err instanceof Error ? err : new Error(String(err)), {
          phase: "manifest_sync",
        });
        return false;
      } finally {
        clearTimeout(timer);
        state.syncInFlight = null;
      }
    })();

    return state.syncInFlight;
  }

  // Kick off eager non-blocking initial sync so startup never hangs.
  const initialSyncPromise = syncManifest();

  let pollTimer = null;
  if (pollIntervalMs > 0) {
    pollTimer = setInterval(() => {
      void syncManifest();
    }, pollIntervalMs);
    pollTimer.unref?.(); // Never keep the Node.js event loop alive during graceful shutdown.
  }

  async function middleware(req, res, next) {
    const method = String(req.method || "").toUpperCase();
    if (!ALLOWED_METHODS.has(method)) {
      return next();
    }

    const rawUrl = req.originalUrl || req.url || "/";
    const matched = matchRoute(state.table, method, rawUrl);
    if (!matched) {
      return next(); // 0 ms overhead on unguarded routes
    }

    const { route, pathParams } = matched;
    const startNs = process.hrtime.bigint();
    const requestId = extractRequestId(req);

    // Guard against oversized payloads exceeding the route's max_body_bytes.
    const contentLength = Number(req.headers?.["content-length"]);
    const bodyAllowed =
      !route.needsBody ||
      !Number.isFinite(contentLength) ||
      contentLength <= route.maxBodyBytes;

    const payload = buildEvaluatePayload({
      req,
      rawUrl,
      route,
      pathParams,
      requestId,
      bodyAllowed,
      trustCloudflare,
      trustedProxyHops,
      getUserId: options.getUserId,
      getTenantId: options.getTenantId,
    });

    const controller = new AbortController();
    const timeoutMs = state.defaultTimeoutMs;
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    timer.unref?.();

    let decision;
    try {
      const response = await fetch(evaluateUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-Markov-Key": apiKey,
          "X-Request-Id": requestId,
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new Error(`evaluate failed with HTTP ${response.status}`);
      }
      decision = await response.json();
    } catch (err) {
      const latencyMs = elapsedMs(startNs);
      req.markov = {
        failOpen: true,
        action: "ALLOW",
        effective_action: "ALLOW",
        routeId: route.id,
        routeMode: route.mode,
        requestId,
        latencyMs,
      };
      reportError(err instanceof Error ? err : new Error(String(err)), {
        phase: "evaluate_fail_open",
        routeId: route.id,
        requestId,
        latencyMs,
        timedOut: err?.name === "AbortError",
      });
      return next();
    } finally {
      clearTimeout(timer);
    }

    const latencyMs = elapsedMs(startNs);
    const enriched = {
      ...decision,
      failOpen: false,
      routeId: route.id,
      routeMode: route.mode,
      requestId,
      latencyMs,
    };
    req.markov = enriched;

    if (typeof options.onDecision === "function") {
      try {
        options.onDecision(req, enriched, route);
      } catch (err) {
        reportError(err instanceof Error ? err : new Error(String(err)), {
          phase: "on_decision_hook",
          routeId: route.id,
        });
      }
    }

    // Defense-in-depth: never block or interrupt traffic on a route configured in shadow mode.
    if (route.mode === "shadow") {
      return next();
    }

    const effectiveAction = String(
      decision?.effective_action || decision?.action || "ALLOW"
    ).toUpperCase();

    if (effectiveAction === "BLOCK") {
      if (typeof options.onBlock === "function") {
        return options.onBlock(req, res, enriched, route);
      }
      return res.status(route.onBlockStatus).json({
        error: "Request temporarily restricted by risk policy",
        code: "markov_blocked",
        request_id: requestId,
      });
    }

    if (effectiveAction === "STEP_UP") {
      if (typeof options.onStepUp === "function") {
        return options.onStepUp(req, res, next, enriched, route);
      }
      return res.status(route.onStepUpStatus).json({
        error: "Additional verification required",
        code: "markov_step_up_required",
        request_id: requestId,
      });
    }

    return next();
  }

  middleware.ready = () => initialSyncPromise;
  middleware.refresh = () => syncManifest();
  middleware.stats = () => ({
    synced: state.lastSyncAt !== null,
    etag: state.etag,
    mode: state.mode,
    routeCount: state.table.count,
    timeoutMs: state.defaultTimeoutMs,
    lastSyncAt: state.lastSyncAt,
  });
  middleware.close = () => {
    state.closed = true;
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  };

  return middleware;
}

/* ---------------- Route Compilation & Matching ---------------- */

function emptyRouteTable() {
  return {
    count: 0,
    staticMap: new Map(),
    paramIndex: new Map(),
  };
}

function compileRouteTable(manifest) {
  const globalMode = manifest.mode === "enforce" ? "enforce" : "shadow";
  const defaultMaxBody = positiveInt(manifest.default_max_body_bytes, 65_536);
  const table = emptyRouteTable();

  for (const raw of manifest.routes) {
    const method = String(raw.method || "").toUpperCase();
    if (!ALLOWED_METHODS.has(method) || typeof raw.path !== "string" || !raw.path.startsWith("/")) {
      continue;
    }

    const pattern = cleanRuntimePath(raw.path);
    const { segments, hasParam, literalCount } = compilePattern(pattern);
    const fieldSpecs = compileFields(raw.fields || {});

    const compiled = {
      id: raw.id || `${method.toLowerCase()}_${pattern}`,
      method,
      pattern,
      eventState: raw.event_state || "",
      mode: raw.mode === "enforce" || raw.mode === "shadow" ? raw.mode : globalMode,
      estCostMinor: nonNegInt(raw.est_cost_minor, 0),
      currency: typeof raw.currency === "string" ? raw.currency.toUpperCase() : "",
      onBlockStatus: validHttpErrorStatus(raw.on_block_status, 403),
      onStepUpStatus: validHttpErrorStatus(raw.on_step_up_status, 428),
      maxBodyBytes: positiveInt(raw.max_body_bytes, defaultMaxBody),
      fields: fieldSpecs,
      needsBody: fieldSpecs.some((f) => f.source === "body"),
      needsQuery: fieldSpecs.some((f) => f.source === "query"),
      segments,
      hasParam,
      literalCount,
    };

    table.count += 1;
    if (!hasParam) {
      table.staticMap.set(`${method} ${pattern}`, compiled);
      continue;
    }

    let byCount = table.paramIndex.get(method);
    if (!byCount) {
      byCount = new Map();
      table.paramIndex.set(method, byCount);
    }
    const segLen = segments.length;
    let bucket = byCount.get(segLen);
    if (!bucket) {
      bucket = [];
      byCount.set(segLen, bucket);
    }
    bucket.push(compiled);
  }

  // Match Go's specificity order: more literal segments win over wildcards.
  for (const byCount of table.paramIndex.values()) {
    for (const bucket of byCount.values()) {
      bucket.sort((a, b) => {
        if (a.literalCount !== b.literalCount) return b.literalCount - a.literalCount;
        return a.pattern.localeCompare(b.pattern);
      });
    }
  }

  return table;
}

function compilePattern(pattern) {
  const parts = splitPath(pattern);
  const segments = [];
  let hasParam = false;
  let literalCount = 0;

  for (const part of parts) {
    if (part.startsWith(":") && part.length > 1) {
      hasParam = true;
      segments.push({ isParam: true, param: part.slice(1) });
    } else if (part.startsWith("{") && part.endsWith("}") && part.length > 2) {
      hasParam = true;
      segments.push({ isParam: true, param: part.slice(1, -1) });
    } else {
      literalCount += 1;
      segments.push({ isParam: false, literal: part });
    }
  }

  return { segments, hasParam, literalCount };
}

function compileFields(rawFields) {
  const specs = [];
  for (const [target, expr] of Object.entries(rawFields)) {
    if (typeof expr !== "string") continue;
    const dot = expr.indexOf(".");
    if (dot <= 0 || dot === expr.length - 1) continue;

    const source = expr.slice(0, dot).toLowerCase();
    const rest = expr.slice(dot + 1);
    if (source === "body") {
      const path = rest.split(".").filter(Boolean);
      if (path.length === 0 || path.some((k) => BANNED_KEYS.has(k))) continue;
      specs.push({ target, source, path, isInt: INT_FIELDS.has(target) });
    } else if (source === "headers") {
      specs.push({ target, source, key: rest.toLowerCase(), isInt: INT_FIELDS.has(target) });
    } else if (source === "query" || source === "params") {
      specs.push({ target, source, key: rest, isInt: INT_FIELDS.has(target) });
    }
  }
  return specs;
}

function matchRoute(table, method, rawUrl) {
  if (table.count === 0) return null;

  const clean = cleanRuntimePath(rawUrl);
  const exact = table.staticMap.get(`${method} ${clean}`);
  if (exact) {
    return { route: exact, pathParams: null };
  }

  const byCount = table.paramIndex.get(method);
  if (!byCount) return null;

  const reqSegs = splitPath(clean);
  const candidates = byCount.get(reqSegs.length);
  if (!candidates || candidates.length === 0) return null;

  for (const route of candidates) {
    let params = null;
    let ok = true;
    for (let i = 0; i < route.segments.length; i += 1) {
      const seg = route.segments[i];
      if (seg.isParam) {
        if (!params) params = Object.create(null);
        params[seg.param] = reqSegs[i];
      } else if (seg.literal !== reqSegs[i]) {
        ok = false;
        break;
      }
    }
    if (ok) {
      return { route, pathParams: params };
    }
  }

  return null;
}

function cleanRuntimePath(rawUrl) {
  let p = String(rawUrl || "/");
  const qIdx = p.search(/[?#]/);
  if (qIdx >= 0) p = p.slice(0, qIdx);
  if (!p) return "/";
  if (!p.startsWith("/")) p = `/${p}`;
  let normalized = posixPath.normalize(p);
  if (normalized.length > 1) {
    normalized = normalized.replace(/\/+$/, "");
  }
  return normalized || "/";
}

function splitPath(cleanPath) {
  const trimmed = cleanPath.replace(/^\/+|\/+$/g, "");
  return trimmed ? trimmed.split("/") : [];
}

/* ---------------- Selective Field Extraction ---------------- */

function buildEvaluatePayload({
  req,
  rawUrl,
  route,
  pathParams,
  requestId,
  bodyAllowed,
  trustCloudflare,
  trustedProxyHops,
  getUserId,
  getTenantId,
}) {
  const payload = {
    request_id: requestId,
    route_id: route.id,
    route: route.pattern,
    method: route.method,
    event_state: route.eventState,
    timestamp: new Date().toISOString(),
  };

  if (route.estCostMinor > 0) payload.est_cost_minor = route.estCostMinor;
  if (route.currency) payload.currency = route.currency;

  const body = bodyAllowed && isPlainObject(req.body) ? req.body : null;
  const query = route.needsQuery ? resolveQuery(req, rawUrl) : null;

  for (const spec of route.fields) {
    let rawVal;
    if (spec.source === "body") {
      rawVal = body ? walkObject(body, spec.path) : undefined;
    } else if (spec.source === "headers") {
      const hv = req.headers?.[spec.key];
      rawVal = Array.isArray(hv) ? hv.join(", ") : hv;
    } else if (spec.source === "query") {
      const qv = query?.get ? query.get(spec.key) : query?.[spec.key];
      rawVal = Array.isArray(qv) ? qv[0] : qv;
    } else if (spec.source === "params") {
      rawVal = pathParams?.[spec.key] ?? req.params?.[spec.key];
    }

    if (rawVal === undefined || rawVal === null) continue;

    if (spec.isInt) {
      const n = toNonNegativeSafeInt(rawVal);
      if (n !== null) payload[spec.target] = n;
      continue;
    }

    const str = toSafeScalarString(rawVal);
    if (!str) continue;

    if (spec.target === "currency") {
      const upper = str.toUpperCase();
      if (/^[A-Z]{3}$/.test(upper)) payload.currency = upper;
    } else if (spec.target === "ip_subnet") {
      const subnet = truncateIpToSubnet(str);
      if (subnet) payload.ip_subnet = subnet;
    } else {
      payload[spec.target] = str;
    }
  }

  if (!payload.account_id && typeof getUserId === "function") {
    const uid = toSafeScalarString(getUserId(req));
    if (uid) payload.account_id = uid;
  }
  if (!payload.tenant_id && typeof getTenantId === "function") {
    const tid = toSafeScalarString(getTenantId(req));
    if (tid) payload.tenant_id = tid;
  }
  if (!payload.ip_subnet) {
    const clientIp = extractClientIp(req, { trustCloudflare, trustedProxyHops });
    const subnet = truncateIpToSubnet(clientIp);
    if (subnet) payload.ip_subnet = subnet;
  }

  return payload;
}

function walkObject(root, path) {
  let cur = root;
  for (const key of path) {
    if (!isPlainObject(cur) || BANNED_KEYS.has(key) || !Object.prototype.hasOwnProperty.call(cur, key)) {
      return undefined;
    }
    cur = cur[key];
  }
  return cur;
}

function resolveQuery(req, rawUrl) {
  if (req.query && typeof req.query === "object") {
    return req.query;
  }
  const qIdx = rawUrl.indexOf("?");
  if (qIdx < 0) return null;
  const rawQuery = rawUrl.slice(qIdx + 1).split("#", 1)[0];
  return new URLSearchParams(rawQuery);
}

/* ---------------- Edge IP Resolution & Zero-PII Truncation ---------------- */

function extractClientIp(req, { trustCloudflare, trustedProxyHops }) {
  const headers = req.headers || {};

  if (trustCloudflare) {
    for (const h of ["cf-connecting-ip", "true-client-ip"]) {
      const v = firstHeaderString(headers[h]);
      const parsed = parseSingleIp(v);
      if (parsed) return parsed;
    }
  }

  const xffRaw = headers["x-forwarded-for"];
  if (xffRaw) {
    const joined = Array.isArray(xffRaw) ? xffRaw.join(",") : String(xffRaw);
    const ips = joined.split(",").map(parseSingleIp).filter(Boolean);
    if (ips.length > 0) {
      // Right-to-left hop selection blocks client-forged XFF prefixes behind AWS App Runner / ALB.
      const idx = trustedProxyHops > 0 ? Math.max(0, ips.length - trustedProxyHops) : 0;
      return ips[idx];
    }
  }

  const realIp = parseSingleIp(firstHeaderString(headers["x-real-ip"]));
  if (realIp) return realIp;

  return parseSingleIp(req.socket?.remoteAddress || req.ip || "");
}

function parseSingleIp(raw) {
  if (typeof raw !== "string") return "";
  let s = raw.trim();
  if (!s) return "";

  // Strip IPv6 zone index (e.g. %eth0)
  const zoneIdx = s.indexOf("%");
  if (zoneIdx >= 0) s = s.slice(0, zoneIdx);

  // Bracketed IPv6 with optional port: [2001:db8::1]:443
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end > 1) s = s.slice(1, end);
  } else {
    // Unbracketed IPv4:port (exactly one colon)
    const firstColon = s.indexOf(":");
    if (firstColon > 0 && firstColon === s.lastIndexOf(":")) {
      s = s.slice(0, firstColon);
    }
  }

  // Unmap IPv4-mapped IPv6 (::ffff:102.89.33.14 -> 102.89.33.14)
  if (/^::ffff:/i.test(s)) {
    const candidateV4 = s.slice(7);
    if (isIP(candidateV4) === 4) return candidateV4;
  }

  return isIP(s) ? s : "";
}

/**
- Truncates an IP (or CIDR) to /24 (IPv4) or /48 (IPv6) using RFC 5952 canonical notation.
 */
export function truncateIpToSubnet(raw) {
  if (typeof raw !== "string") return "";
  let s = raw.trim();
  if (!s) return "";

  const slashIdx = s.indexOf("/");
  if (slashIdx > 0) s = s.slice(0, slashIdx);

  const ip = parseSingleIp(s);
  if (!ip) return "";

  const version = isIP(ip);
  if (version === 4) {
    const octets = ip.split(".");
    return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
  }
  if (version === 6) {
    return truncateIpv6To48(ip);
  }
  return "";
}

function truncateIpv6To48(ip) {
  let normalized = ip.toLowerCase();
  const [leftRaw, rightRaw] = normalized.split("::");
  const left = leftRaw ? leftRaw.split(":").filter(Boolean) : [];
  const right = rightRaw !== undefined && rightRaw ? rightRaw.split(":").filter(Boolean) : [];

  const groups =
    rightRaw !== undefined
      ? [...left, ...new Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right]
      : left;

  if (groups.length !== 8) return "";

  const prefix = groups
    .slice(0, 3)
    .map((g) => parseInt(g, 16).toString(16));

  while (prefix.length > 0 && prefix[prefix.length - 1] === "0") {
    prefix.pop();
  }
  return `${prefix.join(":")}::/48`;
}

/* ---------------- Small Utilities ---------------- */

function extractRequestId(req) {
  const hdr = firstHeaderString(req.headers?.["x-request-id"]);
  const clean = toSafeScalarString(hdr);
  return clean || `req_${randomUUID()}`;
}

function firstHeaderString(val) {
  if (Array.isArray(val)) return typeof val[0] === "string" ? val[0] : "";
  return typeof val === "string" ? val : "";
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function toSafeScalarString(val) {
  if (val === undefined || val === null || typeof val === "object" || typeof val === "function") {
    return "";
  }
  const s = String(val).trim();
  if (!s || Buffer.byteLength(s, "utf8") > MAX_SCALAR_BYTES) return "";
  // Reject control chars (CR, LF, NUL, DEL) except horizontal tab.
  if (/[\x00-\x08\x0a-\x1f\x7f]/.test(s)) return "";
  return s;
}

function toNonNegativeSafeInt(val) {
  if (typeof val === "number") {
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (!/^\d+$/.test(trimmed)) return null;
    const n = Number(trimmed);
    return Number.isSafeInteger(n) ? n : null;
  }
  return null;
}

function positiveInt(val, fallback) {
  return Number.isInteger(val) && val > 0 ? val : fallback;
}

function nonNegInt(val, fallback) {
  return Number.isInteger(val) && val >= 0 ? val : fallback;
}

function validHttpErrorStatus(val, fallback) {
  return Number.isInteger(val) && val >= 400 && val <= 599 ? val : fallback;
}

function elapsedMs(startNs) {
  return Number(process.hrtime.bigint() - startNs) / 1e6;
}