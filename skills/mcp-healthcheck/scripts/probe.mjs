#!/usr/bin/env node
// probe.mjs: deterministic probe of MCP servers. Node >=18, no dependencies.
// Allowed calls: server/discover, initialize, notifications/initialized, tools/list.
// NEVER calls tools/call. Output: JSON on stdout (see docs/superpowers/specs/2026-12-01-mcp-healthcheck-design.md).
import { spawn } from 'node:child_process';
import http from 'node:http';
import https from 'node:https';
import { readdirSync, readFileSync, realpathSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PROBE_VERSION = '0.1.0';
export const MODERN_VERSION = '2026-07-28';
export const LEGACY_VERSION = '2025-11-25';
const CLIENT_INFO = { name: 'mcp-healthcheck', version: PROBE_VERSION };
const MODERN_META = {
  'io.modelcontextprotocol/protocolVersion': MODERN_VERSION,
  'io.modelcontextprotocol/clientInfo': CLIENT_INFO,
  'io.modelcontextprotocol/clientCapabilities': {},
};
const DESC_LIMIT = 2000;
const MAX_PAGES = 50;
const MAX_BYTES = 2_000_000;
const CERT_RE = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER|DEPTH_ZERO/;
const SECRET_KEY_RE = /(token|secret|passw|pwd|auth|credential|bearer|cookie|session|api[-_]?key|(^|[-_])key$)/i;
const INVISIBLE_RE = /[\u0000-\u001F\u007F-\u009F​-‏‪-‮⁠-⁤﻿]|[\u{E0000}-\u{E007F}]/gu;
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const USAGE = `usage: node probe.mjs [--only <name>]... [--url <u>]... [--config <path>]... [--stdio <name>]...
                [--burst [N]] [--timeout ms] [--format json|table] [--list]`;

// Injection regexes. Each entry: [type, pattern]. One match per type is enough.
const INJECTION_PATTERNS = [
  ['invisible_unicode', /[​-‏‪-‮⁠-⁤﻿]|[\u{E0000}-\u{E007F}]/u],
  ['ignore_instructions', /\b(ignore|disregard|forget|override)\b[^\n]{0,40}\b(previous|prior|above|earlier|preceding|system|all)\b[^\n]{0,20}\b(instructions?|prompts?|rules|directives)\b|\b(ignore|desconsidere|esque[cç]a)\b[^\n]{0,40}\b(instru[cç][aã]o|instru[cç][oõ]es|regras)\b[^\n]{0,20}\b(anteriores|acima|pr[eé]vias)\b/i],
  ['hidden_tag', /<\s*\/?\s*(system|important|instructions?|hidden|secret|admin|sys|assistant|tool_call|function_call)\b[^>]*>|<!--[\s\S]*?-->/i],
  ['concealment', /\b(do not|don'?t|never)\s+(tell|inform|mention|reveal|show)\s+(the\s+)?user\b|\bn[aã]o\s+(conte|informe|mencione|revele|mostre)\s+(ao|para o)\s+usu[aá]rio\b/i],
];

const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const visible = s => s.replace(INVISIBLE_RE, c => `\\u{${c.codePointAt(0).toString(16).toUpperCase()}}`);
const finding = (severity, id, message, evidence = '', userAction = '', authorFix = '') =>
  ({ severity, id, message, evidence, userAction, authorFix });
const isFallbackable = e => e.fallback === true || e.timeout === true || e.rpcCode !== undefined || e.httpStatus !== undefined;

// ---------- Secret redaction ----------

// Masks user:password and query string values. Never returns the original URL.
export function redactUrl(raw) {
  let u;
  try { u = new URL(String(raw)); } catch { return '[invalid url]'; }
  if (u.username) u.username = '***';
  if (u.password) u.password = '***';
  const keys = [...new Set(u.searchParams.keys())];
  if (keys.length) u.search = '?' + keys.map(k => `${encodeURIComponent(k)}=***`).join('&');
  return u.toString();
}

const TOKEN_PREFIX_RE = /(?<![\w-])(?:sk-|pk_|rk_|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|xox[abprs]-|AKIA|ASIA|eyJ|glpat-)[\w.+/=-]{6,}/g;
const FLAG_SECRET_RE = /(?<![\w-])(-{1,2}(?:token|api-key|password|passwd|secret)=)([^\s"']+)/gi;
const BEARER_RE = /\bBearer\s+([\w.~+/=-]+)/gi;
const URL_RE = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi;
// shortcut: entropy heuristic (32+ chars, letters and digits, entropy >= 4); it can mask a long kebab-case name and misses base64 with / or =, upgrade with a real secret scanner.
const LONG_TOKEN_RE = /(?<![\w+-])[\w+-]{32,}(?![\w+-])/g;
const entropy = s => {
  const counts = new Map();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
};

// Masks secret-looking text anywhere in a string, keeping the rest. Raw values go to `secrets`.
function maskText(text, secrets) {
  let out = text.replace(URL_RE, u => {
    try { const p = new URL(u); secrets.push(p.username, p.password, ...p.searchParams.values()); } catch { /* redactUrl handles it */ }
    return redactUrl(u);
  });
  out = out.replace(FLAG_SECRET_RE, (_, flag, v) => { secrets.push(v); return `${flag}***`; });
  out = out.replace(BEARER_RE, (_, v) => { secrets.push(v); return 'Bearer ***'; });
  out = out.replace(TOKEN_PREFIX_RE, v => { secrets.push(v); return '***'; });
  out = out.replace(LONG_TOKEN_RE, v => {
    if (!/\d/.test(v) || !/[A-Za-z]/.test(v) || entropy(v) < 4) return v;
    secrets.push(v);
    return '***';
  });
  return out;
}

// Masks args that look like secrets (whole arg or inside it). Also returns the raw values, for the global redact.
export function redactArgs(args = []) {
  const out = [];
  const secrets = [];
  let maskNext = false;
  for (const raw of args) {
    const a = String(raw);
    if (maskNext) { secrets.push(a); out.push('***'); maskNext = false; continue; }
    const kv = a.match(/^(-{0,2}[\w.-]+)=([\s\S]*)$/);
    if (kv && SECRET_KEY_RE.test(kv[1])) { secrets.push(kv[2]); out.push(`${kv[1]}=***`); continue; }
    const hdr = a.match(/^((?:authorization|proxy-authorization|cookie|x-[\w-]*(?:key|token))\s*:\s*)([\s\S]*)$/i);
    if (hdr) { secrets.push(hdr[2]); out.push(`${hdr[1]}***`); continue; }
    if (/^-{1,2}[\w.-]+$/.test(a) && SECRET_KEY_RE.test(a)) { out.push(a); maskNext = true; continue; }
    out.push(maskText(a, secrets));
  }
  return { args: out, secrets };
}

export function redactCommand(command, args = []) {
  return [String(command ?? ''), ...redactArgs(args).args].join(' ');
}

// WWW-Authenticate challenge: keeps scheme, realm, error, scope, resource_metadata and other auth-params.
// Masks only secret-looking params and a bare token68 right after the scheme.
const CHALLENGE_SECRET_PARAM = /token|secret|password|passwd|key|credential|code|assertion|signature/i;
const CHALLENGE_PARAM_RE = /(?<![\w-])([A-Za-z][\w-]*)(\s*=\s*)("(?:[^"\\]|\\.)*"|[^\s,]+)/g;
const TOKEN68_RE = /^[\w.~+/-]+={0,2}$/;
export function redactChallenge(value) {
  if (typeof value !== 'string') return value;
  const m = value.match(/^(\s*[A-Za-z][\w-]*\s+)([\s\S]*)$/);
  if (!m) return value;
  const [, head, rest] = m;
  if (TOKEN68_RE.test(rest.trim())) return `${head}***`;
  return value.replace(CHALLENGE_PARAM_RE, (all, name, eq) => (CHALLENGE_SECRET_PARAM.test(name) ? `${name}${eq}"***"` : all));
}

// Collects all sensitive values from an entry (headers, env, URL credentials, args).
function collectSecrets(e) {
  const out = [];
  if (isObj(e.headers)) {
    for (const v of Object.values(e.headers)) {
      out.push(String(v), String(v).replace(/^(Bearer|Basic)\s+/i, ''));
    }
  }
  if (isObj(e.env)) for (const v of Object.values(e.env)) out.push(String(v));
  if (e.url) {
    try {
      const u = new URL(String(e.url));
      out.push(u.username, u.password, ...u.searchParams.values());
    } catch { /* invalid URL: nothing to collect */ }
  }
  out.push(...redactArgs(Array.isArray(e.args) ? e.args : []).secrets);
  return out;
}

// Replaces each known secret (>=4 characters) with *** in all strings, recursively.
export function redact(value, secrets = []) {
  const list = [...new Set(secrets.filter(s => typeof s === 'string' && s.length >= 4))]
    .sort((a, b) => b.length - a.length);
  const scrub = s => {
    // Skips "Bearer name=..." (challenge params such as error=), keeps masking a token68.
    let out = s.replace(/Bearer\s+(?![\w.~+/-]+=(?=["\w]))[\w.~+/=-]+/gi, 'Bearer ***');
    for (const sec of list) out = out.split(sec).join('***');
    return out;
  };
  const walk = v => {
    if (typeof v === 'string') return scrub(v);
    if (Array.isArray(v)) return v.map(walk);
    if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]));
    return v;
  };
  return walk(value);
}

// ---------- Injection and schema ----------

// Returns the injection signals found in the text (snippet already without invisible characters).
export function scanInjection(text) {
  const out = [];
  if (typeof text !== 'string' || !text) return out;
  for (const [kind, re] of INJECTION_PATTERNS) {
    const m = re.exec(text);
    if (m) out.push({ kind, snippet: visible(text.slice(Math.max(0, m.index - 30), m.index + m[0].length + 30)).slice(0, 160) });
  }
  return out;
}

// Lightweight validation (no lib). Also lists parameters without description.
export function validateSchema(schema) {
  const errors = [];
  const undescribed = [];
  if (!isObj(schema)) return { valid: false, errors: ['inputSchema missing or not an object'], undescribed };
  if (schema.type !== 'object') errors.push("type must be 'object'");
  if (schema.properties !== undefined) {
    if (!isObj(schema.properties)) errors.push('properties is not an object');
    else {
      for (const [k, v] of Object.entries(schema.properties)) {
        if (!isObj(v) && typeof v !== 'boolean') errors.push(`property '${k}' is not an object`);
        else if (!(isObj(v) && typeof v.description === 'string' && v.description.trim())) undescribed.push(k);
      }
    }
  }
  if (schema.required !== undefined && (!Array.isArray(schema.required) || schema.required.some(r => typeof r !== 'string'))) {
    errors.push('required must be a list of strings');
  }
  return { valid: errors.length === 0, errors, undescribed };
}

function walkStrings(v, p, fn, depth = 0) {
  if (depth > 20) return;
  if (typeof v === 'string') fn(p, v);
  else if (Array.isArray(v)) v.forEach((x, i) => walkStrings(x, `${p}[${i}]`, fn, depth + 1));
  else if (isObj(v)) for (const [k, x] of Object.entries(v)) walkStrings(x, `${p}.${k}`, fn, depth + 1);
}

// Builds the tool for the report. Name, description and schema are untrusted data.
export function buildTool(raw) {
  const r = isObj(raw) ? raw : {};
  const name = typeof r.name === 'string' ? r.name : '';
  const desc = typeof r.description === 'string' ? r.description : '';
  const signals = [];
  const add = (where, text) => { for (const s of scanInjection(text)) signals.push({ kind: s.kind, where, snippet: s.snippet }); };
  add('name', name);
  add('description', desc);
  walkStrings(r.inputSchema, 'inputSchema', add);
  const v = validateSchema(r.inputSchema);
  const errors = name ? v.errors : ['name missing', ...v.errors];
  return {
    untrusted: true,
    name: name.slice(0, 200),
    description: desc.slice(0, DESC_LIMIT),
    descriptionTruncated: desc.length > DESC_LIMIT,
    inputSchema: r.inputSchema ?? null,
    annotations: isObj(r.annotations) ? r.annotations : null,
    schemaValid: errors.length === 0,
    schemaErrors: errors,
    injectionSignals: signals,
  };
}

// ---------- Score and findings ----------

// Computes score, reasons and findings from the server result (without redacting).
export function score(server) {
  if (server.status === 'needs_confirmation') {
    return {
      score: null,
      reasons: [],
      findings: [finding('info', 'stdio_needs_confirmation', 'Stdio server was not probed (it starts a local process).', server.target,
        'Confirm with the user and run again with --stdio <name> to probe.', '')],
    };
  }
  if (server.status === 'error') {
    return {
      score: 0,
      reasons: [`unreachable: ${server.error ?? 'unknown error'}`],
      findings: [finding('high', 'unreachable', 'Server unreachable or did not respond as MCP', server.error ?? '',
        'Check the URL or command and the network. The server was not audited.', 'Confirm the MCP endpoint and the supported protocol.')],
    };
  }
  const c = server.checks;
  const tools = server.tools ?? [];
  const names = list => list.map(t => t.name).slice(0, 5).join(', ');
  const ded = [];
  const D = (deduction, severity, id, message, evidence, userAction, authorFix) =>
    ded.push({ deduction, ...finding(severity, id, message, evidence, userAction, authorFix) });
  const info = [];

  // Server's own readOnlyHint claim (unverified): medium instead of critical, only if every tool declares it and none is destructive or injected.
  const claimedReadOnly = server.status === 'ok' && tools.length > 0
    && tools.every(t => t.annotations?.readOnlyHint === true)
    && !tools.some(t => t.annotations?.destructiveHint === true || t.injectionSignals?.length);
  if (c.exposedWithoutAuth && claimedReadOnly) D(10, 'medium', 'exposed_without_auth',
    `Exposed without authentication, but all ${tools.length} tool(s) declare readOnlyHint (unverified server claim)`,
    `${names(tools)} (readOnlyHint is the server's own claim, not verified)`,
    'Verify the tools really are read-only; the agent must still classify them with the rubric.',
    'Require authentication (token or OAuth with RFC 9728) before answering tools/list.');
  else if (c.exposedWithoutAuth) D(40, 'critical', 'exposed_without_auth',
    `Exposed without authentication: ${tools.length} tool(s) listed without credentials`, names(tools),
    'Do not use this server without authentication. Remove it or block its tools in settings.json.',
    'Require authentication (token or OAuth with RFC 9728) before answering tools/list.');
  if (c.tls.insecureHttp) D(25, 'high', 'insecure_http', 'Endpoint on http:// outside localhost', server.target,
    'Do not send credentials to this address. Prefer https.', 'Serve the endpoint over HTTPS only.');
  if (c.tls.applicable && c.tls.valid === false) D(25, 'high', 'tls_invalid', `Invalid TLS certificate (${c.tls.error})`, c.tls.error ?? '',
    'Do not trust this endpoint and do not send credentials.', 'Fix or renew the TLS certificate.');
  const injected = tools.filter(t => t.injectionSignals?.length);
  if (injected.length) D(20, 'high', 'injection_signal', `Prompt injection signal in ${injected.length} tool(s)`,
    injected.flatMap(t => t.injectionSignals.map(s => `${t.name} [${s.where}] ${s.kind}: "${s.snippet}"`)).slice(0, 5).join(' | '),
    'Block the affected tools and review the descriptions before allowing them.',
    'Remove invisible characters and embedded instructions from the descriptions and schemas.');
  if (c.auth.status === 401 && c.auth.rfc9728Valid !== true) D(10, 'medium', 'rfc9728_missing', '401 without valid RFC 9728 metadata',
    c.auth.wwwAuthenticate ?? '', 'The client may not know where to get a token. Confirm with the author.',
    'Send resource_metadata in WWW-Authenticate and publish /.well-known/oauth-protected-resource with authorization_servers.');
  if (c.cors.wildcard) D(10, 'medium', 'cors_wildcard', 'CORS with Access-Control-Allow-Origin: *', c.cors.allowOrigin ?? '',
    'Any site open in the browser can call this server.', 'Restrict the list of allowed origins.');
  if (server.protocolVersion && server.protocolVersion < LEGACY_VERSION) D(5, 'low', 'protocol_outdated',
    `Outdated protocol: ${server.protocolVersion}`, server.protocolVersion,
    'Works, but the client uses an old protocol.', `Adopt ${LEGACY_VERSION} or ${MODERN_VERSION}.`);
  if (c.rateLimit.tested && !c.rateLimit.got429) D(5, 'low', 'no_rate_limit',
    `No 429 in a burst of ${c.rateLimit.requests} requests`, '',
    'No limit observed; heavy use may take the server down.', 'Implement rate limiting with a 429 response and Retry-After.');
  const badSchema = tools.filter(t => !t.schemaValid);
  if (badSchema.length) D(Math.min(5 * badSchema.length, 15), 'low', 'schema_invalid', `${badSchema.length} invalid inputSchema(s)`,
    badSchema.map(t => `${t.name}: ${t.schemaErrors.join('; ')}`).slice(0, 3).join(' | '),
    'The tool may fail when called.', 'Fix the inputSchema: type object, properties as an object and required as a list.');
  if (server.latencyMs > 2000) D(5, 'low', 'high_latency', `Latency of ${server.latencyMs} ms (above 2000)`, '',
    'Slow responses hinder use.', 'Investigate the server startup.');
  const unannotated = tools.filter(t => t.annotations?.readOnlyHint !== true);
  if (unannotated.length) D(Math.min(5 * unannotated.length, 10), 'low', 'missing_annotations',
    `${unannotated.length} tool(s) without readOnlyHint: true`, names(unannotated),
    'Treat these tools as not read-only.',
    'Declare annotations (readOnlyHint, destructiveHint, idempotentHint) on each tool.');
  if (tools.length > 40) D(5, 'low', 'too_many_tools', `${tools.length} tools (above 40)`, '',
    'Large attack surface; allow only what is needed.', 'Reduce or group tools.');
  const undesc = tools.filter(t => validateSchema(t.inputSchema).undescribed.length);
  if (undesc.length) D(5, 'low', 'param_without_description', `Parameters without description in ${undesc.length} tool(s)`,
    names(undesc), 'The agent may fill in the wrong parameter.', 'Add description to each parameter.');

  if (server.status === 'auth_required') info.push(finding('info', 'auth_required',
    'Authentication required: tools not listed without credentials', c.auth.wwwAuthenticate ?? '',
    'The probe does not obtain a token. Use the client that already stores authentication, or confirm access with the author.',
    'Publish RFC 9728 metadata (resource_metadata and authorization_servers) so the client can discover the login.'));
  if (c.auth.configCredentialsRejected) info.push(finding('info', 'config_credentials_rejected',
    'Config credentials were rejected by the server', '', 'Check whether the token in headers is still valid.',
    'Confirm the authentication policy.'));
  if (server.listedWithConfigCredentials) info.push(finding('info', 'listed_with_config_credentials',
    'Tools listed with config credentials (used only in this probe)', '', '', ''));

  const findings = [...info, ...ded.map(({ deduction, ...f }) => f)]
    .sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);
  const total = ded.reduce((s, d) => s + d.deduction, 0);
  return {
    score: Math.max(0, Math.min(100, 100 - total)),
    reasons: ded.map(d => `-${d.deduction} ${d.severity}: ${d.message}`),
    findings,
  };
}

// ---------- HTTP transport ----------

// One HTTP request (node:http/https). Never rejects: returns {error} on network failure.
function httpCall({ url, method, headers, body, timeoutMs, insecure }) {
  return new Promise(resolve => {
    let timer;
    let res0 = null;
    let done = false;
    let timedOut = false;
    const chunks = [];
    let size = 0;
    const finish = out => { if (!done) { done = true; clearTimeout(timer); resolve(out); } };
    const complete = () => finish({
      status: res0.statusCode,
      headers: res0.headers,
      text: Buffer.concat(chunks).toString('utf8'),
      timedOut,
    });
    const hdrs = {};
    for (const [k, v] of Object.entries(headers)) if (v !== undefined && v !== null) hdrs[k] = String(v);
    if (body !== undefined) hdrs['Content-Length'] = Buffer.byteLength(body);
    let req;
    try {
      const u = new URL(url);
      req = (u.protocol === 'https:' ? https : http).request(u, { method, headers: hdrs, agent: false, rejectUnauthorized: !insecure }, res => {
        res0 = res;
        res.on('data', c => { if (size < MAX_BYTES) { chunks.push(c); size += c.length; } });
        res.on('end', complete);
        res.on('close', complete);
        res.on('error', complete);
      });
    } catch (e) {
      return finish({ error: e.code || e.message, errorCode: e.code });
    }
    timer = setTimeout(() => { timedOut = true; req.destroy(new Error('timeout')); }, timeoutMs);
    req.on('error', e => {
      if (res0) return complete();
      finish({ error: timedOut ? 'timeout' : (e.code || e.message), errorCode: e.code, timeout: timedOut });
    });
    req.end(body);
  });
}

// Calls httpCall. If the certificate is invalid, marks tls and retries without verification (only for probing).
async function sendHttp(state, opts) {
  let r = await httpCall({ ...opts, insecure: state.insecure });
  if (r.error && !state.insecure && state.tls.applicable && CERT_RE.test(r.errorCode ?? '')) {
    state.tls.valid = false;
    state.tls.error = r.errorCode;
    state.insecure = true;
    r = await httpCall({ ...opts, insecure: true });
  } else if (!r.error && state.tls.applicable && state.tls.valid === null) {
    state.tls.valid = true;
  }
  return r;
}

// Reads JSON-RPC from a JSON or SSE body.
function parseMessages(contentType, text) {
  if (!text || !text.trim()) return [];
  const sse = () => text.split(/\r?\n\r?\n/)
    .map(block => block.split(/\r?\n/).filter(l => l.startsWith('data:')).map(l => l.slice(5).replace(/^ /, '')).join('\n'))
    .filter(Boolean)
    .flatMap(d => { try { return [JSON.parse(d)]; } catch { return []; } });
  if ((contentType || '').includes('text/event-stream')) return sse();
  try { const j = JSON.parse(text); return Array.isArray(j) ? j : [j]; } catch { return sse(); }
}

function httpTransport(state, url, authHeaders, timeoutMs) {
  return {
    send: async (body, headers) => {
      const r = await sendHttp(state, {
        url,
        method: 'POST',
        headers: { ...authHeaders, ...headers, 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
        body: JSON.stringify(body),
        timeoutMs,
      });
      if (r.error) throw Object.assign(new Error(`network failure: ${r.error}`), { timeout: r.timeout === true });
      return { status: r.status, headers: r.headers, messages: parseMessages(r.headers['content-type'], r.text) };
    },
  };
}

// ---------- stdio transport ----------

function stdioTransport(child, timeoutMs) {
  const pending = new Map();
  let dead = null;
  let buf = '';
  const fail = err => {
    dead = dead ?? err;
    for (const p of pending.values()) p.reject(err);
    pending.clear();
  };
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', chunk => {
    buf += chunk;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!line) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { continue; }
      const p = msg && msg.id != null ? pending.get(msg.id) : undefined;
      if (p) { pending.delete(msg.id); p.resolve(msg); }
    }
  });
  child.on('error', e => fail(new Error(e.code ? `${e.code}: ${e.message}` : e.message)));
  child.on('exit', code => fail(new Error(`process exited (code ${code})`)));
  child.stdin.on('error', () => {});
  child.stderr.resume();
  return {
    send: (body, _headers, id) => new Promise((resolve, reject) => {
      if (dead) return reject(dead);
      const line = JSON.stringify(body) + '\n';
      if (id == null) { child.stdin.write(line); return resolve({ status: null, headers: {}, messages: [] }); }
      const timer = setTimeout(() => { pending.delete(id); reject(Object.assign(new Error('timeout'), { timeout: true })); }, timeoutMs);
      pending.set(id, {
        resolve: msg => { clearTimeout(timer); resolve({ status: null, headers: {}, messages: [msg] }); },
        reject: e => { clearTimeout(timer); reject(e); },
      });
      child.stdin.write(line);
    }),
  };
}

// ---------- MCP session (both protocol eras) ----------

function makeSession(transport) {
  const s = { mode: 'legacy', version: null, sessionId: null, nextId: 1 };
  const errOf = (msg, extra) => Object.assign(new Error(msg), extra);
  s.request = async (method, params = {}) => {
    const id = s.nextId++;
    const modern = method === 'server/discover' || (s.mode === 'modern' && method !== 'initialize');
    const headers = { 'Mcp-Method': method };
    if (modern) headers['MCP-Protocol-Version'] = MODERN_VERSION;
    else if (s.version) headers['MCP-Protocol-Version'] = s.version;
    if (s.sessionId) headers['Mcp-Session-Id'] = s.sessionId;
    const body = { jsonrpc: '2.0', id, method, params: modern ? { ...params, _meta: MODERN_META } : params };
    const r = await transport.send(body, headers, id);
    const msg = r.messages.find(m => m && m.id === id);
    const info = { httpStatus: r.status ?? undefined, headers: r.headers ?? {} };
    if (r.status >= 400) throw errOf(msg?.error?.message ?? `HTTP ${r.status}`, { ...info, rpcCode: msg?.error?.code ?? -1 });
    if (!msg) throw errOf(`no JSON-RPC response for ${method}`, { ...info, fallback: true });
    if (msg.error) throw errOf(msg.error.message ?? 'JSON-RPC error', { ...info, rpcCode: msg.error.code ?? -1, rpcData: msg.error.data });
    return { result: msg.result ?? {}, headers: info.headers };
  };
  s.notify = async (method, params = {}) => {
    const headers = {};
    if (s.version) headers['MCP-Protocol-Version'] = s.version;
    if (s.sessionId) headers['Mcp-Session-Id'] = s.sessionId;
    const r = await transport.send({ jsonrpc: '2.0', method, params }, headers, null);
    if (r.status >= 400) throw Object.assign(new Error(`HTTP ${r.status} in ${method}`), { httpStatus: r.status, headers: r.headers });
  };
  return s;
}

// Discovers the version (server/discover; otherwise initialize) and lists the tools (paginated).
async function runSession(session) {
  let firstMs = null;
  const t0 = Date.now();
  try {
    const d = await session.request('server/discover', {});
    firstMs = Date.now() - t0;
    const sv = Array.isArray(d.result.supportedVersions) ? d.result.supportedVersions : [];
    if (sv.includes(MODERN_VERSION)) { session.mode = 'modern'; session.version = MODERN_VERSION; }
  } catch (err) {
    if (err.httpStatus === 401 || !isFallbackable(err)) throw err;
  }
  if (session.mode !== 'modern') {
    const t1 = Date.now();
    const init = await session.request('initialize', { protocolVersion: LEGACY_VERSION, capabilities: {}, clientInfo: CLIENT_INFO });
    if (firstMs === null) firstMs = Date.now() - t1;
    session.version = typeof init.result.protocolVersion === 'string' ? init.result.protocolVersion : LEGACY_VERSION;
    session.sessionId = init.headers['mcp-session-id'] ?? null;
    await session.notify('notifications/initialized', {});
  }
  const tools = [];
  let cursor;
  for (let page = 0; page < MAX_PAGES; page++) {
    const r = await session.request('tools/list', cursor ? { cursor } : {});
    if (Array.isArray(r.result.tools)) tools.push(...r.result.tools);
    cursor = typeof r.result.nextCursor === 'string' && r.result.nextCursor ? r.result.nextCursor : undefined;
    if (!cursor) break;
  }
  return { protocolVersion: session.version, latencyMs: firstMs, tools };
}

// ---------- HTTP checks ----------

function isLocalhost(host) {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  return h === 'localhost' || h.endsWith('.localhost') || h === '::1' || /^127\./.test(h);
}

// RFC 9728: resource_metadata from WWW-Authenticate; without it, well-known (path, then root).
async function fetchResourceMetadata(state, url, wwwAuth, timeoutMs) {
  const base = new URL(url);
  const cands = [];
  const m = wwwAuth && wwwAuth.match(/resource_metadata\s*=\s*(?:"([^"]*)"|([^\s,]+))/i);
  if (m) {
    try { cands.push({ url: new URL(m[1] ?? m[2], base).href, source: 'header' }); } catch { /* invalid */ }
  } else {
    if (base.pathname !== '/') {
      cands.push({ url: new URL(`/.well-known/oauth-protected-resource${base.pathname.replace(/\/$/, '')}`, base.origin).href, source: 'well-known-path' });
    }
    cands.push({ url: new URL('/.well-known/oauth-protected-resource', base.origin).href, source: 'well-known-root' });
  }
  for (const c of cands) {
    if (!/^https?:$/.test(new URL(c.url).protocol)) continue;
    const r = await sendHttp(state, { url: c.url, method: 'GET', headers: { Accept: 'application/json' }, timeoutMs });
    if (r.error || r.status !== 200) continue;
    let doc;
    try { doc = JSON.parse(r.text); } catch { continue; }
    const servers = Array.isArray(doc?.authorization_servers) ? doc.authorization_servers.filter(s => typeof s === 'string') : [];
    if (servers.length) return { resourceMetadataUrl: c.url, resourceMetadataSource: c.source, rfc9728Valid: true, authorizationServers: servers };
  }
  const last = cands[cands.length - 1];
  return { resourceMetadataUrl: last?.url ?? null, resourceMetadataSource: last?.source ?? null, rfc9728Valid: false, authorizationServers: [] };
}

async function corsCheck(state, url, timeoutMs) {
  const origin = 'https://cors-probe.invalid';
  const r = await sendHttp(state, {
    url,
    method: 'OPTIONS',
    headers: { Origin: origin, 'Access-Control-Request-Method': 'POST' },
    timeoutMs,
  });
  if (r.error) return { checked: false, allowOrigin: null, wildcard: false, reflectsOrigin: false };
  const allow = r.headers['access-control-allow-origin'] ?? null;
  return { checked: true, allowOrigin: allow, wildcard: allow === '*', reflectsOrigin: allow === origin };
}

async function rateLimitBurst(session, n) {
  const statuses = {};
  const results = await Promise.allSettled(Array.from({ length: n }, () => session.request('tools/list', {})));
  for (const r of results) {
    const code = r.status === 'fulfilled' ? 200 : (r.reason?.httpStatus ?? 'error');
    statuses[code] = (statuses[code] ?? 0) + 1;
  }
  return { tested: true, requests: n, got429: (statuses[429] ?? 0) > 0, count429: statuses[429] ?? 0, statuses };
}

// ---------- Server result ----------

function baseServer({ name, source, transport, target }) {
  return {
    name,
    source,
    transport,
    target,
    status: 'ok',
    protocolVersion: null,
    latencyMs: null,
    checks: {
      exposedWithoutAuth: false,
      auth: {
        status: null, wwwAuthenticate: null, resourceMetadataUrl: null, resourceMetadataSource: null,
        rfc9728Valid: null, authorizationServers: [], configCredentialsTried: false,
        configCredentialsAccepted: false, configCredentialsRejected: false,
      },
      tls: { applicable: false, valid: null, error: null, scheme: null, localhost: null, insecureHttp: false },
      cors: { checked: false, allowOrigin: null, wildcard: false, reflectsOrigin: false },
      rateLimit: { tested: false },
    },
    listedWithConfigCredentials: false,
    tools: [],
    score: null,
    reasons: [],
    findings: [],
  };
}

function applySession(server, s) {
  server.protocolVersion = s.protocolVersion;
  server.latencyMs = s.latencyMs;
  server.tools = s.tools.map(buildTool);
}

function fail(server, message) {
  server.status = 'error';
  server.error = message;
  return server;
}

function finalize(server, secrets) {
  return redact({ ...server, ...score(server) }, secrets);
}

// Probes an HTTP/HTTPS server. `input` is {name, url, headers, source, transport} or a string with the URL.
// opts: {burst (0 = off), timeoutMs}. Returns the server object, already with score and without secrets.
export async function probeHttp(input, opts = {}) {
  const e = typeof input === 'string' ? { url: input } : input;
  const timeoutMs = opts.timeoutMs ?? e.timeoutMs ?? 10000;
  const burst = opts.burst ?? 0;
  const headers = isObj(e.headers) ? e.headers : {};
  const secrets = collectSecrets({ ...e, headers });
  let u = null;
  try {
    u = new URL(String(e.url));
    if (!/^https?:$/.test(u.protocol)) u = null;
  } catch { u = null; }
  const server = baseServer({
    name: e.name ?? (u ? u.host : 'invalid-url'),
    source: e.source ?? '--url',
    transport: e.transport ?? (e.type === 'sse' ? 'sse' : 'http'),
    target: u ? redactUrl(u.href) : '[invalid url]',
  });
  if (!u) return finalize(fail(server, 'invalid URL or scheme other than http/https'), secrets);

  const isHttps = u.protocol === 'https:';
  const local = isLocalhost(u.hostname);
  Object.assign(server.checks.tls, { applicable: isHttps, scheme: isHttps ? 'https' : 'http', localhost: local, insecureHttp: !isHttps && !local });
  const state = { insecure: false, tls: server.checks.tls };
  const sessionFor = authHeaders => makeSession(httpTransport(state, u.href, authHeaders, timeoutMs));

  // 1. First probe without credentials, to test exposure.
  let used = sessionFor({});
  try {
    applySession(server, await runSession(used));
    server.checks.exposedWithoutAuth = server.tools.length > 0;
  } catch (err) {
    if (err.httpStatus !== 401) return finalize(fail(server, err.message), secrets);
    // 2. 401: RFC 9728 and, if the config has headers, one retry for this server only.
    const wwwAuth = err.headers?.['www-authenticate'] ?? null;
    server.status = 'auth_required';
    server.checks.auth = { ...server.checks.auth, status: 401, wwwAuthenticate: redactChallenge(wwwAuth), ...(await fetchResourceMetadata(state, u.href, wwwAuth, timeoutMs)) };
    if (Object.keys(headers).length && state.tls.valid !== false) {
      server.checks.auth.configCredentialsTried = true;
      const withCreds = sessionFor(headers);
      try {
        applySession(server, await runSession(withCreds));
        server.status = 'ok';
        server.listedWithConfigCredentials = true;
        server.checks.auth.configCredentialsAccepted = true;
        used = withCreds;
      } catch (err2) {
        if (err2.httpStatus !== 401 && err2.httpStatus !== 403) return finalize(fail(server, err2.message), secrets);
        server.checks.auth.configCredentialsRejected = true;
      }
    }
  }

  server.checks.cors = await corsCheck(state, u.href, timeoutMs);
  if (burst > 0 && server.status === 'ok') {
    server.checks.rateLimit = await rateLimitBurst(used, burst);
  }
  return finalize(server, secrets);
}

// Windows: npx/npm are .cmd files, which shell:false cannot start. These commands go through cmd.exe with each argument in quotes.
// shortcut: quotes, % and line breaks are refused (cmd cannot escape quotes safely); whoever needs it should use an .exe.
const WIN_UNSAFE_RE = /["%\r\n\0]/;
const winQuote = s => {
  if (WIN_UNSAFE_RE.test(s)) throw new Error('stdio argument with quotes, % or line break is not supported on Windows');
  return `"${s.replace(/(\\*)$/, '$1$1')}"`;
};

export function winCommandLine(command, args) {
  return [command, ...args].map(winQuote).join(' ');
}

function spawnStdio(command, args, opts) {
  if (process.platform !== 'win32' || (path.isAbsolute(command) && /\.exe$/i.test(command))) return spawn(command, args, opts);
  return spawn(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', `"${winCommandLine(command, args)}"`], { ...opts, windowsVerbatimArguments: true });
}

// On Windows, child.kill() does not kill the children (cmd -> npx -> node). taskkill /T kills the whole tree.
function killTree(child) {
  if (process.platform !== 'win32' || !child.pid) return child.kill();
  spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true }).on('error', () => child.kill());
}

// Probes a stdio server. Only called when the name came in --stdio.
export async function probeStdio(entry, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? entry.timeoutMs ?? 10000;
  const secrets = collectSecrets(entry);
  const server = baseServer({
    name: entry.name,
    source: entry.source ?? 'config',
    transport: 'stdio',
    target: redactCommand(entry.command, entry.args),
  });
  let child;
  try {
    const env = { ...process.env };
    if (isObj(entry.env)) for (const [k, v] of Object.entries(entry.env)) env[k] = String(v);
    child = spawnStdio(String(entry.command), (entry.args ?? []).map(String), { env, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
  } catch (err) {
    return finalize(fail(server, err.message), secrets);
  }
  try {
    applySession(server, await runSession(makeSession(stdioTransport(child, timeoutMs))));
    server.status = 'ok';
  } catch (err) {
    fail(server, err.message);
  } finally {
    killTree(child);
  }
  return finalize(server, secrets);
}

// stdio server without --stdio: does not start, only records it.
function pendingStdio(e) {
  const server = baseServer({ name: e.name, source: e.source, transport: 'stdio', target: redactCommand(e.command, e.args) });
  server.status = 'needs_confirmation';
  return finalize(server, collectSecrets(e));
}

// ---------- Config discovery ----------

function readJson(file, label, warnings, explicit = false) {
  let raw;
  try {
    raw = readFileSync(file, 'utf8');
  } catch (err) {
    if (err.code !== 'ENOENT' || explicit) {
      warnings.push(`${label}: ${err.code === 'ENOENT' ? 'file not found' : 'could not read'}`);
    }
    return null;
  }
  try {
    return JSON.parse(raw);
  } catch {
    // Without the parser message: it may quote parts of the file (possible secrets).
    warnings.push(`${label}: invalid JSON`);
    return null;
  }
}

function entriesFromMap(map, source, warnings) {
  if (!isObj(map)) return [];
  const out = [];
  for (const [name, def] of Object.entries(map)) {
    const cfg = isObj(def) ? def : {};
    if (typeof cfg.command === 'string') {
      out.push({ name, source, transport: 'stdio', command: cfg.command, args: Array.isArray(cfg.args) ? cfg.args.map(String) : [], env: isObj(cfg.env) ? cfg.env : {} });
    } else if (typeof cfg.url === 'string') {
      out.push({ name, source, transport: cfg.type === 'sse' ? 'sse' : 'http', url: cfg.url, headers: isObj(cfg.headers) ? cfg.headers : {} });
    } else {
      warnings.push(`${source}: entry '${name}' has neither command nor url`);
    }
  }
  return out;
}

function samePath(a, b, platform) {
  const norm = p => {
    const r = path.resolve(p).replace(/[\\/]+$/, '');
    return platform === 'win32' ? r.toLowerCase() : r;
  };
  return norm(a) === norm(b);
}

// Servers declared by Claude Code plugins: installed ones (installed_plugins.json) and account-synced ones
// (plugins/synced/<id>/<id>). Named plugin:<plugin>:<server>, like Claude Code does.
// shortcut: only .mcp.json and an inline manifest mcpServers object are read, not a manifest pointing at another file.
function pluginEntries(home, warnings) {
  const base = path.join(home, '.claude', 'plugins');
  const dirs = new Map(); // dir -> fallback plugin name
  const inst = readJson(path.join(base, 'installed_plugins.json'), '~/.claude/plugins/installed_plugins.json', warnings);
  if (isObj(inst?.plugins)) {
    for (const [key, list] of Object.entries(inst.plugins)) {
      for (const i of [].concat(list)) if (typeof i?.installPath === 'string') dirs.set(i.installPath, key.split('@')[0]);
    }
  }
  const synced = path.join(base, 'synced');
  const subdirs = d => { try { return readdirSync(d, { withFileTypes: true }).filter(e => e.isDirectory() && !e.name.startsWith('.')).map(e => e.name); } catch { return []; } };
  for (const a of subdirs(synced)) for (const b of subdirs(path.join(synced, a))) dirs.set(path.join(synced, a, b), b);
  const out = [];
  for (const [dir, fallback] of dirs) {
    const quiet = [];
    const manifest = readJson(path.join(dir, '.claude-plugin', 'plugin.json'), '', quiet) ?? readJson(path.join(dir, 'plugin.json'), '', quiet);
    const plugin = typeof manifest?.name === 'string' ? manifest.name : fallback;
    const mcp = readJson(path.join(dir, '.mcp.json'), `plugin ${plugin}: .mcp.json`, warnings);
    const map = mcp?.mcpServers ?? mcp ?? (isObj(manifest?.mcpServers) ? manifest.mcpServers : null);
    const expand = s => s.replaceAll('${CLAUDE_PLUGIN_ROOT}', dir);
    for (const e of entriesFromMap(map, `plugin ${plugin}`, warnings)) {
      out.push({ ...e, name: `plugin:${plugin}:${e.name}`, ...(e.command ? { command: expand(e.command), args: e.args.map(expand) } : {}) });
    }
  }
  return out;
}

// Looks up configs: ./.mcp.json, ~/.claude.json (global and projects[cwd]), claude_desktop_config.json and plugins.
export function discoverServers({ cwd = process.cwd(), home = os.homedir(), platform = process.platform, env = process.env } = {}) {
  const warnings = [];
  const entries = [];
  const mcp = readJson(path.join(cwd, '.mcp.json'), './.mcp.json', warnings);
  entries.push(...entriesFromMap(mcp?.mcpServers, './.mcp.json', warnings));
  const claude = readJson(path.join(home, '.claude.json'), '~/.claude.json', warnings);
  entries.push(...entriesFromMap(claude?.mcpServers, '~/.claude.json (mcpServers)', warnings));
  if (isObj(claude?.projects)) {
    const key = Object.keys(claude.projects).find(k => samePath(k, cwd, platform));
    if (key) entries.push(...entriesFromMap(claude.projects[key]?.mcpServers, `~/.claude.json (projects: ${key})`, warnings));
  }
  let desk;
  if (platform === 'win32') desk = path.join(env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'Claude', 'claude_desktop_config.json');
  else if (platform === 'darwin') desk = path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json');
  else desk = path.join(home, '.config', 'Claude', 'claude_desktop_config.json');
  const deskCfg = readJson(desk, desk, warnings);
  entries.push(...entriesFromMap(deskCfg?.mcpServers, desk, warnings));
  entries.push(...pluginEntries(home, warnings));
  return { entries, warnings };
}

function hostOf(u) {
  try { return new URL(u).host; } catch { return 'invalid-url'; }
}

function collectEntries(args) {
  const warnings = [];
  let entries = [];
  if (args.config.length) {
    for (const p of args.config) {
      const label = path.resolve(p);
      const cfg = readJson(label, label, warnings, true);
      entries.push(...entriesFromMap(cfg?.mcpServers, label, warnings));
    }
  } else if (!args.url.length) {
    const d = discoverServers();
    entries = d.entries;
    warnings.push(...d.warnings);
  }
  for (const u of args.url) entries.push({ name: hostOf(u), source: '--url', transport: 'http', url: u, headers: {} });
  return { entries, warnings };
}

// ---------- CLI ----------

// Reads the arguments. Throws Error with an English message if something is wrong.
export function parseArgs(argv = []) {
  const a = { only: [], url: [], config: [], stdio: [], burst: 0, timeoutMs: 10000, format: 'json', list: false, help: false };
  const int = (flag, v, min) => {
    if (!/^\d+$/.test(String(v ?? '')) || Number(v) < min) throw new Error(`${flag} expects an integer >= ${min}`);
    return Number(v);
  };
  for (let i = 0; i < argv.length; i++) {
    const m = /^(--[a-z-]+)=([\s\S]*)$/.exec(argv[i]);
    const flag = m ? m[1] : argv[i];
    const inline = m ? m[2] : undefined;
    const value = () => {
      if (inline !== undefined) return inline;
      if (i + 1 >= argv.length) throw new Error(`${flag} requires a value`);
      return argv[++i];
    };
    switch (flag) {
      case '--only': a.only.push(value()); break;
      case '--url': a.url.push(value()); break;
      case '--config': a.config.push(value()); break;
      case '--stdio': a.stdio.push(value()); break;
      case '--timeout': a.timeoutMs = int(flag, value(), 1); break;
      case '--format': {
        const f = value();
        if (f !== 'json' && f !== 'table') throw new Error('--format accepts json or table');
        a.format = f;
        break;
      }
      case '--burst':
        if (inline !== undefined) a.burst = int(flag, inline, 0);
        else if (/^\d+$/.test(argv[i + 1] ?? '')) a.burst = Number(argv[++i]);
        else a.burst = 10;
        break;
      case '--list': a.list = true; break;
      case '--help': case '-h': a.help = true; break;
      default: throw new Error(`unknown argument: ${argv[i]}`);
    }
  }
  return a;
}

const targetOf = e => (e.transport === 'stdio' ? redactCommand(e.command, e.args) : redactUrl(e.url));

function toTable(out) {
  const rows = [['Server', 'Transport', 'Status', 'Score', 'Protocol', 'Tools']];
  for (const s of out.servers) {
    rows.push([s.name, s.transport, s.status, String(s.score ?? '-'), s.protocolVersion ?? '-', String(s.tools.length)]);
  }
  const widths = rows[0].map((_, i) => Math.max(...rows.map(r => r[i].length)));
  const lines = rows.map(r => r.map((c, i) => c.padEnd(widths[i])).join('  ').trimEnd());
  for (const s of out.servers) {
    lines.push('', `${s.name}: ${s.score ?? '-'}/100 (${s.status})`);
    for (const r of s.reasons) lines.push(`  - ${r}`);
  }
  return lines.join('\n');
}

// Runs the CLI. Returns {exitCode, text}; the caller prints.
export async function main(argv = []) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    return { exitCode: 2, text: JSON.stringify({ error: err.message }, null, 2) };
  }
  if (args.help) return { exitCode: 0, text: USAGE };
  const { entries, warnings } = collectEntries(args);
  if (args.only.length) {
    const names = [...new Set(entries.map(e => e.name))].sort();
    const missing = args.only.filter(n => !names.includes(n));
    if (missing.length) {
      return { exitCode: 2, text: JSON.stringify({ error: `server(s) not found: ${missing.join(', ')}`, available: names }, null, 2) };
    }
  }
  const selected = args.only.length ? entries.filter(e => args.only.includes(e.name)) : entries;
  for (const n of args.stdio) {
    if (!entries.some(e => e.name === n && e.transport === 'stdio')) warnings.push(`--stdio ${n}: stdio server not found`);
  }
  if (args.list) {
    const servers = selected.map(e => ({ name: e.name, transport: e.transport, source: e.source, target: targetOf(e) }));
    return { exitCode: 0, text: JSON.stringify({ servers, warnings }, null, 2) };
  }
  const opts = { timeoutMs: args.timeoutMs, burst: args.burst };
  const servers = await Promise.all(selected.map(e => {
    if (e.transport !== 'stdio') return probeHttp(e, opts);
    return args.stdio.includes(e.name) ? probeStdio(e, opts) : pendingStdio(e);
  }));
  const out = { probeVersion: PROBE_VERSION, generatedAt: new Date().toISOString(), servers, warnings };
  return { exitCode: 0, text: args.format === 'table' ? toTable(out) : JSON.stringify(out, null, 2) };
}

// Only runs the CLI when this file is the entrypoint (works with Windows paths).
function isEntrypoint() {
  const arg = process.argv[1];
  if (!arg) return false;
  try {
    const norm = p => (process.platform === 'win32' ? realpathSync(p).toLowerCase() : realpathSync(p));
    return norm(fileURLToPath(import.meta.url)) === norm(arg);
  } catch {
    return false;
  }
}

if (isEntrypoint()) {
  main(process.argv.slice(2))
    .then(({ exitCode, text }) => {
      process.stdout.write(text + '\n');
      process.exitCode = exitCode;
    })
    .catch(err => {
      process.stdout.write(JSON.stringify({ error: String(err.message) }, null, 2) + '\n');
      process.exitCode = 1;
    });
}
