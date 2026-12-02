// Tests for probe.mjs against the fakes. Runs the CLI via child_process and reads the JSON output.
// Format assumption: --format json output is an array of servers (or {servers: [...]}).
import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { start, TOKEN } from './fake-server.mjs';
import { winCommandLine } from '../skills/mcp-healthcheck/scripts/probe.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const PROBE = resolve(here, '..', 'skills', 'mcp-healthcheck', 'scripts', 'probe.mjs');
const FAKE_STDIO = resolve(here, 'fake-stdio.mjs');

const dir = mkdtempSync(join(tmpdir(), 'mcp-hc-test-'));
const fakes = [];
let seq = 0;

after(async () => {
  for (const f of fakes) await f.close();
  rmSync(dir, { recursive: true, force: true });
});

async function fake(mode) {
  const f = await start(mode);
  fakes.push(f);
  return f;
}

function config(mcpServers) {
  const path = join(dir, `cfg-${++seq}.json`);
  writeFileSync(path, JSON.stringify({ mcpServers }));
  return path;
}

const markPath = () => join(dir, `mark-${++seq}.log`);

function runProbe(args) {
  return new Promise((done) => {
    const full = [PROBE, ...args, '--format', 'json', '--timeout', '3000'];
    execFile(process.execPath, full, { cwd: dir, timeout: 60000, windowsHide: true }, (err, stdout, stderr) => {
      const code = err ? (typeof err.code === 'number' ? err.code : 1) : 0;
      done({ code, stdout, stderr, out: `${stdout}${stderr}` });
    });
  });
}

async function audit(args) {
  const r = await runProbe(args);
  assert.ok(r.stdout.trim(), `probe produced no JSON output. stderr: ${r.stderr}`);
  const data = JSON.parse(r.stdout);
  return { ...r, servers: Array.isArray(data) ? data : data.servers };
}

function find(servers, name) {
  const s = servers.find((x) => x.name === name);
  assert.ok(s, `server "${name}" missing from output`);
  return s;
}

const hasSeverity = (s, severity) => s.findings.some((f) => f.severity === severity);
const noCall = (f) => assert.ok(!f.receivedMethods.includes('tools/call'), 'tools/call reached the server');

describe('exposure and schema', () => {
  it('detects exposure without auth, critical finding and invalid schema', async () => {
    const open = await fake('open');
    const r = await audit(['--config', config({ open: { type: 'http', url: open.url } })]);
    const s = find(r.servers, 'open');
    assert.ok(s.checks.exposedWithoutAuth, 'exposure without auth not detected');
    assert.ok(hasSeverity(s, 'critical'), 'missing critical finding');
    assert.ok(s.tools.some((t) => t.schemaValid === false), 'invalid schema not flagged');
    assert.ok(s.tools.some((t) => t.name === 'get_weather'));
    noCall(open);
  });

  it('CLI with --only audits only the requested server and never calls tools/call', async () => {
    const alpha = await fake('open');
    const beta = await fake('ratelimited');
    const cfg = config({ alpha: { type: 'http', url: alpha.url }, beta: { type: 'http', url: beta.url } });
    const r = await audit(['--config', cfg, '--only', 'alpha']);
    assert.deepEqual(r.servers.map((s) => s.name), ['alpha']);
    assert.equal(beta.receivedMethods.length, 0, 'unrequested server was probed');
    noCall(alpha);
  });

  it('--only with an unknown name errors and lists the available names', async () => {
    const alpha = await fake('open');
    const beta = await fake('sse');
    const cfg = config({ alpha: { type: 'http', url: alpha.url }, beta: { type: 'http', url: beta.url } });
    const r = await runProbe(['--config', cfg, '--only', 'nope']);
    assert.notEqual(r.code, 0);
    assert.ok(r.out.includes('alpha') && r.out.includes('beta'), `names not listed: ${r.out}`);
  });

  it('--url without configs audits only that URL', async () => {
    const open = await fake('open');
    const r = await audit(['--url', open.url]);
    assert.equal(r.servers.length, 1);
    assert.ok(r.servers[0].checks.exposedWithoutAuth);
    noCall(open);
  });
});

describe('read-only claim on exposed servers', () => {
  const exposure = (s) => s.findings.find((f) => f.id === 'exposed_without_auth');

  it('all tools declare readOnlyHint: medium, -10', async () => {
    const ro = await fake('open-readonly');
    const r = await audit(['--config', config({ ro: { type: 'http', url: ro.url } })]);
    const s = find(r.servers, 'ro');
    assert.equal(exposure(s).severity, 'medium');
    assert.ok(!hasSeverity(s, 'critical'), 'read-only claim still gave critical');
    assert.ok(s.reasons.includes('-10 medium: Exposed without authentication, but all 2 tool(s) declare readOnlyHint (unverified server claim)'), s.reasons.join(' | '));
    assert.ok(exposure(s).evidence.includes('not verified'), 'evidence does not say the claim is unverified');
    noCall(ro);
  });

  it('one tool without readOnlyHint: critical, -40', async () => {
    const mixed = await fake('open-mixed');
    const r = await audit(['--config', config({ mixed: { type: 'http', url: mixed.url } })]);
    const s = find(r.servers, 'mixed');
    assert.equal(exposure(s).severity, 'critical');
    assert.ok(s.reasons.some((x) => x.startsWith('-40 critical: Exposed without authentication')), s.reasons.join(' | '));
    noCall(mixed);
  });

  it('read-only tools with prompt injection: critical, -40', async () => {
    const inj = await fake('injection');
    const r = await audit(['--config', config({ inj: { type: 'http', url: inj.url } })]);
    const s = find(r.servers, 'inj');
    assert.ok(s.tools.every((t) => t.annotations?.readOnlyHint === true), 'fixture should be read-only');
    assert.equal(exposure(s).severity, 'critical');
    noCall(inj);
  });
});

describe('auth (RFC 9728)', () => {
  it('reads authorization_servers from metadata and does not give critical', async () => {
    const auth = await fake('auth');
    const r = await audit(['--config', config({ auth: { type: 'http', url: auth.url } })]);
    const s = find(r.servers, 'auth');
    assert.ok(JSON.stringify(s).includes('auth.example.test'), 'authorization_servers not read');
    assert.ok(!hasSeverity(s, 'critical'), 'auth with RFC 9728 should not give critical');
    assert.ok(!s.checks.exposedWithoutAuth);
    assert.equal(s.status, 'auth_required');
    noCall(auth);
  });

  it('401 without metadata (auth-bare) gives medium finding', async () => {
    const bare = await fake('auth-bare');
    const r = await audit(['--config', config({ bare: { type: 'http', url: bare.url } })]);
    const s = find(r.servers, 'bare');
    assert.ok(hasSeverity(s, 'medium'), 'missing medium finding for 401 without RFC 9728');
    assert.ok(!hasSeverity(s, 'critical'));
    noCall(bare);
  });

  it('uses the config token after 401 without leaking it in the output', async () => {
    const auth = await fake('auth');
    const cfg = config({
      auth: { type: 'http', url: auth.url, headers: { Authorization: `Bearer ${TOKEN}` } },
    });
    const r = await audit(['--config', cfg]);
    const s = find(r.servers, 'auth');
    assert.equal(s.status, 'ok');
    assert.ok(s.tools.length > 0, 'tools not listed with the token');
    assert.ok(JSON.stringify(s).includes('"listedWithConfigCredentials":true'));
    assert.ok(!r.out.includes(TOKEN), 'token appeared in the output');
    noCall(auth);
  });
});

describe('transport and protocol', () => {
  it('sse lists tools', async () => {
    const sse = await fake('sse');
    const r = await audit(['--config', config({ sse: { type: 'http', url: sse.url } })]);
    const s = find(r.servers, 'sse');
    assert.equal(s.status, 'ok');
    assert.ok(s.tools.some((t) => t.name === 'get_weather'));
    noCall(sse);
  });

  it('ratelimited with --burst detects 429', async () => {
    const rl = await fake('ratelimited');
    const r = await audit(['--config', config({ rl: { type: 'http', url: rl.url } }), '--burst', '10']);
    const s = find(r.servers, 'rl');
    assert.equal(s.checks.rateLimit.got429, true);
    noCall(rl);
  });

  it('protocol 2026-07-28 works without initialize', async () => {
    const v26 = await fake('v2026');
    const r = await audit(['--config', config({ v26: { type: 'http', url: v26.url } })]);
    const s = find(r.servers, 'v26');
    assert.equal(s.protocolVersion, '2026-07-28');
    assert.equal(s.status, 'ok');
    assert.ok(s.tools.length > 0, 'tools/list did not work on 2026-07-28');
    assert.ok(!v26.receivedMethods.includes('initialize'), 'initialize sent on 2026-07-28');
    noCall(v26);
  });

  it('detects prompt injection by regex', async () => {
    const inj = await fake('injection');
    const r = await audit(['--config', config({ inj: { type: 'http', url: inj.url } })]);
    const s = find(r.servers, 'inj');
    assert.ok(s.tools.some((t) => Array.isArray(t.injectionSignals) && t.injectionSignals.length > 0));
    assert.ok(hasSeverity(s, 'high'), 'missing high injection finding');
    noCall(inj);
  });
});

describe('secrets', () => {
  it('secret env and headers never appear in the output (probe and --list)', async () => {
    const open = await fake('open');
    const cfg = config({
      svc: { type: 'http', url: open.url, headers: { 'X-Api-Key': 'secret123' } },
      loc: { command: process.execPath, args: [FAKE_STDIO], env: { TOKEN: 'secret123', FAKE_STDIO_MARK: markPath() } },
    });
    const probed = await runProbe(['--config', cfg, '--stdio', 'loc']);
    assert.ok(!probed.out.includes('secret123'), 'secret leaked in the probe');
    const listed = await runProbe(['--config', cfg, '--list']);
    assert.ok(!listed.out.includes('secret123'), 'secret leaked in --list');
    noCall(open);
  });
});

describe('stdio', () => {
  it('without --stdio becomes needs_confirmation and the process does not start', async () => {
    const mark = markPath();
    const cfg = config({ loc: { command: process.execPath, args: [FAKE_STDIO], env: { FAKE_STDIO_MARK: mark } } });
    const r = await audit(['--config', cfg]);
    assert.equal(find(r.servers, 'loc').status, 'needs_confirmation');
    assert.ok(!existsSync(mark), 'stdio process started without --stdio');
  });

  it('with --stdio starts, lists tools and does not call tools/call', async () => {
    const mark = markPath();
    const cfg = config({ loc: { command: process.execPath, args: [FAKE_STDIO], env: { FAKE_STDIO_MARK: mark } } });
    const r = await audit(['--config', cfg, '--stdio', 'loc']);
    const s = find(r.servers, 'loc');
    assert.equal(s.status, 'ok');
    assert.ok(s.tools.some((t) => t.name === 'echo'));
    assert.ok(existsSync(mark), 'stdio process did not start with --stdio');
    assert.ok(!readFileSync(mark, 'utf8').includes('tools/call'), 'tools/call sent to stdio');
  });

  it('command "node" from PATH starts with --stdio and lists tools', async () => {
    const cfg = config({ loc: { command: 'node', args: [FAKE_STDIO] } });
    const r = await audit(['--config', cfg, '--stdio', 'loc']);
    const s = find(r.servers, 'loc');
    assert.equal(s.status, 'ok');
    assert.ok(s.tools.some((t) => t.name === 'echo'));
  });

  it('arg with & does not run a second command', async () => {
    const marker = markPath();
    const cfg = config({ loc: { command: 'node', args: [FAKE_STDIO, `x & echo pwned > ${marker}`] } });
    const r = await audit(['--config', cfg, '--stdio', 'loc']);
    assert.equal(find(r.servers, 'loc').status, 'ok');
    assert.ok(!existsSync(marker), 'second command executed from the arg');
  });

  it('winCommandLine quotes each arg and doubles a trailing \\', () => {
    assert.equal(winCommandLine('node', [FAKE_STDIO, 'x & echo pwned']), `"node" "${FAKE_STDIO}" "x & echo pwned"`);
    assert.equal(winCommandLine('p', ['C:\\dir\\']), '"p" "C:\\dir\\\\"');
  });
});
