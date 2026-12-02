import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { discoverServers } from '../skills/mcp-healthcheck/scripts/probe.mjs';

const w = (p, o) => { mkdirSync(join(p, '..'), { recursive: true }); writeFileSync(p, JSON.stringify(o)); };

describe('plugin server discovery', () => {
  it('finds installed and account-synced plugin servers and names them plugin:<plugin>:<server>', () => {
    const home = mkdtempSync(join(tmpdir(), 'mcp-hc-disc-'));
    try {
      const inst = join(home, '.claude', 'plugins', 'cache', 'm', 'tools', '1.0');
      w(join(inst, '.mcp.json'), { mcpServers: { local: { command: 'node', args: ['${CLAUDE_PLUGIN_ROOT}/s.js'], env: { TOKEN: 'secret123' } } } });
      w(join(home, '.claude', 'plugins', 'installed_plugins.json'), { version: 2, plugins: { 'tools@m': [{ scope: 'user', installPath: inst }] } });
      const syn = join(home, '.claude', 'plugins', 'synced', 'acct', 'cf-id');
      w(join(syn, '.claude-plugin', 'plugin.json'), { name: 'cloudflare' });
      w(join(syn, '.mcp.json'), { mcpServers: { cloudflare: { type: 'http', url: 'https://mcp.example/mcp' } } });
      const { entries, warnings } = discoverServers({ cwd: home, home, platform: 'linux', env: {} });
      assert.deepEqual(warnings, []);
      const byName = Object.fromEntries(entries.map(e => [e.name, e]));
      assert.equal(byName['plugin:cloudflare:cloudflare'].url, 'https://mcp.example/mcp');
      assert.equal(byName['plugin:cloudflare:cloudflare'].transport, 'http');
      assert.equal(byName['plugin:tools:local'].args[0], inst + '/s.js'); // CLAUDE_PLUGIN_ROOT expanded
    } finally { rmSync(home, { recursive: true, force: true }); }
  });

  it('does not scan the marketplaces folder (available, not installed)', () => {
    const home = mkdtempSync(join(tmpdir(), 'mcp-hc-disc-'));
    try {
      w(join(home, '.claude', 'plugins', 'marketplaces', 'm', 'p', '.mcp.json'), { mcpServers: { x: { url: 'https://x.example' } } });
      assert.deepEqual(discoverServers({ cwd: home, home, platform: 'linux', env: {} }).entries, []);
    } finally { rmSync(home, { recursive: true, force: true }); }
  });
});
