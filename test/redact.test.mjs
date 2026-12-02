// Unit tests for redaction of the WWW-Authenticate header (no server needed).
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { redact, redactArgs, redactChallenge } from '../skills/mcp-healthcheck/scripts/probe.mjs';

const GITHUB_HEADER = 'Bearer error="invalid_request", error_description="No access token was provided in this request", resource_metadata="https://api.githubcopilot.com/.well-known/oauth-protected-resource/mcp/"';

describe('WWW-Authenticate redaction', () => {
  it('GitHub header comes out intact (error and resource_metadata are not secrets)', () => {
    assert.equal(redactChallenge(GITHUB_HEADER), GITHUB_HEADER);
    assert.equal(redact({ wwwAuthenticate: GITHUB_HEADER }, []).wwwAuthenticate, GITHUB_HEADER);
  });

  it('access_token param is masked, realm is kept', () => {
    // Same order as probeHttp (redactChallenge) followed by finalize (redact).
    const out = redact({ wwwAuthenticate: redactChallenge('Bearer realm="x", access_token="abc123"') }, []).wwwAuthenticate;
    assert.equal(out, 'Bearer realm="x", access_token="***"');
    assert.ok(!out.includes('abc123'));
  });

  it('bare token68 after the scheme is masked', () => {
    assert.equal(redactChallenge('Bearer abc123=='), 'Bearer ***');
    assert.equal(redact({ h: 'Bearer abc123' }, []).h, 'Bearer ***');
  });

  it('scheme alone and non-string values are unchanged', () => {
    assert.equal(redactChallenge('Bearer'), 'Bearer');
    assert.equal(redactChallenge(null), null);
  });

  it('secret-looking param names are masked by substring, case-insensitive; other params kept', () => {
    assert.equal(
      redactChallenge('Bearer realm="x", x_api_key="abc", client_secret="s3", error="invalid_token"'),
      'Bearer realm="x", x_api_key="***", client_secret="***", error="invalid_token"',
    );
    assert.equal(redactChallenge('Bearer Client_ID="x", API_KEY="zz12"'), 'Bearer Client_ID="x", API_KEY="***"');
  });
});

describe('argument redaction', () => {
  it('secret inside a larger arg is masked, the rest of the text is kept', () => {
    const out = redactArgs(['--header Bearer sk-abcdefghijklmnopqrstuvwxyz1234']).args;
    assert.equal(out[0], '--header Bearer ***');
    assert.ok(!out[0].includes('sk-abc'));
  });

  it('Authorization header inside a flag value is masked', () => {
    const out = redactArgs(['--header=Authorization: Bearer abc123def456']).args[0];
    assert.equal(out, '--header=Authorization: Bearer ***');
    assert.ok(!out.includes('abc123def456'));
  });

  it('URL credentials and query values are masked', () => {
    assert.equal(redactArgs(['https://u:p@host/x?token=abc']).args[0], 'https://***:***@host/x?token=***');
  });

  it('known token prefix in the middle of a string is masked', () => {
    assert.equal(redactArgs(['note ghp_abcdefghijklmnopqrstuvwxyz0123456789']).args[0], 'note ***');
  });

  it('flag=value secrets are masked', () => {
    assert.deepEqual(redactArgs(['--token=xyz']).args, ['--token=***']);
  });

  it('long high-entropy token is masked', () => {
    assert.deepEqual(redactArgs(['AbC123xYz789QwErTy456UiOpAsDf0GhJkLz']).args, ['***']);
  });

  it('harmless args are unchanged', () => {
    const args = ['--port', '8080', '@scope/pkg@1.2.3', 'https://example.com/mcp'];
    assert.deepEqual(redactArgs(args).args, args);
  });
});
