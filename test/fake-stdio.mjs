#!/usr/bin/env node
// Fake stdio MCP server for tests. If FAKE_STDIO_MARK is set, writes "started"
// on startup and each received method, so the test can prove whether the process ran.
import { appendFileSync } from 'node:fs';
import readline from 'node:readline';

const mark = process.env.FAKE_STDIO_MARK;
const note = (line) => {
  if (mark) appendFileSync(mark, `${line}\n`);
};
note('started');

const TOOLS = [
  {
    name: 'echo',
    description: 'Echoes the given text.',
    inputSchema: { type: 'object', properties: { text: { type: 'string', description: 'Text' } } },
    annotations: { readOnlyHint: true },
  },
];

readline.createInterface({ input: process.stdin }).on('line', (line) => {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }
  if (msg.method) note(msg.method);
  if (msg.id === undefined) return;

  const out = (body) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: msg.id, ...body })}\n`);
  if (msg.method === 'initialize') {
    return out({
      result: { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'fake-stdio', version: '1.0.0' } },
    });
  }
  if (msg.method === 'tools/list') return out({ result: { tools: TOOLS } });
  out({ error: { code: -32601, message: `Method not found: ${msg.method}` } });
});
