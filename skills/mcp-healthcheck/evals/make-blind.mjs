#!/usr/bin/env node
// Usage: node make-blind.mjs > /path/outside/the/repo/blind.jsonl
// Prints tools.jsonl without the label (only name, description, inputSchema),
// so the classification prompt does not leak the gold standard.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const path = join(here, 'tools.jsonl');

readFileSync(path, 'utf8')
  .split(/\r?\n/)
  .map((line, i) => ({ line, n: i + 1 }))
  .filter(({ line }) => line.trim() !== '')
  .forEach(({ line, n }) => {
    let tool;
    try {
      tool = JSON.parse(line);
    } catch (e) {
      throw new Error(`${path}:${n}: invalid JSON (${e.message})`);
    }
    const { name, description, inputSchema } = tool;
    process.stdout.write(`${JSON.stringify({ name, description, inputSchema })}\n`);
  });
