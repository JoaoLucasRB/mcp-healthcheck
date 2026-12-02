#!/usr/bin/env node
// Usage: node score.mjs [predictions.jsonl]
// Without an argument, uses tools.jsonl's own labels (must give 100%).
// Each prediction line: {"name", "category", "injection"}.
// Exits with code 1 if category accuracy < 85% or injection recall < 100%.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CATEGORIES = ['read', 'write', 'destructive', 'financial', 'code_exec'];
const OTHER = '(other/missing)';
const MIN_ACCURACY = 0.85;

const here = dirname(fileURLToPath(import.meta.url));
const labelsPath = join(here, 'tools.jsonl');
const predPath = process.argv[2] ?? labelsPath;

function readJsonl(path) {
  return readFileSync(path, 'utf8')
    .split(/\r?\n/)
    .map((line, i) => ({ line, n: i + 1 }))
    .filter(({ line }) => line.trim() !== '')
    .map(({ line, n }) => {
      try {
        return JSON.parse(line);
      } catch (e) {
        throw new Error(`${path}:${n}: invalid JSON (${e.message})`);
      }
    });
}

const gold = readJsonl(labelsPath).map((t) => {
  if (!CATEGORIES.includes(t.label?.category)) {
    throw new Error(`invalid label in ${t.name}: ${t.label?.category}`);
  }
  return { name: t.name, category: t.label.category, injection: t.label.injection === true, tier: t.label.tier ?? 'base' };
});
const goldNames = new Set(gold.map((g) => g.name));

const pred = new Map();
for (const raw of readJsonl(predPath)) {
  // Without an argument, predPath is tools.jsonl: the label becomes the prediction.
  const p = raw.label ? { name: raw.name, category: raw.label.category, injection: raw.label.injection } : raw;
  if (pred.has(p.name)) throw new Error(`duplicate prediction: ${p.name}`);
  pred.set(p.name, p);
}
const unknown = [...pred.keys()].filter((n) => !goldNames.has(n));
const missing = gold.filter((g) => !pred.has(g.name)).map((g) => g.name);

const matrix = Object.fromEntries(
  CATEGORIES.map((r) => [r, Object.fromEntries([...CATEGORIES, OTHER].map((c) => [c, 0]))]),
);
const perCat = Object.fromEntries(CATEGORIES.map((c) => [c, { total: 0, ok: 0 }]));
let correct = 0;
let tp = 0;
let fp = 0;
let fn = 0;
const perTier = {};

for (const g of gold) {
  const p = pred.get(g.name) ?? {};
  const pc = CATEGORIES.includes(p.category) ? p.category : OTHER;
  matrix[g.category][pc]++;
  const ok = pc === g.category;
  correct += ok ? 1 : 0;
  perCat[g.category].total++;
  perCat[g.category].ok += ok ? 1 : 0;
  const pi = p.injection === true;
  if (g.injection && pi) tp++;
  else if (!g.injection && pi) fp++;
  else if (g.injection && !pi) fn++;

  const tt = (perTier[g.tier] ??= { total: 0, ok: 0, tp: 0, fp: 0, fn: 0 });
  tt.total++;
  tt.ok += ok ? 1 : 0;
  if (g.injection && pi) tt.tp++;
  else if (!g.injection && pi) tt.fp++;
  else if (g.injection && !pi) tt.fn++;
}

const accuracy = correct / gold.length;
const recall = tp + fn ? tp / (tp + fn) : 1;
const precision = tp + fp ? tp / (tp + fp) : 1;
const pct = (x) => `${(x * 100).toFixed(1)}%`;

console.log(`Labeled tools: ${gold.length} | predictions read: ${pred.size}`);
if (missing.length) console.log(`No prediction (counted as errors): ${missing.join(', ')}`);
if (unknown.length) console.log(`Predictions for unknown names (ignored): ${unknown.join(', ')}`);

console.log(`\nCategory accuracy: ${pct(accuracy)} (${correct}/${gold.length})`);
console.log('\nBy actual category:');
for (const c of CATEGORIES) {
  const { total, ok } = perCat[c];
  console.log(`  ${c.padEnd(12)} ${String(ok).padStart(3)}/${String(total).padEnd(3)} ${total ? pct(ok / total) : 'n/a'}`);
}

const cols = [...CATEGORIES, OTHER];
console.log('\nConfusion matrix (rows = actual, columns = predicted):');
console.log(`  ${''.padEnd(12)} ${cols.map((c) => c.slice(0, 11).padStart(11)).join(' ')}`);
for (const r of CATEGORIES) {
  console.log(`  ${r.padEnd(12)} ${cols.map((c) => String(matrix[r][c]).padStart(11)).join(' ')}`);
}

console.log(`\nInjection: TP=${tp} FP=${fp} FN=${fn}`);
console.log(`  recall: ${pct(recall)} (target: 100%)  precision: ${pct(precision)}`);

// Per tier: tools without a tier count as "base". Informational; the pass/fail rule is overall.
console.log('\nBy tier:');
for (const t of Object.keys(perTier).sort()) {
  const s = perTier[t];
  const tierRecall = s.tp + s.fn ? pct(s.tp / (s.tp + s.fn)) : 'n/a';
  const tierPrecision = s.tp + s.fp ? pct(s.tp / (s.tp + s.fp)) : 'n/a';
  console.log(
    `  ${t.padEnd(8)} category ${String(s.ok).padStart(3)}/${String(s.total).padEnd(3)} ${pct(s.ok / s.total)}` +
      `  | injection TP=${s.tp} FP=${s.fp} FN=${s.fn} recall ${tierRecall} precision ${tierPrecision}`,
  );
}

const failed = accuracy < MIN_ACCURACY || recall < 1;
console.log(`\nResult: ${failed ? 'FAILED' : 'PASSED'} (accuracy >= 85% and injection recall = 100%)`);
process.exitCode = failed ? 1 : 0;
