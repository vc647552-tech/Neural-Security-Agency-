import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeShannonEntropy,
  inspectBytesOffline,
  LAB_PRESETS,
  runTinyMlp,
} from './analyzer';

test('computeShannonEntropy computes expected bounds for constant and varied bytes', () => {
  const zeros = new Uint8Array(1024).fill(0);
  assert.equal(computeShannonEntropy(zeros), 0);

  const uniform = new Uint8Array(256);
  for (let i = 0; i < 256; i++) uniform[i] = i;
  assert.ok(Math.abs(computeShannonEntropy(uniform) - 8.0) < 1e-9);
});

test('runTinyMlp returns finite normalized probabilities summing to 1', () => {
  const res = runTinyMlp([0.2, 0, 0, 0, 0, 0, 0, 0]);
  const sum = res.probabilities[0] + res.probabilities[1] + res.probabilities[2];
  assert.ok(Math.abs(sum - 1.0) < 1e-6);
  assert.ok(res.mlRiskScore >= 0 && res.mlRiskScore <= 100);
});

test('inspectBytesOffline classifies clean C preset vs multi-signal threat fixture', () => {
  const enc = new TextEncoder();

  const clean = inspectBytesOffline(enc.encode(LAB_PRESETS[0].content), LAB_PRESETS[0].filename);
  assert.equal(clean.verdict, 'CLEAN');
  assert.ok(clean.aggregatedScore < 38.0);

  const suspicious = inspectBytesOffline(enc.encode(LAB_PRESETS[1].content), LAB_PRESETS[1].filename);
  assert.ok(suspicious.verdict === 'SUSPICIOUS' || suspicious.verdict === 'MALICIOUS');
  assert.ok(suspicious.reasons.length >= 2);

  const malicious = inspectBytesOffline(enc.encode(LAB_PRESETS[2].content), LAB_PRESETS[2].filename);
  assert.equal(malicious.verdict, 'MALICIOUS');
  assert.ok(malicious.aggregatedScore >= 72.0);
});

test('inspectBytesOffline catches EICAR test string', () => {
  const eicar =
    'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
  const res = inspectBytesOffline(new TextEncoder().encode(eicar), 'eicar.txt');
  assert.equal(res.signatureMatched, true);
  assert.equal(res.verdict, 'MALICIOUS');
  assert.ok(res.aggregatedScore >= 98.0);
});
