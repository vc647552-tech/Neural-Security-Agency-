import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateSafeDocId,
  SAFE_ID_PATTERN,
  validateInquiryDraft,
  validateReportDraft,
} from './validation';

test('generateSafeDocId produces blueprint-compliant IDs', () => {
  const id = generateSafeDocId('report');
  assert.match(id, SAFE_ID_PATTERN);
  assert.ok(id.length <= 128);
});

test('validateReportDraft rejects invalid notes or SHA-256 and accepts valid payload', () => {
  const bad = validateReportDraft({
    sampleName: 'test.bin',
    platform: 'Browser Lab',
    verdict: 'CLEAN',
    riskScore: 12.5,
    entropy: 4.1,
    sha256Prefix: 'not-hex!',
    notes: 'Verified clean.',
    visibility: 'public',
  });
  assert.equal(bad.valid, false);

  const ok = validateReportDraft({
    sampleName: 'secure-linux-x64',
    platform: 'Linux x86_64',
    verdict: 'CLEAN',
    riskScore: 4.2,
    entropy: 5.91,
    sha256Prefix: 'aedb55011d124c4cad240c3144d53ca3',
    notes: 'Verified ELF binary passed all 6 built-in C17 QA tests.',
    visibility: 'public',
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.sanitized.riskScore, 4.2);
});

test('validateInquiryDraft rejects bad email or short summary and accepts valid inquiry', () => {
  const badEmail = validateInquiryDraft({
    organization: 'Acme Corp',
    contactEmail: 'invalid-email',
    targetPlatform: 'Linux x86_64',
    scopeSummary: 'Need offline security scan review.',
  });
  assert.equal(badEmail.valid, false);

  const ok = validateInquiryDraft({
    organization: 'Northbridge Manufacturing',
    contactEmail: 'security@northbridge.example',
    targetPlatform: 'Multi-Platform C17',
    scopeSummary: 'Evaluating air-gapped C17 scanner deployment across 40 Linux and Windows hosts.',
  });
  assert.equal(ok.valid, true);
});
