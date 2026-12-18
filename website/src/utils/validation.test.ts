import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  generateSafeDocId,
  SAFE_ID_PATTERN,
  validateInquiryDraft,
  validateReportDraft,
} from './validation';
import { ALL_VERIFIABLE_HASHES, OS_APPS } from '../data/releases';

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
    sampleName: 'Secure-x86_64.AppImage',
    platform: 'Linux x86_64',
    verdict: 'CLEAN',
    riskScore: 4.2,
    entropy: 5.91,
    sha256Prefix: 'a12d711c0160d7e1203130d37e04c982',
    notes: 'Verified AppImage passed all 7 built-in security verification checks.',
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
    targetPlatform: 'Linux x86_64',
    scopeSummary: 'Evaluating air-gapped x86 and ARM scanner deployment across 40 hosts.',
  });
  assert.equal(ok.valid, true);
});

test('all downloadable Android, Windows, Linux, source, and PDF assets exist with exact SHA-256 and zero scripts', () => {
  const downloadsDir = path.resolve(process.cwd(), 'website/public/downloads');
  const filesOnDisk = fs.readdirSync(downloadsDir);

  for (const fname of filesOnDisk) {
    assert.equal(/\.(bat|cmd|sh)$/i.test(fname), false, `Build script must not appear in downloads: ${fname}`);
  }

  assert.equal(OS_APPS.length, 3);

  for (const app of OS_APPS) {
    for (const variant of app.variants) {
      const filePath = path.join(downloadsDir, variant.filename);
      const buf = fs.readFileSync(filePath);
      assert.equal(buf.length, variant.sizeBytes, `Byte count mismatch for ${variant.filename}`);
      const hash = crypto.createHash('sha256').update(buf).digest('hex');
      assert.equal(hash, variant.sha256, `SHA-256 mismatch for ${variant.filename}`);
    }
  }

  for (const entry of ALL_VERIFIABLE_HASHES) {
    const filePath = path.join(downloadsDir, entry.filename);
    const buf = fs.readFileSync(filePath);
    const hash = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(hash, entry.sha256, `Manifest hash mismatch for ${entry.filename}`);
  }

  const pdfPath = path.resolve(process.cwd(), 'website/public/docs/Secure-v1.3.0-Guide.pdf');
  const pdfBuf = fs.readFileSync(pdfPath);
  assert.equal(pdfBuf.subarray(0, 5).toString('latin1'), '%PDF-');
  assert.ok(!filesOnDisk.some((f) => f.includes('v1.2.0')), 'No stale v1.2.0 archives remain');
});
