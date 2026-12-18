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
import { APP_DOWNLOADS } from '../data/releases';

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
    sha256Prefix: 'bebfbcf74cc2d92a66b28037e7e4bda1',
    notes: 'Verified AppImage passed all 6 built-in C17 QA tests.',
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

test('all downloadable native apps exist on disk with exact SHA-256, byte count, and zero portable archives or scripts', () => {
  const downloadsDir = path.resolve(process.cwd(), 'website/public/downloads');
  const filesOnDisk = fs.readdirSync(downloadsDir);

  for (const fname of filesOnDisk) {
    assert.equal(/\.(bat|cmd|sh)$/i.test(fname), false, `Build script must not appear in downloads: ${fname}`);
    assert.equal(/\.(tar\.gz|tgz|zip)$/i.test(fname), false, `Portable archive must not appear in downloads: ${fname}`);
  }

  assert.equal(APP_DOWNLOADS.length, 3);

  for (const app of APP_DOWNLOADS) {
    const appPath = path.join(downloadsDir, app.filename);
    const appBuf = fs.readFileSync(appPath);
    assert.equal(appBuf.length, app.sizeBytes);
    const appHash = crypto.createHash('sha256').update(appBuf).digest('hex');
    assert.equal(appHash, app.sha256);
  }
});
