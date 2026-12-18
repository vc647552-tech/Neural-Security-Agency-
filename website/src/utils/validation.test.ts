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
import {
  DEVELOPER_SOURCE_ARCHIVE,
  VERIFIED_LOCAL_BINARIES,
} from '../data/releases';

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

test('all downloadable binaries & packages exist on disk with exact SHA-256, byte count, and zero build scripts', () => {
  const downloadsDir = path.resolve(process.cwd(), 'website/public/downloads');
  const filesOnDisk = fs.readdirSync(downloadsDir);

  for (const fname of filesOnDisk) {
    assert.equal(/\.(bat|cmd|sh)$/i.test(fname), false, `Build script must not appear in downloads: ${fname}`);
  }

  for (const item of VERIFIED_LOCAL_BINARIES) {
    const binPath = path.join(downloadsDir, item.filename);
    const binBuf = fs.readFileSync(binPath);
    assert.equal(binBuf.length, item.binarySizeBytes);
    const binHash = crypto.createHash('sha256').update(binBuf).digest('hex');
    assert.equal(binHash, item.binarySha256);

    const pkgPath = path.join(downloadsDir, item.packageFilename);
    const pkgBuf = fs.readFileSync(pkgPath);
    assert.equal(pkgBuf.length, item.packageSizeBytes);
    const pkgHash = crypto.createHash('sha256').update(pkgBuf).digest('hex');
    assert.equal(pkgHash, item.packageSha256);
  }

  const srcPath = path.join(downloadsDir, DEVELOPER_SOURCE_ARCHIVE.filename);
  const srcBuf = fs.readFileSync(srcPath);
  assert.equal(srcBuf.length, DEVELOPER_SOURCE_ARCHIVE.sizeBytes);
  const srcHash = crypto.createHash('sha256').update(srcBuf).digest('hex');
  assert.equal(srcHash, DEVELOPER_SOURCE_ARCHIVE.sha256);
});
