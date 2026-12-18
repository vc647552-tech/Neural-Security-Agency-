import test from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import {
  buildCleanArm64ElfSample,
  computeShannonEntropy,
  inspectBytesOffline,
  LAB_PRESETS,
  runTinyMlp,
} from './analyzer';

function makeStoredOrDeflateZip(
  entryName: string,
  payload: Uint8Array,
  method: 0 | 8
): Uint8Array {
  const nameBytes = new TextEncoder().encode(entryName);
  const compData = method === 8 ? zlib.deflateRawSync(payload) : payload;
  const nlen = nameBytes.length;
  const lfhSize = 30 + nlen;
  const cdSize = 46 + nlen;
  const cdOffset = lfhSize + compData.length;
  const total = cdOffset + cdSize + 22;
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);

  // Local File Header
  dv.setUint32(0, 0x04034b50, true);
  dv.setUint16(4, 20, true);
  dv.setUint16(8, method, true);
  dv.setUint32(18, compData.length, true);
  dv.setUint32(22, payload.length, true);
  dv.setUint16(26, nlen, true);
  out.set(nameBytes, 30);
  out.set(compData, lfhSize);

  // Central Directory
  dv.setUint32(cdOffset, 0x02014b50, true);
  dv.setUint16(cdOffset + 4, 20, true);
  dv.setUint16(cdOffset + 6, 20, true);
  dv.setUint16(cdOffset + 10, method, true);
  dv.setUint32(cdOffset + 20, compData.length, true);
  dv.setUint32(cdOffset + 24, payload.length, true);
  dv.setUint16(cdOffset + 28, nlen, true);
  out.set(nameBytes, cdOffset + 46);

  // EOCD
  const eocdOff = cdOffset + cdSize;
  dv.setUint32(eocdOff, 0x06054b50, true);
  dv.setUint16(eocdOff + 8, 1, true);
  dv.setUint16(eocdOff + 10, 1, true);
  dv.setUint32(eocdOff + 12, cdSize, true);
  dv.setUint32(eocdOff + 16, cdOffset, true);

  return out;
}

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

test('inspectBytesOffline avoids false positives on clean compiled ARM64/x86_64 binaries and clean DEFLATE archives', () => {
  const arm64Elf = buildCleanArm64ElfSample();
  const arm64Res = inspectBytesOffline(arm64Elf, 'service_worker_arm64.elf');
  assert.equal(arm64Res.detectedArch, 'ELF ARM64 (AArch64)');
  assert.equal(arm64Res.hasWxSection, false);
  assert.equal(arm64Res.verdict, 'CLEAN');

  // Clean high-entropy .zip containing harmless compiled ELF must remain CLEAN
  const cleanZip = makeStoredOrDeflateZip('bin/service_worker_arm64.elf', arm64Elf, 8);
  const zipRes = inspectBytesOffline(cleanZip, 'release_bundle.zip');
  assert.equal(zipRes.archiveEntriesScanned, 1);
  assert.equal(zipRes.verdict, 'CLEAN');
});

test('inspectBytesOffline detects malware inside DEFLATE ZIP, GZIP, UTF-16LE PE, and ARM64 W^X binaries', () => {
  const eicar = new TextEncoder().encode(
    'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
  );

  // Compressed DEFLATE ZIP with EICAR
  const eicarZip = makeStoredOrDeflateZip('payload/eicar.bin', eicar, 8);
  const zipRes = inspectBytesOffline(eicarZip, 'bundle.zip');
  assert.equal(zipRes.signatureMatched, true);
  assert.equal(zipRes.verdict, 'MALICIOUS');
  assert.equal(zipRes.archiveEntriesScanned, 1);

  // GZIP-compressed EICAR
  const eicarGz = new Uint8Array(zlib.gzipSync(eicar));
  const gzRes = inspectBytesOffline(eicarGz, 'sample.txt.gz');
  assert.equal(gzRes.signatureMatched, true);
  assert.equal(gzRes.verdict, 'MALICIOUS');

  // Compiled ARM64 ELF with W^X PT_LOAD + ARM64 NOP sled
  const malArm64 = new Uint8Array(512);
  malArm64[0] = 0x7f; malArm64[1] = 0x45; malArm64[2] = 0x4c; malArm64[3] = 0x46;
  malArm64[4] = 2; malArm64[5] = 1; malArm64[6] = 1;
  malArm64[16] = 2; malArm64[18] = 183; // EM_AARCH64
  malArm64[32] = 64; malArm64[54] = 56; malArm64[56] = 1;
  malArm64[64] = 1; malArm64[68] = 7; // PT_LOAD PF_R|PF_W|PF_X
  for (let i = 160; i < 160 + 10 * 4; i += 4) {
    malArm64[i] = 0x1f; malArm64[i + 1] = 0x20; malArm64[i + 2] = 0x03; malArm64[i + 3] = 0xd5;
  }
  const malArmRes = inspectBytesOffline(malArm64, 'dropper_arm64.elf');
  assert.equal(malArmRes.detectedArch, 'ELF ARM64 (AArch64)');
  assert.equal(malArmRes.hasWxSection, true);
  assert.equal(malArmRes.verdict, 'MALICIOUS');

  // Windows PE x86 (32-bit) with UTF-16LE wide strings + W^X section
  const pe = new Uint8Array(1024);
  const dv = new DataView(pe.buffer);
  pe[0] = 0x4d; pe[1] = 0x5a;
  dv.setUint32(0x3c, 0x80, true);
  pe[0x80] = 0x50; pe[0x81] = 0x45;
  dv.setUint16(0x84, 0x014c, true); // x86 32-bit
  dv.setUint16(0x86, 1, true); // 1 section
  dv.setUint16(0x94, 0x60, true); // optional hdr size
  const secOff = 0x80 + 24 + 0x60;
  pe.set(new TextEncoder().encode('UPX0'), secOff);
  dv.setUint32(secOff + 36, 0xe0000020, true); // R+W+X
  const wideStr = 'CreateRemoteThread YOUR FILES ARE ENCRYPTED';
  for (let i = 0; i < wideStr.length; i++) {
    pe[512 + i * 2] = wideStr.charCodeAt(i);
    pe[512 + i * 2 + 1] = 0;
  }
  const peRes = inspectBytesOffline(pe, 'packed_x86.exe');
  assert.equal(peRes.detectedArch, 'PE x86 (32-bit)');
  assert.equal(peRes.hasWxSection, true);
  assert.equal(peRes.verdict, 'MALICIOUS');

  // v1.3.0: valid high-entropy PNG stays CLEAN in balanced mode
  const cleanPng = new Uint8Array(128 * 1024);
  cleanPng.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  for (let i = 16; i < cleanPng.length; i++) {
    cleanPng[i] = (i * 131 + 17) & 0xff;
  }
  assert.equal(inspectBytesOffline(cleanPng, 'photo_sample.png', 'balanced').verdict, 'CLEAN');

  // v1.3.0: boot tamper + LSASS credential theft flags MALICIOUS
  const credPayload = new TextEncoder().encode(
    'bcdedit /set {default} recoveryenabled No && dump lsass.exe memory'
  );
  const credRes = inspectBytesOffline(credPayload, 'invoice.pdf.exe', 'balanced');
  assert.equal(credRes.verdict, 'MALICIOUS');
});

