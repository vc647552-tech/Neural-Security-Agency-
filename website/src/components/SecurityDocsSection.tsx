import React, { useState } from 'react';
import { BookOpen, GitBranch, History, Shield } from 'lucide-react';

type DocTab = 'cli' | 'security' | 'releases' | 'automation';

const CLI_FLAGS = [
  { flag: '--quick', desc: 'Level 1 scan covering user, temp, and working paths (Fast default).' },
  { flag: '--full', desc: 'Level 2 deep drive inspection across filesystem trees with full SHA-256.' },
  { flag: '--custom <path>', desc: 'Level 3 inspection targeting a user-chosen file or directory.' },
  { flag: '--speed fast|balanced|deep', desc: 'Controls byte cap (64 KB / 4 MB / full stream) and recursion.' },
  { flag: '--full-hash', desc: 'Forces complete file SHA-256 computation even in Fast or Balanced mode.' },
  { flag: '--json --no-prompt', desc: 'Emits machine-readable JSON scan report for CI or automation pipelines.' },
  { flag: '--quarantine-verify', desc: 'Recomputes and verifies SHA-256 checksums of all isolated NSAQ1 files.' },
  { flag: '--restore <id> [--overwrite]', desc: 'Restores a quarantined file safely with pre/post SHA-256 verification.' },
  { flag: '--self-test', desc: 'Runs all 6 built-in C17 QA, NIST vector, TOCTOU, and stability suites.' },
];

export const SecurityDocsSection: React.FC = () => {
  const [tab, setTab] = useState<DocTab>('cli');

  return (
    <section id="docs" className="py-16 lg:py-20 bg-white border-b border-slate-200">
      <div className="max-w-6xl mx-auto px-6 space-y-8">
        <div className="space-y-2 max-w-2xl">
          <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-950">
            Documentation, Security Transparency & Release History
          </h2>
          <p className="text-base text-slate-600 leading-relaxed">
            Accurate documentation matching actual C17 behavior, explicit threat-model disclosures, and audited
            changelog milestones.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Documentation Sections"
          className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg"
        >
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'cli'}
            onClick={() => setTab('cli')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
              tab === 'cli' ? 'bg-white text-slate-950 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <BookOpen className="w-3.5 h-3.5" />
            <span>Scan Levels & CLI</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'security'}
            onClick={() => setTab('security')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
              tab === 'security' ? 'bg-white text-slate-950 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <Shield className="w-3.5 h-3.5" />
            <span>Security Disclosures</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'releases'}
            onClick={() => setTab('releases')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
              tab === 'releases' ? 'bg-white text-slate-950 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <History className="w-3.5 h-3.5" />
            <span>Release History</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'automation'}
            onClick={() => setTab('automation')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${
              tab === 'automation' ? 'bg-white text-slate-950 shadow-xs' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <GitBranch className="w-3.5 h-3.5" />
            <span>CI/CD & Android JNI</span>
          </button>
        </div>

        <div className="bg-slate-50 border border-slate-200 rounded-xl overflow-hidden">
          {tab === 'cli' && (
            <div>
              <div className="px-6 py-4 border-b border-slate-200 bg-white flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-base font-semibold text-slate-950">Command-Line Interface & Exit Codes</h3>
                <span className="text-xs font-mono text-slate-600">
                  Exit Codes: 0 clean · 1 threats · 2 error · 3 invalid args · 4 cancelled
                </span>
              </div>
              <div className="divide-y divide-slate-200 bg-white">
                {CLI_FLAGS.map((row) => (
                  <div
                    key={row.flag}
                    className="px-6 py-3.5 grid grid-cols-1 sm:grid-cols-12 gap-2 sm:gap-6 items-baseline"
                  >
                    <code className="sm:col-span-5 text-xs font-mono font-semibold text-blue-800">
                      ./secure {row.flag}
                    </code>
                    <p className="sm:col-span-7 text-sm text-slate-600">{row.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === 'security' && (
            <div className="p-6 grid grid-cols-1 md:grid-cols-2 gap-6 bg-white">
              <div className="space-y-2">
                <h3 className="text-base font-semibold text-slate-950">01. Quarantine Is Neutralization, Not Encryption</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Files moved into <code className="font-mono text-xs">.nsa_quarantine/</code> use an NSAQ1 vault header,
                  restricted POSIX <code className="font-mono text-xs">0700/0600</code> permissions, and XOR{' '}
                  <code className="font-mono text-xs">0xA7</code> masking strictly to prevent accidental execution. It is
                  explicitly not cryptographic confidentiality encryption.
                </p>
              </div>
              <div className="space-y-2">
                <h3 className="text-base font-semibold text-slate-950">02. Heuristic Baseline Neural Weights</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  The embedded <code className="font-mono text-xs">8 → 10 → 3</code> Tiny-MLP uses manually engineered
                  heuristic baseline weights (<code className="font-mono text-xs">nsa-mlp-v1.1-heuristic-baseline</code>)
                  and acts alongside deterministic rules—not as a standalone black-box authority.
                </p>
              </div>
              <div className="space-y-2">
                <h3 className="text-base font-semibold text-slate-950">03. Honest Hash & TOCTOU Integrity</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Fast and Balanced profiles display <code className="font-mono text-xs">partial_sha256</code> clearly
                  labeled as partial rather than masquerading as complete-file digests. File identity is re-verified before
                  quarantine or purge to defeat TOCTOU swaps.
                </p>
              </div>
              <div className="space-y-2">
                <h3 className="text-base font-semibold text-slate-950">04. Atomic Manifest Crash Recovery</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Original files are never unlinked until vault data and SHA-256 verification succeed on disk via{' '}
                  <code className="font-mono text-xs">fsync</code>. Manifest updates replace{' '}
                  <code className="font-mono text-xs">manifest.tmp</code> atomically with FNV-1a checksums and automatic{' '}
                  <code className="font-mono text-xs">manifest.bak</code> recovery.
                </p>
              </div>
            </div>
          )}

          {tab === 'releases' && (
            <div className="p-6 space-y-6 bg-white">
              <div className="space-y-2">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <h3 className="text-base font-bold text-slate-950">Version 1.1.0 — Security Audit & P0/P1/P2 Release</h3>
                  <span className="text-xs font-mono text-slate-500">2026-12-17</span>
                </div>
                <ul className="space-y-1.5 text-sm text-slate-600 list-disc pl-5">
                  <li>Transaction-safe quarantine with O_EXCL, fsync, pre/post SHA-256 verification, and audit.log.</li>
                  <li>Restore overwrite protection (requires explicit --overwrite flag) and strict numeric ID checks.</li>
                  <li>128-byte sliding window across 64 KB chunks catching split signatures at chunk boundaries.</li>
                  <li>Symlink cycle deduplication, FIFO/device node skipping, monotonic timing, and SIGINT handling.</li>
                  <li>Structured JSON scan output (--json), Android JNI CMake bridge, and multi-OS release pipeline.</li>
                </ul>
              </div>
              <div className="pt-4 border-t border-slate-200 space-y-2">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <h3 className="text-base font-bold text-slate-950">Version 1.0.0 — Initial C17 Platform</h3>
                  <span className="text-xs font-mono text-slate-500">2026-12-17</span>
                </div>
                <p className="text-sm text-slate-600">
                  Initial 100% C17 offline implementation with FIPS 180-4 SHA-256, Shannon entropy, and 3-level interactive scanner.
                </p>
              </div>
            </div>
          )}

          {tab === 'automation' && (
            <div className="p-6 space-y-4 bg-white">
              <h3 className="text-base font-bold text-slate-950">
                Multi-Platform GitHub Actions & Android NDK JNI Architecture
              </h3>
              <p className="text-sm text-slate-600 leading-relaxed">
                Continuous verification runs on every push via <code className="font-mono text-xs">.github/workflows/ci.yml</code>{' '}
                (Linux GCC/Clang, AddressSanitizer + UBSan, CMake + CTest, Windows MinGW). Tagged releases trigger{' '}
                <code className="font-mono text-xs">.github/workflows/release.yml</code> across Ubuntu, Windows, macOS 14
                (Universal2 via <code className="font-mono text-xs">lipo</code>), and Android NDK r27c (<code className="font-mono text-xs">arm64-v8a</code>,{' '}
                <code className="font-mono text-xs">armeabi-v7a</code>, <code className="font-mono text-xs">x86</code>, <code className="font-mono text-xs">x86_64</code>).
              </p>
              <div className="bg-slate-950 text-slate-200 rounded-lg p-4 font-mono text-xs space-y-1 overflow-x-auto">
                <p className="text-slate-400">Android JNI Wrapper Locations</p>
                <p>android/jni/CMakeLists.txt → builds libsecure_jni.so + standalone PIE CLI</p>
                <p>android/jni/nsa_jni.c → exports nativeInspectFile, nativeSelfTest, nativeEngineVersion</p>
                <p>android/app/src/main/java/org/neuralsecurityagency/secure/NativeScanner.java</p>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
