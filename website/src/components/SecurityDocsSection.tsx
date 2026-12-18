import React, { useState } from 'react';
import { Layers } from 'lucide-react';

type DocTab = 'pipeline' | 'cli' | 'security' | 'releases';

const PIPELINE_STAGES = [
  {
    id: 'sha256',
    step: '01',
    name: 'SHA-256 & Identity Lock',
    file: 'src/sha256.c',
    summary:
      'Hashes inspected file streams with FIPS 180-4 SHA-256 while locking device/inode metadata via lstat to prevent TOCTOU swaps.',
  },
  {
    id: 'format',
    step: '02',
    name: 'Format & Masquerading Check',
    file: 'src/detector.c',
    summary:
      'Verifies ELF, PE/MZ, Mach-O, shebang, PDF, and ZIP headers against filenames to catch disguised executables and double extensions.',
  },
  {
    id: 'entropy',
    step: '03',
    name: 'Shannon Entropy Analysis',
    file: 'src/detector.c',
    summary:
      'Profiles overall and per-64 KB chunk byte entropy [0.0, 8.0] to flag packed or encrypted stubs while ignoring normal compressed media.',
  },
  {
    id: 'overlap',
    step: '04',
    name: '128-Byte Overlap Window',
    file: 'src/detector.c',
    summary:
      'Preserves trailing bytes across 64 KB reads so injected API names, persistence strings, or signature markers across chunk splits are caught.',
  },
  {
    id: 'mlp',
    step: '05',
    name: 'Offline Tiny-MLP Classifier',
    file: 'src/neural_ai.c',
    summary:
      'Runs an 8 → 10 → 3 ReLU/Softmax classifier locally using transparent heuristic baseline weights with zero network calls.',
  },
  {
    id: 'quarantine',
    step: '06',
    name: 'NSAQ1 Atomic Quarantine',
    file: 'src/quarantine.c',
    summary:
      'Copies flagged files into .nsa_quarantine/ using O_EXCL, fsync, SHA-256 verification, and atomic manifest updates before unlinking originals.',
  },
];

const CLI_FLAGS = [
  { flag: '--quick', desc: 'Level 1 fast scan across user, temp, and working folders.' },
  { flag: '--full', desc: 'Level 2 full directory inspection with complete SHA-256 hashing.' },
  { flag: '--custom <path>', desc: 'Level 3 scan of a specific file or folder.' },
  { flag: '--speed fast|balanced|deep', desc: 'Sets byte limit (64 KB / 4 MB / full file).' },
  { flag: '--json --no-prompt', desc: 'Machine-readable JSON output for automation.' },
  { flag: '--quarantine-verify', desc: 'Verifies integrity of all quarantined NSAQ1 files.' },
  { flag: '--restore <id> [--overwrite]', desc: 'Restores a quarantined file safely.' },
  { flag: '--self-test', desc: 'Runs all 6 built-in C17 QA and security tests.' },
];

export const SecurityDocsSection: React.FC = () => {
  const [tab, setTab] = useState<DocTab>('pipeline');
  const [activeStageId, setActiveStageId] = useState<string>(PIPELINE_STAGES[0].id);
  const [imgFailed, setImgFailed] = useState(false);

  const activeStage =
    PIPELINE_STAGES.find((s) => s.id === activeStageId) ?? PIPELINE_STAGES[0];

  return (
    <section id="docs" className="py-12 lg:py-16 bg-slate-50 border-b border-slate-200">
      <div id="architecture" className="max-w-5xl mx-auto px-6 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div className="space-y-1.5">
            <h2 className="text-2xl font-bold tracking-tight text-slate-950">
              How Secure Works & Docs
            </h2>
            <p className="text-sm text-slate-600">
              Detection pipeline, CLI reference, security disclosures, and CI/Android details.
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Documentation Sections"
            className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start"
          >
            {(
              [
                ['pipeline', 'Pipeline'],
                ['cli', 'CLI'],
                ['security', 'Security'],
                ['releases', 'Releases & CI'],
              ] as [DocTab, string][]
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={tab === id}
                onClick={() => setTab(id)}
                className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  tab === id
                    ? 'bg-white text-slate-950 shadow-xs'
                    : 'text-slate-600 hover:text-slate-950'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          {tab === 'pipeline' && (
            <div className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
              <div className="lg:col-span-6 space-y-2">
                {PIPELINE_STAGES.map((stage) => {
                  const selected = stage.id === activeStage.id;
                  return (
                    <button
                      key={stage.id}
                      type="button"
                      onClick={() => setActiveStageId(stage.id)}
                      className={`w-full text-left px-4 py-3 rounded-lg border transition-colors flex items-center justify-between gap-3 ${
                        selected
                          ? 'bg-slate-900 text-white border-slate-900'
                          : 'bg-white text-slate-800 border-slate-200 hover:bg-slate-50'
                      }`}
                    >
                      <span className="text-sm font-medium">
                        {stage.step}. {stage.name}
                      </span>
                      <span
                        className={`text-xs font-mono shrink-0 ${
                          selected ? 'text-blue-300' : 'text-slate-400'
                        }`}
                      >
                        {stage.file}
                      </span>
                    </button>
                  );
                })}
              </div>

              <div className="lg:col-span-6 space-y-5">
                <div className="rounded-lg overflow-hidden border border-slate-200 bg-slate-100">
                  {!imgFailed ? (
                    <img
                      src="/images/engine_neural_layers.jpg"
                      alt="Layered diagram of the Secure C17 detection pipeline"
                      referrerPolicy="no-referrer"
                      onError={() => setImgFailed(true)}
                      className="w-full h-48 object-cover"
                    />
                  ) : (
                    <div className="h-48 p-6 flex items-center gap-3 text-slate-700">
                      <Layers className="w-6 h-6 text-blue-700" />
                      <span className="text-xs font-mono">6-Stage C17 Inspection Pipeline</span>
                    </div>
                  )}
                </div>
                <div className="space-y-1.5">
                  <p className="text-xs font-mono text-blue-700">{activeStage.file}</p>
                  <h3 className="text-lg font-bold text-slate-950">
                    {activeStage.step}. {activeStage.name}
                  </h3>
                  <p className="text-sm text-slate-600 leading-relaxed">{activeStage.summary}</p>
                </div>
              </div>
            </div>
          )}

          {tab === 'cli' && (
            <div className="divide-y divide-slate-200">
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
          )}

          {tab === 'security' && (
            <div className="p-6 grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="space-y-1.5">
                <h3 className="text-sm font-bold text-slate-950">01. Quarantine Is Neutralization</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Quarantined files use NSAQ1 headers, <code className="font-mono text-xs">0600</code> permissions, and{' '}
                  <code className="font-mono text-xs">0xA7</code> masking to block accidental execution—not cryptographic encryption.
                </p>
              </div>
              <div className="space-y-1.5">
                <h3 className="text-sm font-bold text-slate-950">02. Heuristic Neural Weights</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  The Tiny-MLP uses handcrafted baseline weights alongside deterministic rules rather than a cloud-trained black box.
                </p>
              </div>
              <div className="space-y-1.5">
                <h3 className="text-sm font-bold text-slate-950">03. Honest Hash Reporting</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Fast and Balanced scans report <code className="font-mono text-xs">partial_sha256</code> clearly; Deep and{' '}
                  <code className="font-mono text-xs">--full-hash</code> hash full streams.
                </p>
              </div>
              <div className="space-y-1.5">
                <h3 className="text-sm font-bold text-slate-950">04. Atomic Crash Recovery</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Originals remain untouched until <code className="font-mono text-xs">fsync</code> and SHA-256 verification succeed, with automatic{' '}
                  <code className="font-mono text-xs">manifest.bak</code> fallback.
                </p>
              </div>
            </div>
          )}

          {tab === 'releases' && (
            <div className="p-6 space-y-5">
              <div className="space-y-1.5">
                <div className="flex items-baseline justify-between gap-2">
                  <h3 className="text-sm font-bold text-slate-950">v1.1.0 — Security Audit & Multi-Platform CI</h3>
                  <span className="text-xs font-mono text-slate-500">2026-12-17</span>
                </div>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Transaction-safe quarantine, TOCTOU file identity checks, 128-byte overlap sliding window, JSON output,
                  Android JNI bridge (<code className="font-mono text-xs">android/jni/nsa_jni.c</code>), and{' '}
                  <code className="font-mono text-xs">.github/workflows/release.yml</code> across Linux, Windows, macOS, and Android.
                </p>
              </div>
              <div className="pt-4 border-t border-slate-200 space-y-1.5">
                <div className="flex items-baseline justify-between gap-2">
                  <h3 className="text-sm font-bold text-slate-950">v1.0.0 — Initial Pure C17 Engine</h3>
                  <span className="text-xs font-mono text-slate-500">2026-12-17</span>
                </div>
                <p className="text-sm text-slate-600">
                  Core C17 offline scanner, FIPS 180-4 SHA-256, Shannon entropy, and 3-level CLI.
                </p>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
