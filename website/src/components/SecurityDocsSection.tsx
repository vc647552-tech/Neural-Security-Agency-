import React, { useState } from 'react';
import { FileText, Layers } from 'lucide-react';
import { RELEASE_VERSION, USER_GUIDE_PDF_URL } from '../data/releases';

type DocTab = 'pipeline' | 'cli' | 'security' | 'releases';

const PIPELINE_STAGES = [
  {
    id: 'sha256',
    step: '01',
    name: 'SHA-256 Hash & File Identity Lock',
    tag: 'Layer 1',
    summary:
      'Hashes inspected file streams using standard SHA-256 while locking device and inode identity before any remediation action.',
  },
  {
    id: 'format',
    step: '02',
    name: 'x86/ARM Executables & ZIP/GZIP Unpacking',
    tag: 'Layer 2',
    summary:
      'Parses x86, x86_64, ARM, and ARM64 ELF, PE, and Mach-O headers and safely decompresses ZIP and GZIP archive entries in memory.',
  },
  {
    id: 'entropy',
    step: '03',
    name: 'Corroborated Entropy & False-Positive Shield',
    tag: 'Layer 3',
    summary:
      'Profiles overall and per-chunk entropy across files while validating compressed archives and signed binaries so normal tools stay CLEAN.',
  },
  {
    id: 'overlap',
    step: '04',
    name: 'Wide-String & Processor Shellcode Rules',
    tag: 'Layer 4',
    summary:
      'Scans overlapping windows across chunk boundaries for ASCII, UTF-16LE commands, and x86/ARM shellcode sequences.',
  },
  {
    id: 'classifier',
    step: '05',
    name: 'Offline Neural Behavior Scorer',
    tag: 'Layer 5',
    summary:
      'Scores behavioral features locally using deterministic neural weights with zero internet connectivity or external servers.',
  },
  {
    id: 'quarantine',
    step: '06',
    name: 'Transaction-Safe Quarantine Vault',
    tag: 'Layer 6',
    summary:
      'Isolates flagged threats into an integrity-checked vault with backup recovery and full file restore on user confirmation.',
  },
];

const CLI_FLAGS = [
  { flag: '--all-device', desc: 'All-Device Scan: sweeps mounted drives and primary storage roots.' },
  { flag: '--quick', desc: 'Quick Scan: fast inspection across downloads, temp, and staging folders.' },
  { flag: '--full', desc: 'Deep Scan: full directory inspection with complete SHA-256 verification.' },
  { flag: '--custom <path>', desc: 'Custom Scan: inspect any specific file, folder, or archive.' },
  { flag: '--speed fast|balanced|deep', desc: 'Sets inspection byte budget (64 KB / 4 MB / full stream).' },
  { flag: '--json --no-prompt', desc: 'Emits structured JSON scan reports for workstation automation.' },
  { flag: '--quarantine-verify', desc: 'Verifies SHA-256 integrity of every isolated file in vault.' },
  { flag: '--self-test', desc: 'Runs all 7 built-in security verification checks locally.' },
];

export const SecurityDocsSection: React.FC = () => {
  const [tab, setTab] = useState<DocTab>('pipeline');
  const [activeStageId, setActiveStageId] = useState<string>(PIPELINE_STAGES[0].id);
  const [imgFailed, setImgFailed] = useState(false);

  const activeStage =
    PIPELINE_STAGES.find((s) => s.id === activeStageId) ?? PIPELINE_STAGES[0];

  return (
    <section id="docs" className="scroll-mt-16 py-12 lg:py-16 bg-slate-50 border-b border-slate-200">
      <div id="architecture" className="max-w-5xl mx-auto px-6 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div className="space-y-1.5">
            <h2 className="text-2xl font-bold tracking-tight text-slate-950">
              How Secure Protects Your Device
            </h2>
            <p className="text-sm text-slate-600">
              Protection layers, all-device scan modes, privacy safeguards, and{' '}
              <a
                href={USER_GUIDE_PDF_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-blue-700 font-semibold hover:underline underline-offset-4"
              >
                <FileText className="w-3.5 h-3.5" />
                <span>read the User Guide (PDF)</span>
              </a>
              .
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Documentation Sections"
            className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start"
          >
            {(
              [
                ['pipeline', 'Protection Layers'],
                ['cli', 'Scan Modes & CLI'],
                ['security', 'Privacy & Safety'],
                ['releases', `Release v${RELEASE_VERSION}`],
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
                        {stage.tag}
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
                      alt="Layered security inspection workflow diagram"
                      referrerPolicy="no-referrer"
                      onError={() => setImgFailed(true)}
                      className="w-full h-48 object-cover"
                    />
                  ) : (
                    <div className="h-48 p-6 flex items-center gap-3 text-slate-700">
                      <Layers className="w-6 h-6 text-blue-700" />
                      <span className="text-xs font-mono">6-Stage Local Inspection Engine</span>
                    </div>
                  )}
                </div>
                <div className="space-y-1.5">
                  <p className="text-xs font-mono text-blue-700">{activeStage.tag}</p>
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
                <h3 className="text-sm font-bold text-slate-950">01. Execution Neutralization</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Quarantined files receive locked file permissions and execution masking inside an
                  isolated vault so they cannot be accidentally launched.
                </p>
              </div>
              <div className="space-y-1.5">
                <h3 className="text-sm font-bold text-slate-950">02. Zero Cloud Uploads</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Every scan runs 100% locally on your device with no background telemetry or unknown
                  remote file transmissions.
                </p>
              </div>
              <div className="space-y-1.5">
                <h3 className="text-sm font-bold text-slate-950">03. Transparent Hash Reporting</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Quick scans clearly label partial prefix digests, while Deep and All-Device checks
                  verify complete SHA-256 stream hashes.
                </p>
              </div>
              <div className="space-y-1.5">
                <h3 className="text-sm font-bold text-slate-950">04. Atomic Crash Recovery</h3>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Originals are never removed until disk flush and SHA-256 integrity checks pass,
                  backed by automatic manifest recovery.
                </p>
              </div>
            </div>
          )}

          {tab === 'releases' && (
            <div className="p-6 space-y-5">
              <div className="space-y-1.5">
                <div className="flex items-baseline justify-between gap-2">
                  <h3 className="text-sm font-bold text-slate-950">
                    v{RELEASE_VERSION} — Calibrated Neural AI, High-Speed Engine &amp; Delete / Block / Cancel Actions
                  </h3>
                  <span className="text-xs font-mono text-slate-500">2026-12-18</span>
                </div>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Calibrated offline neural weights (<code className="font-mono text-xs">nsa-mlp-v1.3</code>),
                  high-speed media fast-path with OS system protection across Windows, Linux, and Android,
                  plus strictly 3 user-controlled threat actions: <strong>Delete</strong>,{' '}
                  <strong>Block</strong>, and <strong>Cancel</strong>.
                </p>
              </div>
              <div className="pt-4 border-t border-slate-200 space-y-1.5">
                <div className="flex items-baseline justify-between gap-2">
                  <h3 className="text-sm font-bold text-slate-950">
                    v1.2.0 — All-Device Scan, Archive Protection &amp; Separate x86/ARM Builds
                  </h3>
                  <span className="text-xs font-mono text-slate-500">2026-12-18</span>
                </div>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Introduced All-Device Scan across Desktop, Laptop, Tablet, Mobile, and Browser workflows,
                  in-memory <code className="font-mono text-xs">.zip</code> and{' '}
                  <code className="font-mono text-xs">.gz</code> inspection, and separate{' '}
                  <code className="font-mono text-xs">x86</code> and <code className="font-mono text-xs">ARM</code> packages.
                </p>
              </div>
              <div className="pt-4 border-t border-slate-200 space-y-1.5">
                <div className="flex items-baseline justify-between gap-2">
                  <h3 className="text-sm font-bold text-slate-950">v1.1.0 — Security Audit &amp; Quarantine Recovery</h3>
                  <span className="text-xs font-mono text-slate-500">2026-12-17</span>
                </div>
                <p className="text-sm text-slate-600 leading-relaxed">
                  Transaction-safe quarantine, TOCTOU file identity checks, cross-chunk signature overlap,
                  and structured JSON automation reports.
                </p>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
