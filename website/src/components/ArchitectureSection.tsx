import React, { useState } from 'react';
import { CheckCircle2, Layers } from 'lucide-react';
import { QA_SUITES } from '../data/releases';

const CAPABILITIES = [
  {
    number: '01',
    title: 'Three Scan Levels & Speed Profiles',
    detail:
      'Run Quick Scan on high-risk user/temp paths, Full Scan across drives, or Custom Scan on any selected path. Tune depth with Fast (64 KB prefix), Balanced (4 MB), or Deep (unbounded stream + complete SHA-256).',
  },
  {
    number: '02',
    title: 'Six-Layer Read-Only Detection Pipeline',
    detail:
      'Combines FIPS 180-4 SHA-256 hashing, ELF/PE/Mach-O format masquerading checks, Shannon entropy and chunk-spike variance, 128-byte sliding overlap heuristics, an 8→10→3 Tiny-MLP, and a central multi-signal risk aggregator.',
  },
  {
    number: '03',
    title: 'Transaction-Safe Quarantine & Audit',
    detail:
      'Interactive remediation never deletes files silently. Isolating a file writes an NSAQ1 vault copy with O_EXCL, fsync durability, SHA-256 pre/post verification, atomic manifest.tmp replacement, manifest.bak crash recovery, and audit.log records.',
  },
  {
    number: '04',
    title: 'Transparent Engineering Disclosures',
    detail:
      'Quarantine XOR 0xA7 byte masking + POSIX 0700/0600 permissions neutralize accidental execution and are explicitly documented as non-cryptographic obfuscation. Tiny-MLP v1.1 weights are heuristic baseline weights, gated by deterministic evidence.',
  },
];

const CLI_EXAMPLES = [
  { flag: '--quick', desc: 'Level 1 scan of user, temp, and working paths (Fast default)' },
  { flag: '--full', desc: 'Level 2 deep system scan with complete SHA-256 hashing' },
  { flag: '--custom <path>', desc: 'Level 3 scan of a specific target file or folder' },
  { flag: '--speed fast|balanced|deep', desc: 'Override byte inspection cap and traversal depth' },
  { flag: '--json --no-prompt', desc: 'Emit structured JSON scan report for automation pipelines' },
  { flag: '--quarantine-verify', desc: 'Verify SHA-256 integrity of every isolated vault entry' },
  { flag: '--restore <id> [--overwrite]', desc: 'Safely restore and re-verify a quarantined file by numeric ID' },
  { flag: '--self-test', desc: 'Execute the 6 built-in C17 QA and security verification suites' },
];

export const ArchitectureSection: React.FC = () => {
  const [imgFailed, setImgFailed] = useState(false);

  return (
    <section id="architecture" className="py-16 lg:py-20 bg-white border-b border-slate-200">
      <div className="max-w-6xl mx-auto px-6 space-y-14">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
          <div className="lg:col-span-6 space-y-4">
            <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-950">
              Engineered in pure C17 for air-gapped reliability
            </h2>
            <p className="text-base text-slate-600 leading-relaxed">
              Every detection stage runs in-process without external libraries, network sockets, or cloud inference.
              Concurrent file modification is caught via TOCTOU file-identity checks (`dev`, `inode`, `size`, `mtime`)
              before any remediation takes place.
            </p>
            <div className="pt-2 space-y-2.5">
              {QA_SUITES.map((suite) => (
                <div key={suite} className="flex items-start gap-2.5 text-sm text-slate-700">
                  <CheckCircle2 className="w-4 h-4 text-emerald-700 mt-0.5 shrink-0" />
                  <span>{suite}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-6">
            <div className="rounded-xl overflow-hidden border border-slate-200 bg-slate-50">
              {!imgFailed ? (
                <img
                  src="/images/engine_neural_layers.jpg"
                  alt="Isometric six-layer metallic architecture of the Secure C17 detection and Tiny-MLP pipeline"
                  referrerPolicy="no-referrer"
                  onError={() => setImgFailed(true)}
                  className="w-full h-auto object-cover aspect-[4/3]"
                />
              ) : (
                <div className="aspect-[4/3] p-8 flex flex-col justify-between bg-slate-100 text-slate-900">
                  <Layers className="w-8 h-8 text-blue-700" />
                  <p className="text-sm font-mono">
                    SHA-256 · Format Inspection · Shannon Entropy · Overlap Window · Tiny-MLP · Risk Aggregator
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {CAPABILITIES.map((cap) => (
            <div key={cap.number} className="bg-slate-50 border border-slate-200 rounded-xl p-6 space-y-2.5">
              <h3 className="text-base font-semibold text-slate-950">
                {cap.number}. {cap.title}
              </h3>
              <p className="text-sm text-slate-600 leading-relaxed">{cap.detail}</p>
            </div>
          ))}
        </div>

        <div id="security" className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-base font-semibold text-slate-950">
              CLI Command & Exit Code Reference
            </h3>
            <span className="text-xs font-mono text-slate-600">
              Exit codes: 0 clean · 1 threats · 2 error · 3 bad args · 4 cancelled
            </span>
          </div>
          <div className="divide-y divide-slate-200">
            {CLI_EXAMPLES.map((row) => (
              <div
                key={row.flag}
                className="px-6 py-3.5 grid grid-cols-1 sm:grid-cols-12 gap-2 sm:gap-6 items-baseline"
              >
                <code className="sm:col-span-5 text-xs font-mono font-medium text-blue-800">
                  ./secure {row.flag}
                </code>
                <p className="sm:col-span-7 text-sm text-slate-600">{row.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
};
