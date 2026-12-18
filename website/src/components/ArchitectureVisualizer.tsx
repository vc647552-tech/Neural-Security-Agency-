import React, { useState } from 'react';
import { ArrowRight, CheckCircle2, Cpu, FileCode2, Layers, Lock } from 'lucide-react';
import { QA_SUITES } from '../data/releases';

interface PipelineStage {
  id: string;
  step: string;
  name: string;
  sourceFile: string;
  guarantee: string;
  summary: string;
  inputs: string;
  outputs: string;
}

const PIPELINE_STAGES: PipelineStage[] = [
  {
    id: 'sha256',
    step: 'Stage 01',
    name: 'FIPS 180-4 SHA-256 & Identity Lock',
    sourceFile: 'src/sha256.c · src/detector.c',
    guarantee: 'TOCTOU Verification + Honest Partial vs Full Reporting',
    summary:
      'Captures regular file identity (device, inode, byte size, mtime) via no-follow lstat before opening. Fast and Balanced profiles hash only inspected prefixes cleanly marked partial_sha256, while Deep or --full-hash computes the complete 256-bit digest.',
    inputs: 'Regular file stream (symlinks, FIFOs, sockets skipped)',
    outputs: 'full_sha256 / partial_sha256 + known threat hash match',
  },
  {
    id: 'format',
    step: 'Stage 02',
    name: 'Binary Format & Masquerading Guard',
    sourceFile: 'src/detector.c',
    guarantee: 'Header Magic vs Extension Consistency',
    summary:
      'Inspects magic headers for ELF, PE/MZ, Mach-O, POSIX shebangs, ZIP archives, and PDF documents. Flags executables disguised with document/media extensions, dotfile hidden binaries, and double-extension filenames (e.g. .pdf.exe).',
    inputs: 'First chunk header bytes + sanitized basename',
    outputs: 'format_risk [0..1] + stealth flags',
  },
  {
    id: 'entropy',
    step: 'Stage 03',
    name: 'Shannon Entropy & Chunk Variance',
    sourceFile: 'src/detector.c',
    guarantee: 'O(N) 256-Bucket Histogram Across 64 KB Chunks',
    summary:
      'Computes overall bits-per-byte Shannon entropy [0.0, 8.0] alongside per-chunk min/max variance to detect packed, encrypted, or high-entropy stub payloads while dampening false spikes on benign media or zip containers.',
    inputs: 'Byte histogram across inspected window',
    outputs: 'overall_entropy + max_chunk_entropy + spike_score',
  },
  {
    id: 'heuristics',
    step: 'Stage 04',
    name: '128-Byte Overlap Sliding Window',
    sourceFile: 'src/detector.c',
    guarantee: 'Zero Split-Signature Blind Spots Across 64 KB Reads',
    summary:
      'Retains the trailing 128 bytes of each 64 KB chunk buffer and prepends them to the next read window so obfuscated command patterns, memory injection APIs, persistence markers, NOP sleds, or EICAR test markers are caught even when split across buffer boundaries.',
    inputs: 'Contiguous 64 KB + 128 B overlap sliding window',
    outputs: 'behavioral_score + obfuscation_score + persistence_score',
  },
  {
    id: 'mlp',
    step: 'Stage 05',
    name: 'Offline 8 → 10 → 3 Tiny-MLP Classifier',
    sourceFile: 'src/neural_ai.c',
    guarantee: 'Finite Bounds Checking & Stable Softmax Normalization',
    summary:
      'Evaluates an 8-feature normalized vector through a ReLU hidden layer (10 neurons) and 3-class Softmax output layer (Clean, Suspicious, Malicious). Model provenance is explicitly documented as heuristic baseline weights (nsa-mlp-v1.1-heuristic-baseline), not dataset-trained.',
    inputs: '8 normalized feature scores [0.0, 1.0]',
    outputs: 'ml_risk_score [0..100] + top_feature_index',
  },
  {
    id: 'quarantine',
    step: 'Stage 06',
    name: 'Risk Aggregator & NSAQ1 Quarantine Vault',
    sourceFile: 'src/detector.c · src/quarantine.c',
    guarantee: 'Single-Indicator Safeguard + Atomic Manifest Recovery',
    summary:
      'Blends deterministic evidence (55%) with Tiny-MLP risk (45%) and prevents single weak indicators from triggering MALICIOUS verdicts. Quarantine writes strictly use O_EXCL, fsync, post-write SHA-256 verification, atomic manifest.tmp rename, manifest.bak recovery, and audit.log records.',
    inputs: 'Aggregated score + interactive user confirmation',
    outputs: 'Verdict (CLEAN / SUSPICIOUS / MALICIOUS) or verified NSAQ1 vault entry',
  },
];

export const ArchitectureVisualizer: React.FC = () => {
  const [activeId, setActiveId] = useState<string>(PIPELINE_STAGES[0].id);
  const [imgFailed, setImgFailed] = useState(false);

  const activeStage =
    PIPELINE_STAGES.find((s) => s.id === activeId) ?? PIPELINE_STAGES[0];

  return (
    <section id="architecture" className="py-16 lg:py-20 bg-white border-b border-slate-200">
      <div className="max-w-6xl mx-auto px-6 space-y-12">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
          <div className="lg:col-span-6 space-y-4">
            <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-950">
              Interactive Six-Stage Detection Architecture
            </h2>
            <p className="text-base text-slate-600 leading-relaxed">
              Every module compiles cleanly with strict C17 warnings (<code className="font-mono text-xs">-Wall -Wextra -Werror -pedantic</code>)
              and avoids dynamic third-party parsers. Select any pipeline stage below to inspect its exact C module,
              security guarantees, and data contracts.
            </p>
            <div className="pt-2 grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {QA_SUITES.map((suite) => (
                <div key={suite} className="flex items-start gap-2 text-xs text-slate-700">
                  <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0 mt-0.5" />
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
                    SHA-256 · Format Guard · Shannon Entropy · Overlap Window · Tiny-MLP · NSAQ1 Vault
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Interactive Pipeline Explorer */}
        <div className="bg-slate-50 border border-slate-200 rounded-xl p-6 space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <h3 className="text-base font-semibold text-slate-950">
              Select a C17 Pipeline Stage to Inspect
            </h3>
            <span className="text-xs font-mono text-slate-500">
              src/main.c → scanner.c → detector.c → sha256.c & neural_ai.c → quarantine.c
            </span>
          </div>

          <div
            role="tablist"
            aria-label="C17 Detection Pipeline Stages"
            className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2.5"
          >
            {PIPELINE_STAGES.map((stage) => {
              const selected = stage.id === activeId;
              return (
                <button
                  key={stage.id}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setActiveId(stage.id)}
                  className={`text-left p-3 rounded-lg border transition-colors ${
                    selected
                      ? 'bg-[#0B1120] text-white border-[#0B1120]'
                      : 'bg-white text-slate-800 border-slate-200 hover:border-slate-300'
                  }`}
                >
                  <span
                    className={`block text-[11px] font-mono ${
                      selected ? 'text-blue-400' : 'text-slate-500'
                    }`}
                  >
                    {stage.step}
                  </span>
                  <span className="mt-1 block text-xs font-semibold leading-snug">
                    {stage.name}
                  </span>
                </button>
              );
            })}
          </div>

          <div
            role="tabpanel"
            className="bg-white border border-slate-200 rounded-xl p-6 grid grid-cols-1 lg:grid-cols-12 gap-6 items-start"
          >
            <div className="lg:col-span-7 space-y-3">
              <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-500">
                <span className="inline-flex items-center gap-1.5 text-blue-700 font-semibold">
                  <FileCode2 className="w-4 h-4" />
                  <span>{activeStage.sourceFile}</span>
                </span>
                <span aria-hidden="true">·</span>
                <span>{activeStage.guarantee}</span>
              </div>
              <h4 className="text-lg font-bold text-slate-950">{activeStage.name}</h4>
              <p className="text-sm text-slate-600 leading-relaxed">{activeStage.summary}</p>
            </div>

            <div className="lg:col-span-5 space-y-3 bg-slate-50 border border-slate-200 rounded-lg p-4">
              <div className="space-y-1">
                <p className="text-xs font-semibold text-slate-700 flex items-center gap-1.5">
                  <Cpu className="w-3.5 h-3.5 text-blue-700" />
                  <span>Stage Input</span>
                </p>
                <p className="text-xs font-mono text-slate-700">{activeStage.inputs}</p>
              </div>
              <div className="pt-2 border-t border-slate-200 space-y-1">
                <p className="text-xs font-semibold text-slate-700 flex items-center gap-1.5">
                  <ArrowRight className="w-3.5 h-3.5 text-emerald-700" />
                  <span>Verified Output</span>
                </p>
                <p className="text-xs font-mono text-slate-700">{activeStage.outputs}</p>
              </div>
              <div className="pt-2 border-t border-slate-200 flex items-center gap-2 text-[11px] text-slate-500">
                <Lock className="w-3.5 h-3.5 shrink-0" />
                <span>Read-only inspection guarantee enforced by C17 tests</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
