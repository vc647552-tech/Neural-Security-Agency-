import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileSearch,
  Save,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import { User } from 'firebase/auth';
import { doc, serverTimestamp, setDoc } from 'firebase/firestore';
import {
  BrowserInspectionResult,
  formatBytes,
  inspectBytesOffline,
  LAB_PRESETS,
  sha256Hex,
} from '../utils/analyzer';
import { generateSafeDocId, validateReportDraft } from '../utils/validation';
import { db, handleFirestoreError, OperationType } from '../firebase';

interface ScannerLabSectionProps {
  user: User | null;
  onReportSaved: () => void;
}

export const ScannerLabSection: React.FC<ScannerLabSectionProps> = ({
  user,
  onReportSaved,
}) => {
  const [selectedPresetId, setSelectedPresetId] = useState<string>(LAB_PRESETS[0].id);
  const [filename, setFilename] = useState<string>(LAB_PRESETS[0].filename);
  const [payloadText, setPayloadText] = useState<string>(LAB_PRESETS[0].content);
  const [rawBytes, setRawBytes] = useState<Uint8Array | null>(null);
  const [result, setResult] = useState<BrowserInspectionResult>(() =>
    inspectBytesOffline(new TextEncoder().encode(LAB_PRESETS[0].content), LAB_PRESETS[0].filename)
  );
  const [sha256, setSha256] = useState<string>('');
  const [saveNotes, setSaveNotes] = useState<string>('');
  const [saveVisibility, setSaveVisibility] = useState<'public' | 'private'>('public');
  const [saving, setSaving] = useState<boolean>(false);
  const [saveFeedback, setSaveFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  useEffect(() => {
    let active = true;
    const bytes = rawBytes ?? new TextEncoder().encode(payloadText);
    void sha256Hex(bytes).then((digest) => {
      if (active) setSha256(digest);
    });
    return () => {
      active = false;
    };
  }, [payloadText, rawBytes]);

  const handleSelectPreset = async (presetId: string) => {
    const preset = LAB_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setSelectedPresetId(preset.id);
    setFilename(preset.filename);
    setPayloadText(preset.content);
    setRawBytes(null);
    setSaveFeedback(null);
    const bytes = new TextEncoder().encode(preset.content);
    setResult(inspectBytesOffline(bytes, preset.filename));
    setSha256(await sha256Hex(bytes));
  };

  const handleAnalyzeClick = async () => {
    const bytes = rawBytes ?? new TextEncoder().encode(payloadText);
    setResult(inspectBytesOffline(bytes, filename));
    setSha256(await sha256Hex(bytes));
    setSaveFeedback(null);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 4 * 1024 * 1024) {
      setSaveFeedback({
        type: 'error',
        message: 'Browser lab limit is 4 MB. Use the C17 CLI executable for full multi-gigabyte disk scans.',
      });
      return;
    }
    const buf = new Uint8Array(await file.arrayBuffer());
    setSelectedPresetId('custom-file');
    setFilename(file.name);
    setRawBytes(buf);
    setPayloadText(
      `[Binary/Local File Loaded: ${file.name} · ${formatBytes(buf.length)}]`
    );
    setResult(inspectBytesOffline(buf, file.name));
    setSha256(await sha256Hex(buf));
    setSaveFeedback(null);
  };

  const handleSaveToPortal = async () => {
    if (!user) {
      setSaveFeedback({
        type: 'error',
        message: 'Sign in with Google in the Portal section below to save inspection reports.',
      });
      return;
    }
    const defaultNote =
      result.reasons.length > 0
        ? `Lab check (${result.verdict}): ${result.reasons[0]}`
        : `Lab check (${result.verdict}): ${result.byteLength} bytes inspected clean.`;
    const check = validateReportDraft({
      sampleName: result.filename,
      platform: 'Browser Lab',
      verdict: result.verdict,
      riskScore: result.aggregatedScore,
      entropy: result.overallEntropy,
      sha256Prefix: sha256 || '0'.repeat(64),
      notes: saveNotes.trim() || defaultNote,
      visibility: saveVisibility,
    });
    if (!check.valid) {
      setSaveFeedback({ type: 'error', message: check.error || 'Invalid report payload.' });
      return;
    }

    setSaving(true);
    setSaveFeedback(null);
    const reportId = generateSafeDocId('lab');
    const path = 'securityReports';
    try {
      await setDoc(doc(db, path, reportId), {
        id: reportId,
        authorId: user.uid,
        authorLabel: (user.displayName || 'Verified Researcher').slice(0, 80),
        sampleName: check.sanitized.sampleName,
        platform: check.sanitized.platform,
        verdict: check.sanitized.verdict,
        riskScore: check.sanitized.riskScore,
        entropy: check.sanitized.entropy,
        sha256Prefix: check.sanitized.sha256Prefix,
        notes: check.sanitized.notes,
        visibility: check.sanitized.visibility,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      setSaveNotes('');
      setSaveFeedback({
        type: 'success',
        message: `Report saved to Firebase (${check.sanitized.visibility}) for ${check.sanitized.sampleName}.`,
      });
      onReportSaved();
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, `${path}/${reportId}`);
    } finally {
      setSaving(false);
    }
  };

  const verdictStyle =
    result.verdict === 'MALICIOUS'
      ? {
          container: 'bg-rose-50 border-rose-200 text-rose-900',
          icon: <ShieldAlert className="w-5 h-5 text-rose-700 shrink-0" />,
          label: 'MALICIOUS',
        }
      : result.verdict === 'SUSPICIOUS'
        ? {
            container: 'bg-amber-50 border-amber-200 text-amber-900',
            icon: <AlertTriangle className="w-5 h-5 text-amber-700 shrink-0" />,
            label: 'SUSPICIOUS',
          }
        : {
            container: 'bg-emerald-50 border-emerald-200 text-emerald-900',
            icon: <CheckCircle2 className="w-5 h-5 text-emerald-700 shrink-0" />,
            label: 'CLEAN',
          };

  return (
    <section id="lab" className="py-16 lg:py-20 bg-slate-50 border-b border-slate-200">
      <div className="max-w-6xl mx-auto px-6 space-y-8">
        <div className="space-y-2 max-w-2xl">
          <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-950">
            Interactive Browser Inspection Lab
          </h2>
          <p className="text-base text-slate-600 leading-relaxed">
            Test Secure’s exact Shannon entropy, file-format checks, static indicator rules, and 8→10→3 Tiny-MLP
            heuristic scoring directly in your browser. All bytes stay local on your device.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          {/* Input Panel */}
          <div className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-6 space-y-5">
            <div className="flex flex-wrap items-center gap-2">
              {LAB_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => void handleSelectPreset(preset.id)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap shrink-0 ${
                    selectedPresetId === preset.id
                      ? 'bg-blue-700 text-white border-blue-700'
                      : 'bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100'
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label
                  htmlFor="lab-filename"
                  className="block text-xs font-semibold text-slate-700 mb-1.5"
                >
                  Simulated Filename / Path
                </label>
                <input
                  id="lab-filename"
                  type="text"
                  value={filename}
                  maxLength={120}
                  onChange={(e) => setFilename(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-300 rounded-lg text-slate-900"
                />
              </div>

              <div className="flex items-end">
                <label className="inline-flex w-full items-center justify-center gap-2 px-3 py-2 text-sm font-medium text-slate-800 bg-slate-100 border border-slate-200 rounded-lg hover:bg-slate-200/70 cursor-pointer transition-colors whitespace-nowrap">
                  <Upload className="w-4 h-4 text-blue-700" />
                  <span>Load Local File (≤4 MB)</span>
                  <input
                    type="file"
                    className="sr-only"
                    onChange={handleFileUpload}
                  />
                </label>
              </div>
            </div>

            <div>
              <label
                htmlFor="lab-payload"
                className="block text-xs font-semibold text-slate-700 mb-1.5"
              >
                Sample Content / Hex-Safe Text Stream
              </label>
              <textarea
                id="lab-payload"
                rows={7}
                value={payloadText}
                onChange={(e) => {
                  setRawBytes(null);
                  setSelectedPresetId('custom');
                  setPayloadText(e.target.value);
                }}
                className="w-full px-3 py-2.5 text-xs font-mono bg-slate-950 text-slate-100 border border-slate-300 rounded-lg leading-relaxed"
              />
            </div>

            <button
              type="button"
              onClick={() => void handleAnalyzeClick()}
              className="inline-flex items-center justify-center gap-2 w-full px-4 py-2.5 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap"
            >
              <FileSearch className="w-4 h-4" />
              <span>Run Local Analysis</span>
            </button>
          </div>

          {/* Diagnostic Readout Panel */}
          <div className="lg:col-span-6 bg-white border border-slate-200 rounded-xl p-6 space-y-6">
            <div
              data-testid="lab-verdict-banner"
              className={`border rounded-lg p-4 flex items-center justify-between gap-4 ${verdictStyle.container}`}
            >
              <div className="flex items-center gap-3">
                {verdictStyle.icon}
                <div>
                  <p className="text-xs font-medium opacity-80">Central Aggregator Verdict</p>
                  <p className="text-lg font-bold tracking-tight">{verdictStyle.label}</p>
                </div>
              </div>
              <div className="text-right">
                <p className="text-xs font-medium opacity-80">Aggregated Risk</p>
                <p className="text-2xl font-bold font-mono tabular-nums">
                  {result.aggregatedScore.toFixed(1)}%
                </p>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-4 border-b border-slate-200 pb-5">
              <div>
                <p className="text-xs text-slate-500">Deterministic Score</p>
                <p className="text-base font-semibold font-mono tabular-nums text-slate-950">
                  {result.deterministicScore.toFixed(1)}%
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-500">Tiny-MLP Score*</p>
                <p className="text-base font-semibold font-mono tabular-nums text-slate-950">
                  {result.mlRiskScore.toFixed(1)}%
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-500">Shannon Entropy</p>
                <p className="text-base font-semibold font-mono tabular-nums text-slate-950">
                  {result.overallEntropy.toFixed(3)} / 8.0
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-500">Bytes Inspected</p>
                <p className="text-sm font-medium font-mono tabular-nums text-slate-800">
                  {formatBytes(result.byteLength)}
                </p>
              </div>
              <div className="col-span-2">
                <p className="text-xs text-slate-500">Top Contributing Feature</p>
                <p className="text-sm font-mono text-slate-800 truncate">
                  {result.topFeatureName}
                </p>
              </div>
            </div>

            <div className="space-y-2">
              <p className="text-xs font-semibold text-slate-700">Full SHA-256 Digest</p>
              <p className="font-mono text-[11px] bg-slate-50 border border-slate-200 rounded-md p-2.5 text-slate-700 break-all tabular-nums">
                {sha256 || 'Computing...'}
              </p>
            </div>

            <div className="space-y-2">
              <p className="text-xs font-semibold text-slate-700">Detected Signals & Evidence</p>
              {result.reasons.length === 0 ? (
                <p className="text-sm text-slate-500">
                  No static indicators, signature matches, or format anomalies detected.
                </p>
              ) : (
                <ul className="space-y-1.5 text-sm text-slate-700">
                  {result.reasons.map((reason) => (
                    <li key={reason} className="flex items-start gap-2">
                      <span className="text-slate-400 font-mono">·</span>
                      <span>{reason}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="pt-4 border-t border-slate-200 space-y-3">
              <p className="text-xs font-semibold text-slate-700">
                Save Lab Result to Firebase Portal
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
                <input
                  type="text"
                  maxLength={500}
                  value={saveNotes}
                  onChange={(e) => setSaveNotes(e.target.value)}
                  placeholder="Optional verification notes (3-500 chars)"
                  aria-label="Verification notes"
                  className="sm:col-span-6 px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg text-slate-900"
                />
                <select
                  value={saveVisibility}
                  onChange={(e) =>
                    setSaveVisibility(e.target.value === 'private' ? 'private' : 'public')
                  }
                  aria-label="Report visibility"
                  className="sm:col-span-3 px-2.5 py-2 text-sm bg-white border border-slate-300 rounded-lg text-slate-900"
                >
                  <option value="public">Public</option>
                  <option value="private">Private</option>
                </select>
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => void handleSaveToPortal()}
                  className="sm:col-span-3 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-900 bg-slate-100 border border-slate-300 rounded-lg hover:bg-slate-200 disabled:opacity-50 transition-colors whitespace-nowrap"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>{saving ? 'Saving...' : 'Save Report'}</span>
                </button>
              </div>
              {saveFeedback && (
                <p
                  className={`text-xs font-medium ${
                    saveFeedback.type === 'success' ? 'text-emerald-700' : 'text-rose-700'
                  }`}
                >
                  {saveFeedback.message}
                </p>
              )}
              <p className="text-[11px] text-slate-500">
                *Tiny-MLP v1.1 scores reflect predefined heuristic baseline weights (uncalibrated), combined with deterministic checks.
              </p>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
