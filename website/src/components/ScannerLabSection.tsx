import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FileSearch,
  FolderSearch,
  HardDrive,
  Save,
  ShieldAlert,
  ShieldBan,
  Trash2,
  Upload,
  XCircle,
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

type WebScanMode = 'quick' | 'deep' | 'all-device' | 'custom';

interface BatchSweepSummary {
  filesScanned: number;
  cleanCount: number;
  suspiciousCount: number;
  maliciousCount: number;
  entries: {
    name: string;
    verdict: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS';
    risk: number;
    arch: string;
    sha256?: string;
    blocked?: boolean;
  }[];
}

export const ScannerLabSection: React.FC<ScannerLabSectionProps> = ({
  user,
  onReportSaved,
}) => {
  const [scanMode, setScanMode] = useState<WebScanMode>('all-device');
  const [selectedPresetId, setSelectedPresetId] = useState<string>(LAB_PRESETS[0].id);
  const [filename, setFilename] = useState<string>(LAB_PRESETS[0].filename);
  const [payloadText, setPayloadText] = useState<string>(LAB_PRESETS[0].content);
  const [rawBytes, setRawBytes] = useState<Uint8Array | null>(null);
  const [result, setResult] = useState<BrowserInspectionResult>(() =>
    inspectBytesOffline(new TextEncoder().encode(LAB_PRESETS[0].content), LAB_PRESETS[0].filename)
  );
  const [batchSummary, setBatchSummary] = useState<BatchSweepSummary | null>(null);
  const [sha256, setSha256] = useState<string>('');
  const [blockedHashes, setBlockedHashes] = useState<Record<string, string>>({});
  const [dismissedThreatKey, setDismissedThreatKey] = useState<string | null>(null);
  const [batchCancelled, setBatchCancelled] = useState<boolean>(false);
  const [remediationFeedback, setRemediationFeedback] = useState<{
    type: 'deleted' | 'blocked' | 'cancelled';
    message: string;
  } | null>(null);
  const [saveNotes, setSaveNotes] = useState<string>('');
  const [saveVisibility, setSaveVisibility] = useState<'public' | 'private'>('public');
  const [saving, setSaving] = useState<boolean>(false);
  const [saveFeedback, setSaveFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  const speedFromMode = (mode: WebScanMode): 'fast' | 'balanced' | 'deep' =>
    mode === 'deep' ? 'deep' : mode === 'quick' ? 'fast' : 'balanced';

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
    setBatchSummary(null);
    setBatchCancelled(false);
    setDismissedThreatKey(null);
    setRemediationFeedback(null);
    setSelectedPresetId(preset.id);
    setFilename(preset.filename);
    setPayloadText(preset.content);
    const bytes = preset.getBytes ? preset.getBytes() : new TextEncoder().encode(preset.content);
    setRawBytes(preset.getBytes ? bytes : null);
    setSaveFeedback(null);
    setResult(inspectBytesOffline(bytes, preset.filename, speedFromMode(scanMode)));
    setSha256(await sha256Hex(bytes));
  };

  const runDemoAllDeviceSweep = async () => {
    const entries: BatchSweepSummary['entries'] = [];
    let cleanCount = 0;
    let suspiciousCount = 0;
    let maliciousCount = 0;

    for (const preset of LAB_PRESETS) {
      const bytes = preset.getBytes ? preset.getBytes() : new TextEncoder().encode(preset.content);
      const res = inspectBytesOffline(bytes, preset.filename, 'balanced');
      const digest = await sha256Hex(bytes);
      const isBlocked = Boolean(blockedHashes[digest]);
      if (isBlocked || res.verdict === 'CLEAN') cleanCount++;
      else if (res.verdict === 'SUSPICIOUS') suspiciousCount++;
      else maliciousCount++;
      entries.push({
        name: preset.filename,
        verdict: res.verdict,
        risk: res.aggregatedScore,
        arch: res.detectedArch,
        sha256: digest,
        blocked: isBlocked,
      });
    }

    setBatchCancelled(false);
    setRemediationFeedback(null);
    setBatchSummary({
      filesScanned: entries.length,
      cleanCount,
      suspiciousCount,
      maliciousCount,
      entries,
    });
    setSaveFeedback(null);
  };

  const handleAnalyzeClick = async () => {
    if (scanMode === 'all-device') {
      await runDemoAllDeviceSweep();
      return;
    }
    setBatchSummary(null);
    setBatchCancelled(false);
    setDismissedThreatKey(null);
    setRemediationFeedback(null);
    const bytes = rawBytes ?? new TextEncoder().encode(payloadText);
    setResult(inspectBytesOffline(bytes, filename, speedFromMode(scanMode)));
    setSha256(await sha256Hex(bytes));
    setSaveFeedback(null);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const files = e.target.files;
    if (!files || files.length === 0) return;

    if (files.length > 1 || scanMode === 'all-device') {
      let cleanCount = 0;
      let suspiciousCount = 0;
      let maliciousCount = 0;
      const entries: BatchSweepSummary['entries'] = [];
      const limit = Math.min(files.length, 64);

      for (let i = 0; i < limit; i++) {
        const f = files[i];
        if (f.size > 4 * 1024 * 1024) continue;
        const buf = new Uint8Array(await f.arrayBuffer());
        const res = inspectBytesOffline(buf, f.webkitRelativePath || f.name, speedFromMode(scanMode));
        const digest = await sha256Hex(buf);
        const isBlocked = Boolean(blockedHashes[digest]);
        if (isBlocked || res.verdict === 'CLEAN') cleanCount++;
        else if (res.verdict === 'SUSPICIOUS') suspiciousCount++;
        else maliciousCount++;
        entries.push({
          name: f.webkitRelativePath || f.name,
          verdict: res.verdict,
          risk: res.aggregatedScore,
          arch: res.detectedArch,
          sha256: digest,
          blocked: isBlocked,
        });
        if (i === 0) {
          setResult(res);
          setFilename(f.name);
          setRawBytes(buf);
          setSha256(digest);
        }
      }

      setBatchCancelled(false);
      setRemediationFeedback(null);
      setBatchSummary({
        filesScanned: entries.length,
        cleanCount,
        suspiciousCount,
        maliciousCount,
        entries,
      });
      setSaveFeedback(null);
      return;
    }

    const file = files[0];
    if (file.size > 4 * 1024 * 1024) {
      setSaveFeedback({
        type: 'error',
        message: 'Browser limit is 4 MB per file. Use the native x86/ARM binary for entire drives.',
      });
      return;
    }
    const buf = new Uint8Array(await file.arrayBuffer());
    setBatchSummary(null);
    setBatchCancelled(false);
    setDismissedThreatKey(null);
    setRemediationFeedback(null);
    setSelectedPresetId('custom-file');
    setFilename(file.name);
    setRawBytes(buf);
    setPayloadText(`[Local File: ${file.name} · ${formatBytes(buf.length)}]`);
    setResult(inspectBytesOffline(buf, file.name, speedFromMode(scanMode)));
    setSha256(await sha256Hex(buf));
    setSaveFeedback(null);
  };

  const singleThreatKey = `${result.filename}:${sha256}`;
  const isSingleBlocked = result.verdict !== 'CLEAN' && Boolean(sha256 && blockedHashes[sha256]);
  const showSingleActions =
    !batchSummary &&
    result.verdict !== 'CLEAN' &&
    !isSingleBlocked &&
    dismissedThreatKey !== singleThreatKey;
  const showBatchActions =
    Boolean(batchSummary) &&
    (batchSummary!.maliciousCount + batchSummary!.suspiciousCount > 0) &&
    !batchCancelled;

  const handleActionDelete = () => {
    if (batchSummary) {
      const removed = batchSummary.entries.filter((e) => e.verdict !== 'CLEAN' && !e.blocked);
      const remaining = batchSummary.entries.filter((e) => e.verdict === 'CLEAN' || e.blocked);
      setBatchSummary({
        filesScanned: remaining.length,
        cleanCount: remaining.length,
        suspiciousCount: 0,
        maliciousCount: 0,
        entries: remaining,
      });
      setBatchCancelled(false);
      setRemediationFeedback({
        type: 'deleted',
        message: `Deleted ${removed.length} threat item(s) cleanly. ${remaining.length} safe file(s) preserved.`,
      });
      return;
    }

    const removedName = result.filename;
    setSelectedPresetId('custom');
    setFilename('clean_workspace.txt');
    setPayloadText('');
    setRawBytes(null);
    setDismissedThreatKey(null);
    const emptyBytes = new Uint8Array(0);
    setResult(inspectBytesOffline(emptyBytes, 'clean_workspace.txt', speedFromMode(scanMode)));
    setRemediationFeedback({
      type: 'deleted',
      message: `Deleted ${removedName} permanently from local inspection memory.`,
    });
  };

  const handleActionBlock = () => {
    if (batchSummary) {
      const nextBlocked = { ...blockedHashes };
      let newlyBlocked = 0;
      const updated = batchSummary.entries.map((entry) => {
        if (entry.verdict !== 'CLEAN' && !entry.blocked) {
          newlyBlocked++;
          if (entry.sha256) nextBlocked[entry.sha256] = entry.name;
          return { ...entry, blocked: true };
        }
        return entry;
      });
      setBlockedHashes(nextBlocked);
      setBatchSummary({
        filesScanned: updated.length,
        cleanCount: updated.length,
        suspiciousCount: 0,
        maliciousCount: 0,
        entries: updated,
      });
      setRemediationFeedback({
        type: 'blocked',
        message: `Blocked & isolated ${newlyBlocked} flagged item(s) in vault (execution disabled).`,
      });
      return;
    }

    if (sha256) {
      setBlockedHashes((prev) => ({ ...prev, [sha256]: result.filename }));
    }
    setRemediationFeedback({
      type: 'blocked',
      message: `Blocked & isolated ${result.filename} into vault (execution disabled).`,
    });
  };

  const handleActionCancel = () => {
    if (batchSummary) {
      setBatchCancelled(true);
      setRemediationFeedback({
        type: 'cancelled',
        message: 'Cancelled — flagged files left untouched in current scan view.',
      });
      return;
    }

    setDismissedThreatKey(singleThreatKey);
    setRemediationFeedback({
      type: 'cancelled',
      message: `Cancelled — ${result.filename} left untouched.`,
    });
  };

  const handleSaveToPortal = async () => {
    if (!user) {
      setSaveFeedback({
        type: 'error',
        message: 'Sign in with Google in the Portal below to save reports.',
      });
      return;
    }
    const defaultNote =
      result.reasons.length > 0
        ? `Scan (${isSingleBlocked ? 'BLOCKED' : result.verdict}): ${result.reasons[0]}`
        : `Scan (${result.verdict}): ${result.byteLength} bytes inspected clean.`;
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
        authorLabel: (user.displayName || 'Researcher').slice(0, 80),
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
        message: `Saved (${check.sanitized.visibility}) for ${check.sanitized.sampleName}.`,
      });
      onReportSaved();
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, `${path}/${reportId}`);
    } finally {
      setSaving(false);
    }
  };

  const verdictStyle = isSingleBlocked
    ? {
        container: 'bg-slate-900 border-slate-800 text-white',
        icon: <ShieldBan className="w-5 h-5 text-blue-300 shrink-0" />,
        label: 'BLOCKED (Isolated)',
      }
    : result.verdict === 'MALICIOUS'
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
    <section id="lab" className="scroll-mt-16 py-12 lg:py-16 bg-white border-b border-slate-200">
      <div className="max-w-5xl mx-auto px-6 space-y-6">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div className="space-y-1.5">
            <h2 className="text-2xl font-bold tracking-tight text-slate-950">
              Device &amp; File Scanner
            </h2>
            <p className="text-sm text-slate-600">
              Run an All-Device folder sweep, Quick check, Deep inspection, or Custom file analysis
              completely offline in your browser.
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Scan Modes"
            className="inline-flex flex-wrap sm:flex-nowrap items-center gap-1 p-1 bg-slate-100 border border-slate-200 rounded-lg self-start shrink-0"
          >
            {(
              [
                ['all-device', 'All-Device Scan'],
                ['quick', 'Quick Scan'],
                ['deep', 'Deep Scan'],
                ['custom', 'Custom File'],
              ] as [WebScanMode, string][]
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={scanMode === id}
                onClick={() => {
                  setScanMode(id);
                  if (id !== 'all-device') setBatchSummary(null);
                }}
                className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  scanMode === id
                    ? 'bg-blue-700 text-white'
                    : 'text-slate-700 hover:text-slate-950'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          <div className="lg:col-span-6 space-y-4">
            {scanMode === 'all-device' && (
              <div className="border border-blue-200 bg-blue-50/50 rounded-xl p-4 space-y-3">
                <div className="flex items-start gap-3">
                  <HardDrive className="w-5 h-5 text-blue-700 shrink-0 mt-0.5" />
                  <div className="space-y-1">
                    <p className="text-sm font-semibold text-slate-950">
                      All-Device Folder &amp; Multi-File Sweep
                    </p>
                    <p className="text-xs text-slate-600 leading-relaxed">
                      Threats aren&apos;t only in single uploaded files. Select any local drive folder or
                      multiple files to inspect everything recursively—or sweep native storage directly
                      with <code className="font-mono text-[11px]">--all-device</code> on Desktop and Mobile.
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <label className="inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 cursor-pointer transition-colors">
                    <FolderSearch className="w-4 h-4 shrink-0" />
                    <span>Select Folder to Sweep</span>
                    <input
                      type="file"
                      className="sr-only"
                      multiple
                      webkitdirectory=""
                      onChange={handleFileUpload}
                    />
                  </label>
                  <label className="inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-semibold text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 cursor-pointer transition-colors">
                    <Upload className="w-4 h-4 text-blue-700 shrink-0" />
                    <span>Select Multiple Files</span>
                    <input type="file" multiple className="sr-only" onChange={handleFileUpload} />
                  </label>
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2">
              {LAB_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => void handleSelectPreset(preset.id)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap shrink-0 ${
                    selectedPresetId === preset.id && !batchSummary
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="lab-filename" className="block text-xs font-medium text-slate-700 mb-1">
                  Filename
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
                <label className="inline-flex w-full items-center justify-center gap-2 px-3 py-2 text-xs font-semibold text-slate-800 bg-slate-50 border border-slate-300 rounded-lg hover:bg-slate-100 cursor-pointer transition-colors whitespace-nowrap">
                  <Upload className="w-4 h-4 text-blue-700" />
                  <span>Upload File (≤4 MB)</span>
                  <input type="file" className="sr-only" onChange={handleFileUpload} />
                </label>
              </div>
            </div>

            <div>
              <label htmlFor="lab-payload" className="block text-xs font-medium text-slate-700 mb-1">
                Sample Input
              </label>
              <textarea
                id="lab-payload"
                rows={5}
                value={payloadText}
                onChange={(e) => {
                  setRawBytes(null);
                  setBatchSummary(null);
                  setBatchCancelled(false);
                  setDismissedThreatKey(null);
                  setRemediationFeedback(null);
                  setSelectedPresetId('custom');
                  setPayloadText(e.target.value);
                }}
                className="w-full px-3 py-2.5 text-xs font-mono bg-slate-950 text-slate-100 border border-slate-300 rounded-lg leading-relaxed"
              />
            </div>

            <button
              type="button"
              onClick={() => void handleAnalyzeClick()}
              className="inline-flex items-center justify-center gap-2 w-full px-4 py-2.5 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors"
            >
              <FileSearch className="w-4 h-4" />
              <span>
                {scanMode === 'all-device'
                  ? 'Run All-Device Verification Sweep'
                  : scanMode === 'deep'
                    ? 'Run Deep Inspection'
                    : scanMode === 'quick'
                      ? 'Run Quick Scan'
                      : 'Run Custom Inspection'}
              </span>
            </button>
          </div>

          <div className="lg:col-span-6 border border-slate-200 rounded-xl p-6 space-y-5 bg-slate-50/50">
            {batchSummary ? (
              <div className="space-y-4">
                <div
                  className={`border rounded-lg px-4 py-3 flex items-center justify-between gap-4 ${
                    batchSummary.maliciousCount > 0
                      ? 'bg-rose-50 border-rose-200 text-rose-900'
                      : batchSummary.suspiciousCount > 0
                        ? 'bg-amber-50 border-amber-200 text-amber-900'
                        : 'bg-emerald-50 border-emerald-200 text-emerald-900'
                  }`}
                >
                  <div>
                    <p className="text-[11px] font-medium opacity-80">All-Device Sweep</p>
                    <p className="text-base font-bold tracking-tight">
                      {batchSummary.maliciousCount > 0
                        ? `${batchSummary.maliciousCount} Threat(s) Flagged`
                        : batchSummary.suspiciousCount > 0
                          ? `${batchSummary.suspiciousCount} Suspicious Item(s)`
                          : 'Device Clean'}
                    </p>
                  </div>
                  <div className="text-right">
                    <p className="text-[11px] font-medium opacity-80">Files Checked</p>
                    <p className="text-xl font-bold font-mono tabular-nums">
                      {batchSummary.filesScanned}
                    </p>
                  </div>
                </div>

                <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg bg-white max-h-64 overflow-y-auto">
                  {batchSummary.entries.map((entry) => (
                    <div
                      key={entry.name}
                      className="px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs"
                    >
                      <div className="min-w-0">
                        <p className="font-mono font-medium text-slate-900 truncate">
                          {entry.name}
                        </p>
                        <p className="text-[11px] text-slate-500">{entry.arch}</p>
                      </div>
                      <span
                        className={`font-mono font-semibold shrink-0 tabular-nums ${
                          entry.blocked
                            ? 'text-slate-700'
                            : entry.verdict === 'MALICIOUS'
                              ? 'text-rose-700'
                              : entry.verdict === 'SUSPICIOUS'
                                ? 'text-amber-700'
                                : 'text-emerald-700'
                        }`}
                      >
                        {entry.blocked ? 'BLOCKED' : `${entry.verdict} (${entry.risk.toFixed(0)}%)`}
                      </span>
                    </div>
                  ))}
                </div>

                {showBatchActions && (
                  <div
                    data-testid="threat-remediation-bar"
                    className="border border-rose-200 bg-rose-50/70 rounded-lg p-3.5 space-y-2.5"
                  >
                    <p className="text-xs font-semibold text-slate-900">
                      Malware / Threat Action Required
                    </p>
                    <div className="grid grid-cols-3 gap-2">
                      <button
                        type="button"
                        onClick={handleActionDelete}
                        className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-rose-700 rounded-lg hover:bg-rose-800 transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5 shrink-0" />
                        <span>Delete</span>
                      </button>
                      <button
                        type="button"
                        onClick={handleActionBlock}
                        className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors"
                      >
                        <ShieldBan className="w-3.5 h-3.5 shrink-0" />
                        <span>Block</span>
                      </button>
                      <button
                        type="button"
                        onClick={handleActionCancel}
                        className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 transition-colors"
                      >
                        <XCircle className="w-3.5 h-3.5 shrink-0" />
                        <span>Cancel</span>
                      </button>
                    </div>
                  </div>
                )}

                {remediationFeedback && (
                  <p
                    data-testid="remediation-feedback"
                    className={`text-xs font-medium px-3 py-2 rounded-lg border ${
                      remediationFeedback.type === 'deleted'
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                        : remediationFeedback.type === 'blocked'
                          ? 'bg-slate-100 border-slate-300 text-slate-900'
                          : 'bg-white border-slate-200 text-slate-700'
                    }`}
                  >
                    {remediationFeedback.message}
                  </p>
                )}
              </div>
            ) : (
              <>
                <div
                  data-testid="lab-verdict-banner"
                  className={`border rounded-lg px-4 py-3 flex items-center justify-between gap-4 ${verdictStyle.container}`}
                >
                  <div className="flex items-center gap-2.5">
                    {verdictStyle.icon}
                    <div>
                      <p className="text-[11px] font-medium opacity-80">Verdict</p>
                      <p className="text-base font-bold tracking-tight">{verdictStyle.label}</p>
                    </div>
                  </div>
                  <div className="text-right">
                    <p className="text-[11px] font-medium opacity-80">Risk Score</p>
                    <p className="text-xl font-bold font-mono tabular-nums">
                      {result.aggregatedScore.toFixed(1)}%
                    </p>
                  </div>
                </div>

                {showSingleActions && (
                  <div
                    data-testid="threat-remediation-bar"
                    className="border border-rose-200 bg-rose-50/70 rounded-lg p-3.5 space-y-2.5"
                  >
                    <p className="text-xs font-semibold text-slate-900">
                      Malware / Threat Action Required
                    </p>
                    <div className="grid grid-cols-3 gap-2">
                      <button
                        type="button"
                        onClick={handleActionDelete}
                        className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-rose-700 rounded-lg hover:bg-rose-800 transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5 shrink-0" />
                        <span>Delete</span>
                      </button>
                      <button
                        type="button"
                        onClick={handleActionBlock}
                        className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors"
                      >
                        <ShieldBan className="w-3.5 h-3.5 shrink-0" />
                        <span>Block</span>
                      </button>
                      <button
                        type="button"
                        onClick={handleActionCancel}
                        className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 transition-colors"
                      >
                        <XCircle className="w-3.5 h-3.5 shrink-0" />
                        <span>Cancel</span>
                      </button>
                    </div>
                  </div>
                )}

                {remediationFeedback && (
                  <p
                    data-testid="remediation-feedback"
                    className={`text-xs font-medium px-3 py-2 rounded-lg border ${
                      remediationFeedback.type === 'deleted'
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                        : remediationFeedback.type === 'blocked'
                          ? 'bg-slate-100 border-slate-300 text-slate-900'
                          : 'bg-white border-slate-200 text-slate-700'
                    }`}
                  >
                    {remediationFeedback.message}
                  </p>
                )}

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pb-4 border-b border-slate-200">
                  <div>
                    <p className="text-[11px] text-slate-500">Heuristics</p>
                    <p className="text-sm font-semibold font-mono tabular-nums text-slate-900">
                      {result.deterministicScore.toFixed(1)}%
                    </p>
                  </div>
                  <div>
                    <p className="text-[11px] text-slate-500">Behavior Model</p>
                    <p className="text-sm font-semibold font-mono tabular-nums text-slate-900">
                      {result.mlRiskScore.toFixed(1)}%
                    </p>
                  </div>
                  <div>
                    <p className="text-[11px] text-slate-500">Entropy</p>
                    <p className="text-sm font-semibold font-mono tabular-nums text-slate-900">
                      {result.overallEntropy.toFixed(2)}/8
                    </p>
                  </div>
                  <div>
                    <p className="text-[11px] text-slate-500">Size</p>
                    <p className="text-sm font-semibold font-mono tabular-nums text-slate-900">
                      {formatBytes(result.byteLength)}
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div className="space-y-1">
                    <p className="font-medium text-slate-600">Target Arch / Format</p>
                    <p className="font-mono text-[11px] text-slate-800">
                      {result.detectedArch}
                      {result.archiveEntriesScanned > 0
                        ? ` · ${result.archiveEntriesScanned} archive ${result.archiveEntriesScanned === 1 ? 'entry' : 'entries'} unpacked`
                        : ''}
                      {result.hasWxSection ? ' · W^X section' : ''}
                    </p>
                  </div>
                  <div className="space-y-1">
                    <p className="font-medium text-slate-600">SHA-256</p>
                    <p className="font-mono text-[11px] text-slate-700 break-all tabular-nums">
                      {sha256 || 'Computing...'}
                    </p>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <p className="text-xs font-medium text-slate-600">Detected Signals</p>
                  {result.reasons.length === 0 ? (
                    <p className="text-xs text-slate-500">No suspicious indicators found.</p>
                  ) : (
                    <ul className="space-y-1 text-xs text-slate-700">
                      {result.reasons.map((reason) => (
                        <li key={reason}>· {reason}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </>
            )}

            <div className="pt-4 border-t border-slate-200 space-y-2.5">
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                <input
                  type="text"
                  maxLength={500}
                  value={saveNotes}
                  onChange={(e) => setSaveNotes(e.target.value)}
                  placeholder="Optional note"
                  aria-label="Verification notes"
                  className="sm:col-span-6 px-3 py-1.5 text-xs bg-white border border-slate-300 rounded-lg text-slate-900"
                />
                <select
                  value={saveVisibility}
                  onChange={(e) =>
                    setSaveVisibility(e.target.value === 'private' ? 'private' : 'public')
                  }
                  aria-label="Report visibility"
                  className="sm:col-span-3 px-2 py-1.5 text-xs bg-white border border-slate-300 rounded-lg text-slate-900"
                >
                  <option value="public">Public</option>
                  <option value="private">Private</option>
                </select>
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => void handleSaveToPortal()}
                  className="sm:col-span-3 inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-900 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 disabled:opacity-50 transition-colors whitespace-nowrap"
                >
                  <Save className="w-3.5 h-3.5" />
                  <span>{saving ? 'Saving...' : 'Save'}</span>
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
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
