import React, { useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileCheck2,
  ShieldAlert,
} from 'lucide-react';
import { User } from 'firebase/auth';
import { doc, serverTimestamp, setDoc } from 'firebase/firestore';
import {
  ALL_VERIFIABLE_HASHES,
  APP_DOWNLOADS,
  PlatformFamily,
  RELEASE_VERSION,
} from '../data/releases';
import { sha256Hex } from '../utils/analyzer';
import { generateSafeDocId } from '../utils/validation';
import { db, handleFirestoreError, OperationType } from '../firebase';

interface DownloadsSectionProps {
  user: User | null;
}

const PLATFORM_TABS: { id: PlatformFamily; label: string }[] = [
  { id: 'all', label: 'All Apps' },
  { id: 'linux', label: 'Linux (.AppImage)' },
  { id: 'windows', label: 'Windows (.exe)' },
  { id: 'android', label: 'Android (.apk)' },
];

export const DownloadsSection: React.FC<DownloadsSectionProps> = ({ user }) => {
  const [selectedFamily, setSelectedFamily] = useState<PlatformFamily>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [verifyStatus, setVerifyStatus] = useState<{
    filename: string;
    sha256: string;
    matchedArtifact: string | null;
  } | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [loggedNote, setLoggedNote] = useState<string | null>(null);

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      setCopiedId(null);
    }
  };

  const handleTrackDownload = async (artifactId: string, platform: string, sha256: string) => {
    if (!user || !sha256) return;
    const logId = generateSafeDocId('dl');
    const path = 'downloadLogs';
    try {
      await setDoc(doc(db, path, logId), {
        id: logId,
        userId: user.uid,
        artifactId,
        platform,
        sha256,
        createdAt: serverTimestamp(),
      });
      setLoggedNote(`Download receipt saved for ${artifactId}.`);
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, `${path}/${logId}`);
    }
  };

  const handleVerifyLocalFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    setVerifyError(null);
    if (!file) return;
    if (file.size > 32 * 1024 * 1024) {
      setVerifyError('Select a file under 32 MB for browser SHA-256 verification.');
      return;
    }
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const digest = await sha256Hex(buf);
      const match = ALL_VERIFIABLE_HASHES.find((h) => h.sha256 === digest);
      setVerifyStatus({
        filename: file.name,
        sha256: digest,
        matchedArtifact: match ? match.filename : null,
      });
    } catch {
      setVerifyError('Unable to read the selected file.');
    }
  };

  const visibleApps =
    selectedFamily === 'all'
      ? APP_DOWNLOADS
      : APP_DOWNLOADS.filter((app) => app.family === selectedFamily);

  return (
    <section id="downloads" className="scroll-mt-16 py-12 lg:py-16 bg-slate-50 border-b border-slate-200">
      <div className="max-w-5xl mx-auto px-6 space-y-8">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div className="space-y-1.5">
            <h2 className="text-2xl font-bold tracking-tight text-slate-950">
              Download Apps (v{RELEASE_VERSION})
            </h2>
            <p className="text-sm text-slate-600">
              Direct native applications for Linux, Windows, and Android—ready to install and run offline.
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs font-mono text-slate-600 shrink-0">
            <a
              href="/downloads/SHA256SUMS.txt"
              download="SHA256SUMS.txt"
              className="hover:text-blue-700 underline underline-offset-4"
            >
              SHA256SUMS.txt
            </a>
            <a
              href="/downloads/release-manifest.json"
              download="release-manifest.json"
              className="hover:text-blue-700 underline underline-offset-4"
            >
              manifest.json
            </a>
          </div>
        </div>

        <div
          role="tablist"
          aria-label="Filter App Downloads by Operating System"
          className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-lg"
        >
          {PLATFORM_TABS.map((tab) => {
            const active = tab.id === selectedFamily;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setSelectedFamily(tab.id)}
                className={`px-3.5 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-white text-slate-950 shadow-xs'
                    : 'text-slate-600 hover:text-slate-950'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <div
          className={`grid grid-cols-1 gap-6 ${
            visibleApps.length === 1 ? 'max-w-lg' : 'md:grid-cols-3'
          }`}
        >
          {visibleApps.map((app) => (
            <div
              key={app.id}
              className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between space-y-5"
            >
              <div className="space-y-3">
                <div className="space-y-1">
                  <p className="text-xs font-mono text-slate-500">
                    {app.format} · {app.sizeDisplay}
                  </p>
                  <h3 className="text-lg font-bold text-slate-950">{app.title}</h3>
                  <p className="text-sm text-slate-600 leading-relaxed">{app.description}</p>
                </div>

                <p className="text-xs text-emerald-700 font-medium">{app.verificationNote}</p>

                <div className="space-y-1 pt-1 border-t border-slate-100">
                  <div className="flex items-center justify-between text-xs text-slate-500 pt-2">
                    <span>SHA-256</span>
                    <button
                      type="button"
                      onClick={() => void handleCopy(app.id, app.sha256)}
                      className="inline-flex items-center gap-1 text-blue-700 hover:text-blue-800 font-medium"
                    >
                      {copiedId === app.id ? (
                        <>
                          <Check className="w-3.5 h-3.5" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>
                  <p className="font-mono text-[11px] text-slate-600 break-all tabular-nums">
                    {app.sha256}
                  </p>
                </div>
              </div>

              <div className="space-y-2.5">
                <a
                  href={app.href}
                  download={app.filename}
                  onClick={() => {
                    void handleTrackDownload(app.filename, `${app.os} ${app.format}`, app.sha256);
                  }}
                  className="inline-flex w-full items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap"
                >
                  <Download className="w-4 h-4 shrink-0" />
                  <span className="truncate">{app.filename}</span>
                </a>
                <p className="text-[11px] font-mono text-slate-500 truncate" title={app.runHint}>
                  {app.runHint}
                </p>
              </div>
            </div>
          ))}
        </div>

        {loggedNote && <p className="text-xs font-medium text-emerald-700">{loggedNote}</p>}

        {/* Clean Hairline Checksum Verifier */}
        <div className="pt-6 border-t border-slate-200 flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-slate-950">Verify Your Downloaded App</h3>
            <p className="text-xs text-slate-600">
              Compute SHA-256 directly in your browser against our official Linux, Windows, and Android checksums.
            </p>
            {verifyError && (
              <p className="text-xs text-rose-700 flex items-center gap-1.5 pt-1">
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <span>{verifyError}</span>
              </p>
            )}
            {verifyStatus && (
              <p
                className={`text-xs font-mono break-all pt-1 ${
                  verifyStatus.matchedArtifact ? 'text-emerald-700' : 'text-amber-800'
                }`}
              >
                {verifyStatus.matchedArtifact
                  ? `Verified match (${verifyStatus.matchedArtifact}): ${verifyStatus.sha256}`
                  : `${verifyStatus.filename}: ${verifyStatus.sha256}`}
              </p>
            )}
          </div>

          <label className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 cursor-pointer transition-colors whitespace-nowrap shrink-0 self-start">
            <FileCheck2 className="w-4 h-4 text-blue-700" />
            <span>Select File to Verify SHA-256</span>
            <input type="file" className="sr-only" onChange={handleVerifyLocalFile} />
          </label>
        </div>
      </div>
    </section>
  );
};
