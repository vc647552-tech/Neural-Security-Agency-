import React, { useState } from 'react';
import { Check, Copy, Download, FileCheck2, ShieldAlert, Terminal } from 'lucide-react';
import { User } from 'firebase/auth';
import { doc, serverTimestamp, setDoc } from 'firebase/firestore';
import {
  DOWNLOAD_ARTIFACTS,
  DownloadArtifact,
  PLATFORM_GUIDES,
  PlatformId,
} from '../data/releases';
import { sha256Hex } from '../utils/analyzer';
import { generateSafeDocId } from '../utils/validation';
import { db, handleFirestoreError, OperationType } from '../firebase';

interface DownloadsSectionProps {
  user: User | null;
}

export const DownloadsSection: React.FC<DownloadsSectionProps> = ({ user }) => {
  const [selectedPlatform, setSelectedPlatform] = useState<PlatformId>('linux');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [verifyStatus, setVerifyStatus] = useState<{
    filename: string;
    sha256: string;
    matchedArtifact: string | null;
  } | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [loggedNote, setLoggedNote] = useState<string | null>(null);

  const activeGuide =
    PLATFORM_GUIDES.find((g) => g.id === selectedPlatform) ?? PLATFORM_GUIDES[0];

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      setCopiedId(null);
    }
  };

  const handleTrackDownload = async (artifact: DownloadArtifact) => {
    if (!user || !artifact.sha256) return;
    const logId = generateSafeDocId('dl');
    const path = 'downloadLogs';
    try {
      await setDoc(doc(db, path, logId), {
        id: logId,
        userId: user.uid,
        artifactId: artifact.id,
        platform: artifact.platformLabel,
        sha256: artifact.sha256,
        createdAt: serverTimestamp(),
      });
      setLoggedNote(`Download receipt recorded for ${artifact.filename}.`);
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, `${path}/${logId}`);
    }
  };

  const handleVerifyLocalFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    setVerifyError(null);
    if (!file) return;
    if (file.size > 32 * 1024 * 1024) {
      setVerifyError('Please select a release artifact under 32 MB for browser SHA-256 verification.');
      return;
    }
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const digest = await sha256Hex(buf);
      const match = DOWNLOAD_ARTIFACTS.find((a) => a.sha256 && a.sha256 === digest);
      setVerifyStatus({
        filename: file.name,
        sha256: digest,
        matchedArtifact: match ? match.filename : null,
      });
    } catch {
      setVerifyError('Unable to read the selected file for SHA-256 verification.');
    }
  };

  return (
    <section id="downloads" className="py-16 lg:py-20 bg-slate-50 border-b border-slate-200">
      <div className="max-w-6xl mx-auto px-6 space-y-10">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-6">
          <div className="space-y-2 max-w-2xl">
            <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-950">
              Portable Builds & Source Bundles
            </h2>
            <p className="text-base text-slate-600 leading-relaxed">
              Download prebuilt Linux x86_64 binaries or the complete portable C17 source bundle with SHA-256 integrity
              manifests. Every artifact is compiled directly from the audited C17 source tree.
            </p>
          </div>
          <a
            href="/downloads/SHA256SUMS.txt"
            download="SHA256SUMS.txt"
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-800 bg-white border border-slate-200 rounded-lg hover:bg-slate-100 transition-colors whitespace-nowrap shrink-0 self-start md:self-auto"
          >
            <FileCheck2 className="w-4 h-4 text-blue-700" />
            <span>Download SHA256SUMS.txt</span>
          </a>
        </div>

        {/* Platform Guide Selector */}
        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-6">
          <div
            role="tablist"
            aria-label="Target Operating System"
            className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg"
          >
            {PLATFORM_GUIDES.map((guide) => {
              const active = guide.id === selectedPlatform;
              return (
                <button
                  key={guide.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setSelectedPlatform(guide.id)}
                  className={`px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-white text-slate-950 shadow-xs border border-slate-200/80'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {guide.tabLabel}
                </button>
              );
            })}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <div className="lg:col-span-6 space-y-3">
              <h3 className="text-lg font-semibold text-slate-950">{activeGuide.heading}</h3>
              <p className="text-sm text-slate-600 leading-relaxed">{activeGuide.summary}</p>
              <p className="text-xs text-slate-500 leading-relaxed">{activeGuide.note}</p>
            </div>

            <div className="lg:col-span-6 space-y-3">
              <div className="bg-slate-950 text-slate-100 rounded-lg p-4 font-mono text-xs space-y-2 overflow-x-auto">
                <div className="flex items-center justify-between gap-2 text-slate-400">
                  <span className="inline-flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5" />
                    <span>Verify & Build</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => handleCopy('guide-build', activeGuide.buildCommand)}
                    className="text-slate-300 hover:text-white inline-flex items-center gap-1"
                  >
                    {copiedId === 'guide-build' ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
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
                <pre className="whitespace-pre-wrap break-all text-slate-100">{activeGuide.buildCommand}</pre>
                <div className="pt-2 border-t border-slate-800 text-slate-300">
                  <span className="text-slate-400 block mb-1">Run Scanner</span>
                  <pre className="whitespace-pre-wrap break-all">{activeGuide.runCommand}</pre>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Direct Artifact Cards */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {DOWNLOAD_ARTIFACTS.filter((a) => a.id !== 'SHA256SUMS.txt').map((artifact) => (
            <div
              key={artifact.id}
              className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between space-y-5"
            >
              <div className="space-y-3">
                <p className="text-xs font-mono text-slate-500">
                  {artifact.platformLabel} · {artifact.sizeDisplay}
                </p>
                <h3 className="text-base font-semibold text-slate-950">{artifact.title}</h3>
                <p className="text-sm text-slate-600 leading-relaxed">{artifact.formatNote}</p>

                {artifact.sha256 && (
                  <div className="pt-2">
                    <div className="flex items-center justify-between text-xs text-slate-500 mb-1">
                      <span>SHA-256 Digest</span>
                      <button
                        type="button"
                        onClick={() => handleCopy(artifact.id, artifact.sha256)}
                        className="inline-flex items-center gap-1 text-blue-700 hover:text-blue-800 font-medium"
                      >
                        {copiedId === artifact.id ? (
                          <>
                            <Check className="w-3.5 h-3.5" />
                            <span>Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="w-3.5 h-3.5" />
                            <span>Copy hash</span>
                          </>
                        )}
                      </button>
                    </div>
                    <p className="font-mono text-[11px] text-slate-700 bg-slate-50 border border-slate-200 rounded-md p-2 break-all tabular-nums">
                      {artifact.sha256}
                    </p>
                  </div>
                )}
              </div>

              <a
                href={artifact.href}
                download={artifact.filename}
                onClick={() => {
                  void handleTrackDownload(artifact);
                }}
                className="inline-flex items-center justify-center gap-2 w-full px-4 py-2.5 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap"
              >
                <Download className="w-4 h-4" />
                <span>Download {artifact.filename}</span>
              </a>
            </div>
          ))}
        </div>

        {loggedNote && (
          <p className="text-xs font-medium text-emerald-700">{loggedNote}</p>
        )}

        {/* In-browser SHA-256 File Integrity Verifier */}
        <div className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-1.5 max-w-2xl">
            <h3 className="text-base font-semibold text-slate-950">
              Verify Downloaded Artifact Checksum Locally
            </h3>
            <p className="text-sm text-slate-600">
              Select a downloaded archive or binary to compute its SHA-256 digest in your browser using Web Crypto API
              without uploading any bytes.
            </p>
          </div>

          <div className="flex flex-col items-start lg:items-end gap-2 shrink-0">
            <label className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-slate-800 bg-slate-100 border border-slate-200 rounded-lg hover:bg-slate-200/70 cursor-pointer transition-colors whitespace-nowrap">
              <FileCheck2 className="w-4 h-4 text-blue-700" />
              <span>Select File to Verify SHA-256</span>
              <input
                type="file"
                className="sr-only"
                onChange={handleVerifyLocalFile}
              />
            </label>
          </div>
        </div>

        {verifyError && (
          <div className="bg-rose-50 border border-rose-200 rounded-lg p-4 text-sm text-rose-800 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>{verifyError}</span>
          </div>
        )}

        {verifyStatus && (
          <div
            className={`rounded-lg border p-4 text-sm space-y-1 ${
              verifyStatus.matchedArtifact
                ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                : 'bg-amber-50 border-amber-200 text-amber-900'
            }`}
          >
            <p className="font-semibold">
              {verifyStatus.matchedArtifact
                ? `Verified Match: ${verifyStatus.filename} matches official ${verifyStatus.matchedArtifact}`
                : `Computed SHA-256 for ${verifyStatus.filename} (no match with official v1.1.0 artifacts)`}
            </p>
            <p className="font-mono text-xs break-all tabular-nums">{verifyStatus.sha256}</p>
          </div>
        )}
      </div>
    </section>
  );
};
