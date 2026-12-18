import React, { useState } from 'react';
import {
  AlertCircle,
  Check,
  Code2,
  Copy,
  Download,
  FileCheck2,
  Package,
  ShieldAlert,
} from 'lucide-react';
import { User } from 'firebase/auth';
import { doc, serverTimestamp, setDoc } from 'firebase/firestore';
import {
  ALL_VERIFIABLE_HASHES,
  CI_PLATFORM_TARGETS,
  DEVELOPER_SOURCE_ARCHIVE,
  PlatformFamily,
  RELEASE_VERSION,
  VERIFIED_LOCAL_BINARIES,
} from '../data/releases';
import { sha256Hex } from '../utils/analyzer';
import { generateSafeDocId } from '../utils/validation';
import { db, handleFirestoreError, OperationType } from '../firebase';

interface DownloadsSectionProps {
  user: User | null;
}

const PLATFORM_TABS: { id: PlatformFamily; label: string }[] = [
  { id: 'all', label: 'All Platforms' },
  { id: 'linux', label: 'Linux' },
  { id: 'windows', label: 'Windows' },
  { id: 'macos', label: 'macOS' },
  { id: 'android', label: 'Android' },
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
      setLoggedNote(`Download receipt logged in Firebase for ${artifactId}.`);
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, `${path}/${logId}`);
    }
  };

  const handleVerifyLocalFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    setVerifyError(null);
    if (!file) return;
    if (file.size > 32 * 1024 * 1024) {
      setVerifyError('Please choose a file under 32 MB for browser SHA-256 verification.');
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
      setVerifyError('Could not read the selected file for SHA-256 verification.');
    }
  };

  const showVerifiedLinux = selectedFamily === 'all' || selectedFamily === 'linux';
  const filteredCiTargets =
    selectedFamily === 'all'
      ? CI_PLATFORM_TARGETS
      : CI_PLATFORM_TARGETS.filter((row) => row.family === selectedFamily);

  return (
    <section id="downloads" className="py-16 lg:py-20 bg-slate-50 border-b border-slate-200">
      <div className="max-w-6xl mx-auto px-6 space-y-10">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="space-y-2 max-w-2xl">
            <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-950">
              Release Download Center (v{RELEASE_VERSION})
            </h2>
            <p className="text-base text-slate-600 leading-relaxed">
              Download verified compiled executables and portable packages built in this environment, inspect exact
              SHA-256 digests, or review cross-platform CI release targets. Build scripts are never substituted for
              compiled binaries.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <a
              href="/downloads/SHA256SUMS.txt"
              download="SHA256SUMS.txt"
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-800 bg-white border border-slate-200 rounded-lg hover:bg-slate-100 transition-colors whitespace-nowrap"
            >
              <FileCheck2 className="w-4 h-4 text-blue-700" />
              <span>SHA256SUMS.txt</span>
            </a>
            <a
              href="/downloads/release-manifest.json"
              download="release-manifest.json"
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-800 bg-white border border-slate-200 rounded-lg hover:bg-slate-100 transition-colors whitespace-nowrap"
            >
              <Package className="w-4 h-4 text-blue-700" />
              <span>release-manifest.json</span>
            </a>
          </div>
        </div>

        {/* Platform Filter Bar */}
        <div
          role="tablist"
          aria-label="Filter Download Targets by Operating System"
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
                className={`px-3.5 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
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

        {/* Verified Local Executables */}
        {showVerifiedLinux && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h3 className="text-lg font-semibold text-slate-950">
                Verified Executables Ready for Direct Download
              </h3>
              <span className="text-xs font-mono text-emerald-700 font-semibold">
                Verified via file · readelf · ldd · --self-test (6/6 QA)
              </span>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {VERIFIED_LOCAL_BINARIES.map((bin) => (
                <div
                  key={bin.id}
                  className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between space-y-5"
                >
                  <div className="space-y-3">
                    <p className="text-xs font-mono text-slate-500">
                      {bin.os} · {bin.arch} · {bin.binarySizeDisplay} ({bin.binarySizeBytes.toLocaleString()} bytes)
                    </p>
                    <h4 className="text-lg font-bold text-slate-950">{bin.title}</h4>
                    <p className="text-sm text-slate-600 leading-relaxed">{bin.linking}</p>
                    <p className="text-xs font-medium text-emerald-800">{bin.selfTestSummary}</p>

                    <div className="pt-2 space-y-1.5">
                      <div className="flex items-center justify-between text-xs text-slate-500">
                        <span>Executable SHA-256</span>
                        <button
                          type="button"
                          onClick={() => void handleCopy(bin.id, bin.binarySha256)}
                          className="inline-flex items-center gap-1 text-blue-700 hover:text-blue-800 font-medium"
                        >
                          {copiedId === bin.id ? (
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
                      <p className="font-mono text-[11px] text-slate-700 bg-slate-50 border border-slate-200 rounded-md p-2.5 break-all tabular-nums">
                        {bin.binarySha256}
                      </p>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
                    <a
                      href={bin.binaryHref}
                      download={bin.filename}
                      onClick={() => {
                        void handleTrackDownload(bin.filename, `${bin.os} ${bin.arch}`, bin.binarySha256);
                      }}
                      className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap"
                    >
                      <Download className="w-4 h-4 shrink-0" />
                      <span className="truncate">{bin.filename}</span>
                    </a>
                    <a
                      href={bin.packageHref}
                      download={bin.packageFilename}
                      onClick={() => {
                        void handleTrackDownload(
                          bin.packageFilename,
                          `${bin.os} ${bin.arch} Portable`,
                          bin.packageSha256
                        );
                      }}
                      className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-slate-800 bg-slate-100 border border-slate-300 rounded-lg hover:bg-slate-200/70 transition-colors whitespace-nowrap"
                    >
                      <Package className="w-4 h-4 shrink-0 text-blue-700" />
                      <span className="truncate">Portable .tar.gz ({bin.packageSizeDisplay})</span>
                    </a>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {loggedNote && <p className="text-xs font-medium text-emerald-700">{loggedNote}</p>}

        {/* Honest Cross-Platform CI Matrix */}
        <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 bg-slate-100/70 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-base font-semibold text-slate-950">
                Cross-Platform Release Matrix (GitHub Actions Pipeline)
              </h3>
              <p className="text-xs text-slate-600">
                Targets requiring OS-specific cross-compilers, Darwin SDK, or Android NDK run inside `.github/workflows/release.yml` and are listed transparently with their local container blockers.
              </p>
            </div>
          </div>

          <div className="divide-y divide-slate-200">
            {filteredCiTargets.map((row) => (
              <div
                key={row.id}
                className="px-6 py-4 grid grid-cols-1 lg:grid-cols-12 gap-3 lg:gap-6 items-start"
              >
                <div className="lg:col-span-3 space-y-0.5">
                  <p className="text-sm font-semibold text-slate-950">
                    {row.os} · {row.arch}
                  </p>
                  <p className="text-xs font-mono text-slate-500">{row.binaryName}</p>
                </div>
                <div className="lg:col-span-4 space-y-0.5">
                  <p className="text-xs font-semibold text-amber-800 flex items-center gap-1.5">
                    <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                    <span>Unavailable in Local Sandbox Container</span>
                  </p>
                  <p className="text-xs text-slate-600">{row.blocker}</p>
                </div>
                <div className="lg:col-span-5 space-y-0.5">
                  <p className="text-xs font-medium text-slate-800">Automated Release Target</p>
                  <p className="text-xs font-mono text-slate-600">{row.workflowJob}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Separated Developer Source Bundle & Local SHA-256 Verifier */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between space-y-4">
            <div className="space-y-2">
              <div className="flex items-center gap-2 text-slate-950">
                <Code2 className="w-4 h-4 text-blue-700" />
                <h3 className="text-base font-semibold">Audited C17 Developer Source Code</h3>
              </div>
              <p className="text-sm text-slate-600 leading-relaxed">
                For developers and CI runners building from source: includes <code className="font-mono text-xs">src/</code>,{' '}
                <code className="font-mono text-xs">android/</code> JNI bridge, Makefile, CMakeLists, QA docs, and release workflows.
              </p>
              <p className="font-mono text-[11px] text-slate-600 break-all tabular-nums">
                SHA-256: {DEVELOPER_SOURCE_ARCHIVE.sha256}
              </p>
            </div>
            <a
              href={DEVELOPER_SOURCE_ARCHIVE.href}
              download={DEVELOPER_SOURCE_ARCHIVE.filename}
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-slate-900 bg-slate-100 border border-slate-300 rounded-lg hover:bg-slate-200/70 transition-colors self-start whitespace-nowrap"
            >
              <Download className="w-4 h-4" />
              <span>
                Download Source Archive ({DEVELOPER_SOURCE_ARCHIVE.sizeDisplay})
              </span>
            </a>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between space-y-4">
            <div className="space-y-2">
              <h3 className="text-base font-semibold text-slate-950">
                Verify Downloaded Artifact Locally (SHA-256)
              </h3>
              <p className="text-sm text-slate-600 leading-relaxed">
                Select any downloaded executable or archive to compute its SHA-256 checksum inside your browser and
                verify authenticity against our release hashes.
              </p>
            </div>

            <div className="space-y-3">
              <label className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-slate-800 bg-slate-100 border border-slate-300 rounded-lg hover:bg-slate-200/70 cursor-pointer transition-colors whitespace-nowrap">
                <FileCheck2 className="w-4 h-4 text-blue-700" />
                <span>Select File to Verify SHA-256</span>
                <input type="file" className="sr-only" onChange={handleVerifyLocalFile} />
              </label>

              {verifyError && (
                <p className="text-xs font-medium text-rose-700 flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4 shrink-0" />
                  <span>{verifyError}</span>
                </p>
              )}

              {verifyStatus && (
                <div
                  className={`rounded-lg border p-3 text-xs space-y-1 ${
                    verifyStatus.matchedArtifact
                      ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
                      : 'bg-amber-50 border-amber-200 text-amber-900'
                  }`}
                >
                  <p className="font-semibold">
                    {verifyStatus.matchedArtifact
                      ? `Verified Match: ${verifyStatus.filename} → ${verifyStatus.matchedArtifact}`
                      : `SHA-256 Computed for ${verifyStatus.filename} (not a local v${RELEASE_VERSION} artifact)`}
                  </p>
                  <p className="font-mono text-[11px] break-all tabular-nums">{verifyStatus.sha256}</p>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
