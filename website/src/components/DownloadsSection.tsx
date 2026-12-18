import React, { useState } from 'react';
import {
  Download,
  FileCheck2,
  Loader2,
  Monitor,
  ShieldAlert,
  Smartphone,
  Terminal,
} from 'lucide-react';
import { User } from 'firebase/auth';
import { doc, serverTimestamp, setDoc } from 'firebase/firestore';
import {
  ALL_VERIFIABLE_HASHES,
  AppOsFamily,
  ArchVariantDownload,
  OS_APPS,
  OsAppDownload,
  RELEASE_VERSION,
} from '../data/releases';
import { sha256Hex } from '../utils/analyzer';
import { generateSafeDocId } from '../utils/validation';
import { db, handleFirestoreError, OperationType } from '../firebase';

interface DownloadsSectionProps {
  user: User | null;
}

const OS_TABS: { id: AppOsFamily; label: string }[] = [
  { id: 'all', label: 'All Apps' },
  { id: 'android', label: 'Android' },
  { id: 'windows', label: 'Windows' },
  { id: 'linux', label: 'Linux' },
];

const OS_ICONS: Record<OsAppDownload['id'], React.ReactNode> = {
  android: <Smartphone className="w-5 h-5 text-blue-700 shrink-0" />,
  windows: <Monitor className="w-5 h-5 text-blue-700 shrink-0" />,
  linux: <Terminal className="w-5 h-5 text-blue-700 shrink-0" />,
};

export const DownloadsSection: React.FC<DownloadsSectionProps> = ({ user }) => {
  const [selectedOs, setSelectedOs] = useState<AppOsFamily>('all');
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [downloadMessage, setDownloadMessage] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [verifyStatus, setVerifyStatus] = useState<{
    filename: string;
    sha256: string;
    matchedArtifact: string | null;
  } | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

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
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, `${path}/${logId}`);
    }
  };

  const handleBlobDownload = async (
    e: React.MouseEvent<HTMLAnchorElement>,
    app: OsAppDownload,
    variant: ArchVariantDownload
  ) => {
    e.preventDefault();
    setDownloadError(null);
    setDownloadMessage(null);
    setDownloadingId(variant.id);

    try {
      const response = await fetch(variant.href, { cache: 'no-store' });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const blob = await response.blob();
      if (blob.size === 0) {
        throw new Error('Empty binary response');
      }

      const blobUrl = URL.createObjectURL(blob);
      const tempAnchor = document.createElement('a');
      tempAnchor.href = blobUrl;
      tempAnchor.download = variant.filename;
      tempAnchor.rel = 'noopener noreferrer';
      tempAnchor.style.display = 'none';
      document.body.appendChild(tempAnchor);
      tempAnchor.click();
      document.body.removeChild(tempAnchor);
      setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);

      setDownloadMessage(
        `Downloading ${app.osName} (${variant.archLabel}): ${variant.filename} (${blob.size.toLocaleString()} bytes).`
      );
      void handleTrackDownload(
        variant.filename,
        `${app.osName} ${variant.archLabel}`,
        variant.sha256
      );
    } catch {
      setDownloadError(
        `Unable to fetch ${variant.filename} automatically. Please try again.`
      );
    } finally {
      setDownloadingId(null);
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
    selectedOs === 'all' ? OS_APPS : OS_APPS.filter((app) => app.id === selectedOs);

  return (
    <section
      id="downloads"
      className="scroll-mt-16 py-12 lg:py-16 bg-slate-50 border-b border-slate-200"
    >
      <div className="max-w-5xl mx-auto px-6 space-y-8">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
          <div className="space-y-1.5">
            <h2 className="text-2xl font-bold tracking-tight text-slate-950">
              Download Apps (v{RELEASE_VERSION})
            </h2>
            <p className="text-sm text-slate-600">
              Dedicated offline apps for Android, Windows, and Linux across every distribution—with
              separate downloads for ARM and x86 processors.
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Filter Apps by Operating System"
            className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-lg self-start shrink-0"
          >
            {OS_TABS.map((tab) => {
              const active = tab.id === selectedOs;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setSelectedOs(tab.id)}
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
        </div>

        <div
          className={`grid grid-cols-1 gap-6 items-stretch ${
            visibleApps.length === 1 ? 'max-w-md' : 'md:grid-cols-3'
          }`}
        >
          {visibleApps.map((app) => {
            const [primary, secondary] = app.variants;
            const busyPrimary = downloadingId === primary.id;
            const busySecondary = downloadingId === secondary.id;

            return (
              <div
                key={app.id}
                className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between space-y-6"
              >
                <div className="space-y-3">
                  <div className="flex items-center gap-3">
                    <div className="w-10 h-10 rounded-lg bg-blue-50 border border-blue-100 flex items-center justify-center shrink-0">
                      {OS_ICONS[app.id]}
                    </div>
                    <div>
                      <h3 className="text-lg font-bold text-slate-950 leading-tight">
                        {app.title}
                      </h3>
                      <p className="text-xs text-slate-500">{app.tagline}</p>
                    </div>
                  </div>

                  <p className="text-sm text-slate-600 leading-relaxed">{app.description}</p>
                </div>

                <div className="space-y-2.5 pt-2 border-t border-slate-100">
                  <a
                    href={primary.href}
                    download={primary.filename}
                    aria-busy={busyPrimary}
                    onClick={(e) => void handleBlobDownload(e, app, primary)}
                    className="inline-flex w-full items-center justify-between gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors"
                  >
                    <span className="inline-flex items-center gap-2 whitespace-nowrap">
                      {busyPrimary ? (
                        <Loader2 className="w-4 h-4 shrink-0 animate-spin" />
                      ) : (
                        <Download className="w-4 h-4 shrink-0" />
                      )}
                      <span>{primary.archLabel}</span>
                    </span>
                    <span className="font-mono text-[11px] opacity-90 shrink-0 whitespace-nowrap">
                      {primary.sizeDisplay}
                    </span>
                  </a>

                  <a
                    href={secondary.href}
                    download={secondary.filename}
                    aria-busy={busySecondary}
                    onClick={(e) => void handleBlobDownload(e, app, secondary)}
                    className="inline-flex w-full items-center justify-between gap-2 px-4 py-2 text-xs font-semibold text-slate-800 bg-slate-50 border border-slate-300 rounded-lg hover:bg-slate-100 transition-colors whitespace-nowrap"
                  >
                    <span className="inline-flex items-center gap-2 whitespace-nowrap">
                      {busySecondary ? (
                        <Loader2 className="w-3.5 h-3.5 shrink-0 animate-spin text-blue-700" />
                      ) : (
                        <Download className="w-3.5 h-3.5 shrink-0 text-blue-700" />
                      )}
                      <span>{secondary.archLabel}</span>
                    </span>
                    <span className="font-mono text-[11px] text-slate-500 shrink-0 whitespace-nowrap">
                      {secondary.sizeDisplay}
                    </span>
                  </a>

                  <p className="text-[11px] text-slate-500 pt-1">{app.footnote}</p>
                </div>
              </div>
            );
          })}
        </div>

        {(downloadMessage || downloadError) && (
          <div className="space-y-1">
            {downloadMessage && (
              <p className="text-xs font-medium text-emerald-700">{downloadMessage}</p>
            )}
            {downloadError && (
              <p className="text-xs font-medium text-rose-700">{downloadError}</p>
            )}
          </div>
        )}

        <div className="pt-5 border-t border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <p className="text-xs font-semibold text-slate-900">Verify Downloaded File</p>
            <p className="text-xs text-slate-500">
              Check SHA-256 integrity of any downloaded app file offline in your browser.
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
                  ? `Verified (${verifyStatus.matchedArtifact}): ${verifyStatus.sha256}`
                  : `${verifyStatus.filename}: ${verifyStatus.sha256}`}
              </p>
            )}
          </div>

          <label className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 cursor-pointer transition-colors whitespace-nowrap shrink-0 self-start">
            <FileCheck2 className="w-4 h-4 text-blue-700" />
            <span>Check File Integrity</span>
            <input type="file" className="sr-only" onChange={handleVerifyLocalFile} />
          </label>
        </div>
      </div>
    </section>
  );
};
