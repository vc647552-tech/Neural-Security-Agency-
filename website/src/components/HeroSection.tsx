import React, { useState } from 'react';
import { ArrowDownToLine, ArrowRight, ExternalLink, FileText, GitBranch } from 'lucide-react';
import {
  RELEASE_VERSION,
  SOURCE_BUNDLE_HREF,
  USER_GUIDE_PDF_URL,
} from '../data/releases';

export const HeroSection: React.FC = () => {
  const [imgFailed, setImgFailed] = useState(false);

  return (
    <section id="top" className="bg-white border-b border-slate-200">
      <div className="max-w-5xl mx-auto px-6 py-12 lg:py-16">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
          <div className="lg:col-span-7 space-y-6">
            <p className="text-xs font-mono text-slate-500">
              Secure v{RELEASE_VERSION} · Offline Endpoint Security · Read-Only
            </p>

            <h1 className="text-3xl sm:text-5xl font-bold tracking-tight text-slate-950 leading-[1.1]">
              Complete offline protection across x86 and ARM.
            </h1>

            <p className="text-base sm:text-lg text-slate-600 leading-relaxed max-w-xl">
              Scan entire devices or individual files locally without cloud uploads. Includes
              All-Device Scan, Quick Scan, Deep Scan, archive inspection, and safe quarantine
              across Desktop, Laptop, Tablet, and Mobile.
            </p>

            <div className="border border-slate-200 bg-slate-50/80 rounded-lg px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs max-w-xl">
              <div className="flex items-center gap-2 text-slate-700">
                <GitBranch className="w-4 h-4 text-blue-700 shrink-0" />
                <span>
                  <strong className="font-semibold text-slate-900">GitHub Repository</strong> · Open source for developers (MIT License)
                </span>
              </div>
              <a
                href="https://github.com/vc647552-tech/Neural-Security-Agency-"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-semibold text-blue-700 hover:text-blue-800 hover:underline underline-offset-4 whitespace-nowrap shrink-0"
              >
                <span>vc647552-tech/Neural-Security-Agency-</span>
                <ExternalLink className="w-3.5 h-3.5 shrink-0" />
              </a>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <a
                href={SOURCE_BUNDLE_HREF}
                download={`Secure-v${RELEASE_VERSION}-Source.tar.gz`}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0"
              >
                <ArrowDownToLine className="w-4 h-4" />
                <span>Download Source Code</span>
              </a>
              <a
                href={USER_GUIDE_PDF_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-slate-800 bg-slate-100 border border-slate-300 rounded-lg hover:bg-slate-200 transition-colors whitespace-nowrap shrink-0"
              >
                <FileText className="w-4 h-4 text-blue-700" />
                <span>User Guide (PDF)</span>
              </a>
              <a
                href="#lab"
                className="inline-flex items-center gap-1.5 px-2 py-2.5 text-sm font-semibold text-slate-700 hover:text-slate-950 transition-colors whitespace-nowrap shrink-0"
              >
                <span>Live Scanner</span>
                <ArrowRight className="w-4 h-4" />
              </a>
            </div>

            <div className="pt-4 border-t border-slate-200 flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-y-1 sm:gap-x-4 text-xs text-slate-500">
              <span>All-Device · Quick · Deep · Custom Scan</span>
              <span className="hidden sm:inline" aria-hidden="true">·</span>
              <span>Separate x86 / x86_64 &amp; ARM / ARM64 Packages</span>
              <span className="hidden sm:inline" aria-hidden="true">·</span>
              <span>Zero External Telemetry</span>
            </div>
          </div>

          <div className="lg:col-span-5">
            <div className="rounded-xl overflow-hidden border border-slate-200 bg-slate-100">
              {!imgFailed ? (
                <img
                  src="/images/hero_security_architecture.jpg"
                  alt="Security analyst working with offline device scanning software"
                  referrerPolicy="no-referrer"
                  onError={() => setImgFailed(true)}
                  className="w-full h-auto object-cover aspect-[4/3]"
                />
              ) : (
                <div className="aspect-[4/3] p-6 flex flex-col justify-between bg-slate-950 text-slate-100">
                  <img
                    src="/images/nsa-brand-icon.png"
                    alt="Neural Security Agency emblem"
                    width={40}
                    height={40}
                    referrerPolicy="no-referrer"
                    className="w-10 h-10 rounded-lg object-cover"
                  />
                  <p className="text-xs font-mono text-slate-300">
                    Secure v{RELEASE_VERSION} · Offline Endpoint Protection
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
