import React, { useState } from 'react';
import { ArrowDownToLine, ArrowRight, ShieldCheck } from 'lucide-react';
import { RELEASE_VERSION } from '../data/releases';

export const HeroSection: React.FC = () => {
  const [imgFailed, setImgFailed] = useState(false);

  return (
    <section id="top" className="bg-white border-b border-slate-200">
      <div className="max-w-5xl mx-auto px-6 py-12 lg:py-16">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
          <div className="lg:col-span-7 space-y-6">
            <p className="text-xs font-mono text-slate-500">
              Secure v{RELEASE_VERSION} · Pure C17 · MIT License
            </p>

            <h1 className="text-3xl sm:text-5xl font-bold tracking-tight text-slate-950 leading-[1.1]">
              Offline malware inspection in pure C17.
            </h1>

            <p className="text-base sm:text-lg text-slate-600 leading-relaxed max-w-xl">
              Fast local scanning built for Linux, Windows, and Android without cloud APIs or external libraries.
              Combines SHA-256 verification, Shannon entropy, an embedded classifier, and safe quarantine.
            </p>

            <div className="flex flex-wrap items-center gap-4 pt-1">
              <a
                href="#downloads"
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0"
              >
                <ArrowDownToLine className="w-4 h-4" />
                <span>Download Apps</span>
              </a>
              <a
                href="#lab"
                className="inline-flex items-center gap-1.5 px-3 py-2.5 text-sm font-semibold text-slate-700 hover:text-slate-950 transition-colors whitespace-nowrap shrink-0"
              >
                <span>Try Browser Scanner</span>
                <ArrowRight className="w-4 h-4" />
              </a>
            </div>

            <div className="pt-4 border-t border-slate-200 flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-y-1 sm:gap-x-4 text-xs text-slate-500">
              <span>Quick, Full & Custom scan</span>
              <span className="hidden sm:inline" aria-hidden="true">·</span>
              <span>Linux .AppImage · Windows .exe · Android .apk</span>
              <span className="hidden sm:inline" aria-hidden="true">·</span>
              <span>6/6 QA & ASan passed</span>
            </div>
          </div>

          <div className="lg:col-span-5">
            <div className="rounded-xl overflow-hidden border border-slate-200 bg-slate-100">
              {!imgFailed ? (
                <img
                  src="/images/hero_security_architecture.jpg"
                  alt="Security research workstation running offline SHA-256 and file inspection"
                  referrerPolicy="no-referrer"
                  onError={() => setImgFailed(true)}
                  className="w-full h-auto object-cover aspect-[4/3]"
                />
              ) : (
                <div className="aspect-[4/3] p-6 flex flex-col justify-between bg-slate-100 text-slate-800">
                  <ShieldCheck className="w-8 h-8 text-blue-700" />
                  <p className="text-xs font-mono text-slate-600">
                    Secure v{RELEASE_VERSION} · Offline C17 Scanner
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
