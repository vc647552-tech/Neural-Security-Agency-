import React, { useState } from 'react';
import { ArrowDownToLine, ArrowRight, ShieldCheck } from 'lucide-react';
import { RELEASE_DATE, RELEASE_VERSION } from '../data/releases';

export const HeroSection: React.FC = () => {
  const [imgFailed, setImgFailed] = useState(false);

  return (
    <section id="top" className="border-b border-slate-200 bg-white">
      <div className="max-w-6xl mx-auto px-6 py-14 lg:py-20">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-stretch">
          <div className="lg:col-span-6 flex flex-col justify-between space-y-8">
            <div className="space-y-5">
              <p className="text-xs font-medium text-slate-500 font-mono">
                Secure v{RELEASE_VERSION} · 100% Standard C17 · MIT License · Released {RELEASE_DATE}
              </p>

              <h1 className="text-4xl sm:text-5xl font-bold tracking-tight text-slate-950 leading-[1.1]">
                Offline C17 malware detection without cloud dependencies
              </h1>

              <p className="text-base sm:text-lg text-slate-600 leading-relaxed max-w-xl">
                Neural Security Agency builds <strong className="font-semibold text-slate-900">Secure</strong>, a
                lightweight, read-only defensive scanner engineered entirely in standard C17. Inspect binaries,
                scripts, and filesystems locally with FIPS 180-4 SHA-256 hashing, Shannon entropy analysis, an offline
                Tiny-MLP classifier, and transaction-safe quarantine.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-4">
              <a
                href="#downloads"
                className="inline-flex items-center gap-2 px-5 py-3 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0"
              >
                <ArrowDownToLine className="w-4 h-4" />
                <span>Download Portable Build</span>
              </a>
              <a
                href="#lab"
                className="inline-flex items-center gap-2 px-5 py-3 text-sm font-semibold text-slate-800 bg-slate-100 border border-slate-200 rounded-lg hover:bg-slate-200/70 transition-colors whitespace-nowrap shrink-0"
              >
                <span>Open Browser Scanner Lab</span>
                <ArrowRight className="w-4 h-4" />
              </a>
            </div>
          </div>

          <div className="lg:col-span-6 flex">
            <div className="relative w-full min-h-[280px] lg:min-h-full rounded-xl overflow-hidden border border-slate-200 bg-slate-900">
              {!imgFailed ? (
                <img
                  src="/images/hero_security_architecture.jpg"
                  alt="Cybersecurity research workstation displaying offline hash verification and neural security telemetry"
                  referrerPolicy="no-referrer"
                  onError={() => setImgFailed(true)}
                  className="w-full h-full object-cover aspect-video lg:aspect-auto"
                />
              ) : (
                <div className="w-full h-full min-h-[300px] bg-gradient-to-br from-slate-900 via-slate-800 to-blue-950 p-8 flex flex-col justify-between text-slate-100">
                  <ShieldCheck className="w-10 h-10 text-blue-400" />
                  <div className="space-y-2">
                    <p className="text-lg font-semibold">Neural Security Agency — Secure v{RELEASE_VERSION}</p>
                    <p className="text-sm text-slate-300 font-mono">
                      gcc -std=c17 -O2 -Wall -Wextra -Werror src/*.c -lm -o secure
                    </p>
                  </div>
                </div>
              )}
              <div className="absolute inset-x-0 bottom-0 bg-gradient-to-t from-slate-950/85 via-slate-950/45 to-transparent p-5">
                <p className="text-xs font-mono text-slate-200">
                  Zero third-party C libraries · Read-only scan passes · Verified atomic quarantine manifest
                </p>
              </div>
            </div>
          </div>
        </div>

        <div className="mt-12 pt-8 border-t border-slate-200 grid grid-cols-2 lg:grid-cols-4 gap-6">
          <div>
            <p className="text-2xl font-bold text-slate-950 font-mono tabular-nums">100% C17</p>
            <p className="mt-1 text-sm text-slate-600">Pure standard C core under src/ with zero runtime API calls</p>
          </div>
          <div>
            <p className="text-2xl font-bold text-slate-950 font-mono tabular-nums">6 Stages</p>
            <p className="mt-1 text-sm text-slate-600">SHA-256, format checks, entropy, 64 KB overlap window, Tiny-MLP</p>
          </div>
          <div>
            <p className="text-2xl font-bold text-slate-950 font-mono tabular-nums">6 / 6 Pass</p>
            <p className="mt-1 text-sm text-slate-600">Built-in QA, NIST vectors, TOCTOU & Address/UB Sanitizer suite</p>
          </div>
          <div>
            <p className="text-2xl font-bold text-slate-950 font-mono tabular-nums">91.5 KB</p>
            <p className="mt-1 text-sm text-slate-600">Compiled Linux x86_64 ELF portable executable footprint</p>
          </div>
        </div>
      </div>
    </section>
  );
};
