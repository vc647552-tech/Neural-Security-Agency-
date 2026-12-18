import React, { useState } from 'react';
import { ArrowDownToLine, ArrowRight, ShieldCheck } from 'lucide-react';
import { RELEASE_DATE, RELEASE_VERSION } from '../data/releases';

export const HeroSection: React.FC = () => {
  const [imgFailed, setImgFailed] = useState(false);

  return (
    <section id="top" className="bg-[#0B1120] text-slate-100 border-b border-slate-800">
      <div className="max-w-6xl mx-auto px-6 py-14 lg:py-20">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-stretch">
          <div className="lg:col-span-6 flex flex-col justify-between space-y-8">
            <div className="space-y-5">
              <p className="text-xs font-medium text-slate-400 font-mono tracking-wide">
                Secure v{RELEASE_VERSION} · Pure Standard C17 · MIT License · {RELEASE_DATE}
              </p>

              <h1 className="text-4xl sm:text-5xl font-bold tracking-tight text-white leading-[1.1]">
                Deterministic C17 malware inspection built for air-gapped defense
              </h1>

              <p className="text-base sm:text-lg text-slate-300 leading-relaxed max-w-xl">
                Neural Security Agency engineers <strong className="font-semibold text-white">Secure</strong>, a
                zero-dependency defensive security platform written entirely in standard C17. Combine FIPS 180-4
                SHA-256 hashing, Shannon entropy profiling, an offline Tiny-MLP classifier, and atomic NSAQ1 quarantine
                without external network APIs.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-4">
              <a
                href="#downloads"
                className="inline-flex items-center gap-2 px-5 py-3 text-sm font-semibold text-white bg-blue-600 rounded-lg hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0"
              >
                <ArrowDownToLine className="w-4 h-4" />
                <span>Download Verified Binaries</span>
              </a>
              <a
                href="#architecture"
                className="inline-flex items-center gap-2 px-5 py-3 text-sm font-semibold text-slate-200 bg-slate-900 border border-slate-700 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
              >
                <span>Inspect Pipeline Architecture</span>
                <ArrowRight className="w-4 h-4" />
              </a>
            </div>
          </div>

          <div className="lg:col-span-6 flex">
            <div className="relative w-full min-h-[280px] lg:min-h-full rounded-xl overflow-hidden border border-slate-800 bg-slate-950">
              {!imgFailed ? (
                <img
                  src="/images/hero_security_architecture.jpg"
                  alt="Cybersecurity research workstation displaying offline hash verification and neural security telemetry"
                  referrerPolicy="no-referrer"
                  onError={() => setImgFailed(true)}
                  className="w-full h-full object-cover aspect-video lg:aspect-auto"
                />
              ) : (
                <div className="w-full h-full min-h-[300px] bg-gradient-to-br from-slate-950 via-slate-900 to-blue-950 p-8 flex flex-col justify-between text-slate-100">
                  <ShieldCheck className="w-10 h-10 text-blue-400" />
                  <div className="space-y-2">
                    <p className="text-lg font-semibold">Neural Security Agency — Secure v{RELEASE_VERSION}</p>
                    <p className="text-sm text-slate-300 font-mono">
                      gcc -std=c17 -O2 -static -Wall -Wextra -Werror src/*.c -lm -o secure
                    </p>
                  </div>
                </div>
              )}
              <div className="absolute inset-x-0 bottom-0 bg-gradient-to-t from-slate-950/90 via-slate-950/55 to-transparent p-5">
                <p className="text-xs font-mono text-slate-200">
                  Read-only inspection · TOCTOU identity lock · Verified static & dynamic ELF64 builds ready
                </p>
              </div>
            </div>
          </div>
        </div>

        <div className="mt-12 pt-8 border-t border-slate-800 grid grid-cols-2 lg:grid-cols-4 gap-6">
          <div>
            <p className="text-2xl font-bold text-white font-mono tabular-nums">100% C17</p>
            <p className="mt-1 text-sm text-slate-400">Zero external C libraries or cloud inference dependencies</p>
          </div>
          <div>
            <p className="text-2xl font-bold text-white font-mono tabular-nums">6 Stages</p>
            <p className="mt-1 text-sm text-slate-400">SHA-256, format guard, entropy, 64 KB overlap, Tiny-MLP</p>
          </div>
          <div>
            <p className="text-2xl font-bold text-white font-mono tabular-nums">6 / 6 Pass</p>
            <p className="mt-1 text-sm text-slate-400">NIST SHA-256, TOCTOU, quarantine & ASan/UBSan QA suites</p>
          </div>
          <div>
            <p className="text-2xl font-bold text-white font-mono tabular-nums">2 ELF64</p>
            <p className="mt-1 text-sm text-slate-400">Verified Linux static & dynamic executables ready for download</p>
          </div>
        </div>
      </div>
    </section>
  );
};
