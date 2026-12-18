import React from 'react';
import { RELEASE_VERSION, USER_GUIDE_PDF_URL } from '../data/releases';

export const Footer: React.FC = () => {
  return (
    <footer className="bg-white text-slate-600 border-t border-slate-200">
      <div className="max-w-5xl mx-auto px-6 py-8 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div className="flex items-center gap-2.5">
          <img
            src="/images/nsa-brand-icon.png"
            alt="Neural Security Agency emblem"
            width={20}
            height={20}
            referrerPolicy="no-referrer"
            className="w-5 h-5 rounded object-cover border border-slate-200 shrink-0"
          />
          <p className="text-xs text-slate-500">
            Neural Security Agency · Secure v{RELEASE_VERSION} · x86 &amp; ARM
          </p>
        </div>

        <nav
          aria-label="Footer Navigation"
          className="flex flex-wrap items-center gap-6 text-xs font-medium text-slate-600"
        >
          <a href="#downloads" className="hover:text-slate-950 transition-colors">
            x86 &amp; ARM
          </a>
          <a href="#lab" className="hover:text-slate-950 transition-colors">
            Scanner
          </a>
          <a
            href={USER_GUIDE_PDF_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="hover:text-slate-950 transition-colors"
          >
            Guide (PDF)
          </a>
          <a href="#portal" className="hover:text-slate-950 transition-colors">
            Portal
          </a>
          <a href="#ui-ux" className="hover:text-slate-950 transition-colors">
            UI &amp; UX
          </a>
        </nav>
      </div>
    </footer>
  );
};
