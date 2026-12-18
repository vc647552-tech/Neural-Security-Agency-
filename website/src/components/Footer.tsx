import React from 'react';
import { RELEASE_VERSION } from '../data/releases';

export const Footer: React.FC = () => {
  return (
    <footer className="bg-slate-50 text-slate-600 border-t border-slate-200">
      <div className="max-w-5xl mx-auto px-6 py-8 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <p className="text-xs text-slate-500">
          Neural Security Agency · Secure v{RELEASE_VERSION} · MIT License
        </p>

        <nav
          aria-label="Footer Navigation"
          className="flex flex-wrap items-center gap-6 text-xs font-medium text-slate-600"
        >
          <a href="#downloads" className="hover:text-slate-950 transition-colors">
            Downloads
          </a>
          <a href="#lab" className="hover:text-slate-950 transition-colors">
            Scanner Lab
          </a>
          <a href="#docs" className="hover:text-slate-950 transition-colors">
            Docs & Architecture
          </a>
          <a href="#portal" className="hover:text-slate-950 transition-colors">
            Portal
          </a>
        </nav>
      </div>
    </footer>
  );
};
