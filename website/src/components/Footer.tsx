import React from 'react';
import { RELEASE_VERSION } from '../data/releases';

export const Footer: React.FC = () => {
  return (
    <footer className="bg-slate-950 text-slate-300 border-t border-slate-800">
      <div className="max-w-6xl mx-auto px-6 py-10 flex flex-col md:flex-row items-start md:items-center justify-between gap-6">
        <div className="space-y-1.5">
          <p className="text-base font-bold text-white">Neural Security Agency</p>
          <p className="text-xs text-slate-400">
            Secure v{RELEASE_VERSION} · Pure C17 Offline Engine · MIT License · Zero External Scanner Dependencies
          </p>
        </div>

        <nav aria-label="Footer Navigation" className="flex flex-wrap items-center gap-6 text-xs font-medium text-slate-300">
          <a href="#architecture" className="hover:text-white transition-colors">
            Architecture
          </a>
          <a href="#downloads" className="hover:text-white transition-colors">
            Downloads
          </a>
          <a href="#lab" className="hover:text-white transition-colors">
            Scanner Lab
          </a>
          <a href="#docs" className="hover:text-white transition-colors">
            Docs & Transparency
          </a>
          <a href="#portal" className="hover:text-white transition-colors">
            Firebase Portal
          </a>
        </nav>
      </div>
    </footer>
  );
};
