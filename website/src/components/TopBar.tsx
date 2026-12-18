import React, { useState } from 'react';
import { Menu, X } from 'lucide-react';
import { RELEASE_VERSION, SOURCE_BUNDLE_HREF } from '../data/releases';

const NAV_LINKS = [
  { href: '#downloads', label: 'x86 & ARM' },
  { href: '#lab', label: 'Scanner' },
  { href: '#docs', label: 'Protection' },
  { href: '#portal', label: 'Portal' },
  { href: '#ui-ux', label: 'UI & UX' },
];

export const TopBar: React.FC = () => {
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <header className="sticky top-0 z-40 bg-white/95 backdrop-blur-sm border-b border-slate-200 text-slate-900">
      <div className="max-w-5xl mx-auto px-6 h-16 flex items-center justify-between gap-4">
        <a
          href="#top"
          className="inline-flex items-center gap-2.5 text-base font-bold tracking-tight text-slate-950 whitespace-nowrap shrink-0"
        >
          <img
            src="/images/nsa-brand-icon.png"
            alt="Neural Security Agency crest"
            width={32}
            height={32}
            referrerPolicy="no-referrer"
            className="w-8 h-8 rounded-lg object-cover border border-slate-200 shadow-xs shrink-0"
          />
          <span>Neural Security Agency</span>
        </a>

        <nav
          aria-label="Primary Navigation"
          className="hidden lg:flex items-center gap-7 text-sm font-medium text-slate-600"
        >
          {NAV_LINKS.map((item) => (
            <a
              key={item.href}
              href={item.href}
              className="hover:text-slate-950 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
            >
              {item.label}
            </a>
          ))}
        </nav>

        <div className="flex items-center gap-3 shrink-0">
          <a
            href={SOURCE_BUNDLE_HREF}
            download={`Secure-v${RELEASE_VERSION}-Source.tar.gz`}
            className="hidden sm:inline-flex items-center justify-center px-4 py-2 text-xs font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0"
          >
            Get Secure v{RELEASE_VERSION}
          </a>
          <button
            type="button"
            aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((prev) => !prev)}
            className="lg:hidden inline-flex items-center justify-center w-11 h-11 rounded-lg border border-slate-200 text-slate-700 hover:bg-slate-100 transition-colors"
          >
            {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>
      </div>

      {mobileOpen && (
        <nav
          aria-label="Mobile Navigation"
          className="lg:hidden border-t border-slate-200 bg-white px-6 py-4 space-y-2"
        >
          {NAV_LINKS.map((item) => (
            <a
              key={item.href}
              href={item.href}
              onClick={() => setMobileOpen(false)}
              className="block py-2 text-sm font-medium text-slate-700 hover:text-slate-950"
            >
              {item.label}
            </a>
          ))}
          <a
            href={SOURCE_BUNDLE_HREF}
            download={`Secure-v${RELEASE_VERSION}-Source.tar.gz`}
            onClick={() => setMobileOpen(false)}
            className="mt-2 inline-flex w-full items-center justify-center px-4 py-2.5 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors"
          >
            Download Source Code (v{RELEASE_VERSION})
          </a>
        </nav>
      )}
    </header>
  );
};
