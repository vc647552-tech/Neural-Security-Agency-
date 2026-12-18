import React, { useState } from 'react';
import { Laptop, Smartphone, Tablet } from 'lucide-react';

type DeviceShowcaseFilter = 'all' | 'desktop' | 'tablet' | 'mobile';

interface DeviceUiShowcase {
  id: Exclude<DeviceShowcaseFilter, 'all'>;
  title: string;
  subtitle: string;
  imageSrc: string;
  imageAlt: string;
  summary: string;
  scanModes: string[];
}

const DEVICE_SHOWCASES: DeviceUiShowcase[] = [
  {
    id: 'desktop',
    title: 'Desktop & Laptop UI',
    subtitle: 'Windows · Linux · x86_64',
    imageSrc: '/images/ui-desktop-scanner.jpg',
    imageAlt:
      'Secure Desktop and Laptop user interface showing All-Device Scan, Quick Scan, Deep Scan, and Custom Scan',
    summary:
      'Clean workstation console pairing one-click All-Device sweeps with full archive inspection and quarantine controls.',
    scanModes: ['All-Device Scan', 'Quick Scan', 'Deep Scan', 'Custom Scan'],
  },
  {
    id: 'tablet',
    title: 'Tablet UI',
    subtitle: 'Landscape Split View · ARM64',
    imageSrc: '/images/ui-tablet-scanner.jpg',
    imageAlt:
      'Secure Tablet user interface displaying split-pane All-Device scan progress and quarantine log',
    summary:
      'Adaptive two-column touch workspace showing live storage sweep progress, inspected threats, and instant isolation actions.',
    scanModes: ['All-Device Scan', 'Quick Scan', 'Deep Scan', 'Custom Scan'],
  },
  {
    id: 'mobile',
    title: 'Mobile UI',
    subtitle: 'Android · ARM / ARM64',
    imageSrc: '/images/ui-mobile-scanner.jpg',
    imageAlt:
      'Secure Mobile app interface featuring a primary All-Device Scan button alongside Quick, Deep, and Custom scans',
    summary:
      'Thumb-friendly handheld layout putting All-Device Scan front and center alongside Quick, Deep, and file/ZIP inspection.',
    scanModes: ['All-Device Scan', 'Quick Scan', 'Deep Scan', 'Custom File Scan'],
  },
];

const DEVICE_TABS: { id: DeviceShowcaseFilter; label: string; icon: React.ReactNode }[] = [
  { id: 'all', label: 'All Devices', icon: null },
  { id: 'desktop', label: 'Desktop & Laptop', icon: <Laptop className="w-3.5 h-3.5" /> },
  { id: 'tablet', label: 'Tablet', icon: <Tablet className="w-3.5 h-3.5" /> },
  { id: 'mobile', label: 'Mobile', icon: <Smartphone className="w-3.5 h-3.5" /> },
];

export const UiShowcaseSection: React.FC = () => {
  const [filter, setFilter] = useState<DeviceShowcaseFilter>('all');
  const [failedImages, setFailedImages] = useState<Record<string, boolean>>({});

  const visibleItems =
    filter === 'all'
      ? DEVICE_SHOWCASES
      : DEVICE_SHOWCASES.filter((item) => item.id === filter);

  return (
    <section id="ui-ux" className="scroll-mt-16 py-12 lg:py-16 bg-slate-50">
      <div className="max-w-5xl mx-auto px-6 space-y-8">
        <div className="space-y-4">
          <div className="space-y-1.5">
            <h2 className="text-2xl font-bold tracking-tight text-slate-950">
              UI &amp; UX Across Every Device
            </h2>
            <p className="text-sm text-slate-600 max-w-2xl">
              Designed for real humans across Desktop, Laptop, Tablet, and Mobile—bringing the same
              four core protections including All-Device Scan to every screen size.
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Filter Device UI Previews"
            className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-200/70 rounded-lg"
          >
            {DEVICE_TABS.map((tab) => {
              const active = filter === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setFilter(tab.id)}
                  className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-white text-slate-950 shadow-xs'
                      : 'text-slate-600 hover:text-slate-950'
                  }`}
                >
                  {tab.icon}
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        <div
          className={`grid grid-cols-1 gap-6 items-stretch ${
            visibleItems.length === 1 ? 'max-w-lg' : 'md:grid-cols-3'
          }`}
        >
          {visibleItems.map((item) => {
            const hasFailed = failedImages[item.id];

            return (
              <article
                key={item.id}
                className="bg-white border border-slate-200 rounded-xl overflow-hidden flex flex-col"
              >
                <div className="bg-slate-100 border-b border-slate-200 h-60 p-3 flex items-center justify-center overflow-hidden">
                  {!hasFailed ? (
                    <img
                      src={item.imageSrc}
                      alt={item.imageAlt}
                      referrerPolicy="no-referrer"
                      onError={() =>
                        setFailedImages((prev) => ({ ...prev, [item.id]: true }))
                      }
                      className="max-h-full max-w-full w-auto h-auto object-contain rounded-lg shadow-xs"
                    />
                  ) : (
                    <div className="w-full h-full flex items-center justify-center bg-slate-900 text-slate-200 text-xs font-mono rounded-lg">
                      {item.title}
                    </div>
                  )}
                </div>

                <div className="p-5 space-y-3 flex-1 flex flex-col justify-between">
                  <div className="space-y-1.5">
                    <p className="text-[11px] font-mono text-blue-700">{item.subtitle}</p>
                    <h3 className="text-base font-bold text-slate-950">{item.title}</h3>
                    <p className="text-xs text-slate-600 leading-relaxed">{item.summary}</p>
                  </div>

                  <div className="pt-3 border-t border-slate-100">
                    <p className="text-[11px] font-semibold text-slate-700 mb-1">
                      4 Unified Scan Modes
                    </p>
                    <p className="text-xs text-slate-600">{item.scanModes.join(' · ')}</p>
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      </div>
    </section>
  );
};
