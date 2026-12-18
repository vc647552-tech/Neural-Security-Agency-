export type AppOsFamily = 'all' | 'android' | 'windows' | 'linux';

export interface ArchVariantDownload {
  id: string;
  archLabel: string;
  filename: string;
  href: string;
  sizeBytes: number;
  sizeDisplay: string;
  sha256: string;
}

export interface OsAppDownload {
  id: Exclude<AppOsFamily, 'all'>;
  osName: 'Android' | 'Windows' | 'Linux';
  title: string;
  tagline: string;
  description: string;
  footnote: string;
  variants: [ArchVariantDownload, ArchVariantDownload];
}

export const RELEASE_VERSION = '1.3.0';
export const RELEASE_DATE = '2026-12-18';
export const USER_GUIDE_PDF_URL = '/docs/Secure-v1.3.0-Guide.pdf';
export const SOURCE_BUNDLE_HREF = '/downloads/Secure-v1.3.0-Source.tar.gz';
export const SOURCE_BUNDLE_SHA256 =
  '6ebf3b2e2973b75c23953871df4c6c6ad08587deb4529f439b1d5dfbc3556ce0';
export const SOURCE_BUNDLE_BYTES = 69012;

export const OS_APPS: OsAppDownload[] = [
  {
    id: 'android',
    osName: 'Android',
    title: 'Secure for Android',
    tagline: 'Phones & Tablets · Android 7+',
    description:
      'Calibrated offline AI malware detection with All-Device Scan, ZIP inspection, and Delete / Block / Cancel threat actions.',
    footnote: 'Includes native ARM64 & x86 Android build kits (v1.3.0)',
    variants: [
      {
        id: 'android-arm',
        archLabel: 'ARM / ARM64',
        filename: 'Secure-Android-ARM-v1.3.0.zip',
        href: '/downloads/Secure-Android-ARM-v1.3.0.zip',
        sizeBytes: 78159,
        sizeDisplay: '76.3 KB',
        sha256: 'a065363039ba456b54f880f6ce97ff56110d54efe8f99b606efe58695071bc54',
      },
      {
        id: 'android-x86',
        archLabel: 'x86 / x86_64',
        filename: 'Secure-Android-x86-v1.3.0.zip',
        href: '/downloads/Secure-Android-x86-v1.3.0.zip',
        sizeBytes: 78153,
        sizeDisplay: '76.3 KB',
        sha256: 'a58165f682ef7325e5e1c08bd63f34c31517f6fb23c5a4e6504cf6e33fea171c',
      },
    ],
  },
  {
    id: 'windows',
    osName: 'Windows',
    title: 'Secure for Windows',
    tagline: 'Windows 10 & 11 · PCs & Laptops',
    description:
      'High-speed device sweep with signed OS file immunity, zero false positives on compressed packages, and Delete / Block / Cancel control.',
    footnote: 'Separate x86/x64 & ARM64 Windows build kits (v1.3.0)',
    variants: [
      {
        id: 'windows-x86',
        archLabel: 'x86 / x64',
        filename: 'Secure-Windows-x86-x64-v1.3.0.zip',
        href: '/downloads/Secure-Windows-x86-x64-v1.3.0.zip',
        sizeBytes: 67698,
        sizeDisplay: '66.1 KB',
        sha256: '579868ea44be1af0b6bd3d07f695159983fa298522f514b30f37dbcd5ceae441',
      },
      {
        id: 'windows-arm64',
        archLabel: 'ARM64',
        filename: 'Secure-Windows-ARM64-v1.3.0.zip',
        href: '/downloads/Secure-Windows-ARM64-v1.3.0.zip',
        sizeBytes: 67546,
        sizeDisplay: '66.0 KB',
        sha256: '237f265cc3d3109cebbc10396b6fa2b52fe32cc24c95ea278851f73b85eb8f7f',
      },
    ],
  },
  {
    id: 'linux',
    osName: 'Linux',
    title: 'Secure for Linux',
    tagline: 'Ubuntu, Debian, Fedora & Arch',
    description:
      'High-speed static protection with system path safeguards, archive unpacking, and Delete / Block / Cancel remediation.',
    footnote: 'Prebuilt v1.3.0 x86_64 AppImage · Separate ARM64 distro bundle',
    variants: [
      {
        id: 'linux-x64',
        archLabel: 'x86_64 (.AppImage)',
        filename: 'Secure-x86_64.AppImage',
        href: '/downloads/Secure-x86_64.AppImage',
        sizeBytes: 964520,
        sizeDisplay: '941.9 KB',
        sha256: '9379f154b46d5ce298d639a8617d75dc97b1a374deecec3c823e0b8d5e752b6b',
      },
      {
        id: 'linux-arm64',
        archLabel: 'ARM / ARM64',
        filename: 'Secure-Linux-ARM64-v1.3.0.tar.gz',
        href: '/downloads/Secure-Linux-ARM64-v1.3.0.tar.gz',
        sizeBytes: 58285,
        sizeDisplay: '56.9 KB',
        sha256: '18dc003855b52d15e2f47a83d4b238c4c623783d0f87c97281357ce54cfc3b9c',
      },
    ],
  },
];

export const ALL_VERIFIABLE_HASHES = [
  ...OS_APPS.flatMap((app) =>
    app.variants.map((v) => ({
      filename: v.filename,
      sha256: v.sha256,
    }))
  ),
  {
    filename: 'Secure-v1.3.0-Source.tar.gz',
    sha256: SOURCE_BUNDLE_SHA256,
  },
];

export const QA_SUITES = [
  'SHA-256 Hash Integrity Vectors (empty, stream & multi-block)',
  'Entropy & Behavioral Numerical Stability Checks',
  'Path Truncation, Validation & Strict Input Parsing',
  'Detection Accuracy (Quick/Deep limits, media fast-path, archive FP immunity)',
  'x86/ARM Binaries, Wide-String IOCs, W^X & ZIP/DEFLATE Malware Detection',
  'Quarantine Transactions, Verified Delete, TOCTOU Guard & Manifest Recovery',
  'Clean vs. Malicious Baseline Evaluation (All-Device & File Modes)',
];
