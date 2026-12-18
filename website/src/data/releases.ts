export type PlatformFamily = 'all' | 'linux' | 'windows' | 'android';

export interface AppDownloadArtifact {
  id: string;
  family: Exclude<PlatformFamily, 'all'>;
  os: 'Linux' | 'Windows' | 'Android';
  format: string;
  title: string;
  filename: string;
  href: string;
  sizeBytes: number;
  sizeDisplay: string;
  sha256: string;
  description: string;
  runHint: string;
  verificationNote: string;
}

export const RELEASE_VERSION = '1.1.0';
export const RELEASE_DATE = '2026-12-17';

export const APP_DOWNLOADS: AppDownloadArtifact[] = [
  {
    id: 'linux-appimage',
    family: 'linux',
    os: 'Linux',
    format: 'AppImage · Universal x86_64',
    title: 'Secure for Linux',
    filename: 'Secure-x86_64.AppImage',
    href: '/downloads/Secure-x86_64.AppImage',
    sizeBytes: 1362424,
    sizeDisplay: '1.30 MB',
    sha256: 'bebfbcf74cc2d92a66b28037e7e4bda10ba34fb42f595bbe07d5d5fdf987748e',
    description:
      'Single static AppImage built for Ubuntu, Debian, Fedora, Arch, Mint, and other x86_64 Linux distributions.',
    runHint: './Secure-x86_64.AppImage --self-test',
    verificationNote: 'Tested live on Linux: 6/6 QA suites passed + src/ directory scan',
  },
  {
    id: 'windows-exe',
    family: 'windows',
    os: 'Windows',
    format: 'Windows App · x64 (.exe)',
    title: 'Secure for Windows',
    filename: 'Secure-Windows-x64.exe',
    href: '/downloads/Secure-Windows-x64.exe',
    sizeBytes: 151359,
    sizeDisplay: '147.8 KB',
    sha256: '112f1113000d9c76ab86101120b6e07f15acde1b7a3bc9b2a75d169818c03bc8',
    description:
      'Native 64-bit Windows PE32+ application compiled statically with zero external DLL dependencies.',
    runHint: 'Secure-Windows-x64.exe --quick',
    verificationNote: 'Verified PE32+ x86-64 binary (KERNEL32.dll & msvcrt.dll only)',
  },
  {
    id: 'android-apk',
    family: 'android',
    os: 'Android',
    format: 'Android App · Signed APK (All ABIs)',
    title: 'Secure for Android',
    filename: 'Secure-Android.apk',
    href: '/downloads/Secure-Android.apk',
    sizeBytes: 172926,
    sizeDisplay: '168.9 KB',
    sha256: '015e1329ce366597f302c935e441cf6442ac282ae6661edd0b7b79b3d5cc398d',
    description:
      'Native Android app bundling C17 JNI scanner libraries for arm64-v8a, armeabi-v7a, x86_64, and x86 (Android 7+).',
    runHint: 'Install APK → Inspect files & self-test',
    verificationNote: 'Signed v2/v3 APK verified via apksigner & aapt2',
  },
];

export const ALL_VERIFIABLE_HASHES = APP_DOWNLOADS.map((app) => ({
  filename: app.filename,
  sha256: app.sha256,
}));

export const QA_SUITES = [
  'SHA-256 NIST Vectors (empty, abc, multi-block, 1M stream)',
  'Entropy & Tiny-MLP Numerical Stability Checks',
  'Path Truncation, Validation & Strict Integer Parsing',
  'Detection Edge Cases (200 KB limit, 64 KB overlap boundary, symlinks)',
  'Quarantine Transactions, TOCTOU Guard & Manifest Recovery',
  'Model FP/FN Baseline Fixture Evaluation (5/5 within bounds)',
];
