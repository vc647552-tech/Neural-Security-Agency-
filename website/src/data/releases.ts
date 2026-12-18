export type PlatformFamily = 'all' | 'linux' | 'windows' | 'macos' | 'android';

export interface VerifiedBinaryArtifact {
  id: string;
  filename: string;
  title: string;
  os: 'Linux';
  arch: string;
  linking: string;
  binaryHref: string;
  binarySizeBytes: number;
  binarySizeDisplay: string;
  binarySha256: string;
  packageFilename: string;
  packageHref: string;
  packageSizeBytes: number;
  packageSizeDisplay: string;
  packageSha256: string;
  selfTestSummary: string;
}

export interface CiTargetRow {
  id: string;
  family: Exclude<PlatformFamily, 'all'>;
  os: string;
  arch: string;
  binaryName: string;
  packageName: string;
  workflowJob: string;
  blocker: string;
}

export const RELEASE_VERSION = '1.1.0';
export const RELEASE_DATE = '2026-12-17';

export const VERIFIED_LOCAL_BINARIES: VerifiedBinaryArtifact[] = [
  {
    id: 'linux-x86_64-static',
    filename: 'secure-linux-x86_64-static',
    title: 'Linux x86_64 Static Portable Executable',
    os: 'Linux',
    arch: 'x86_64 (Static ELF64)',
    linking: 'Statically linked (zero runtime shared library dependencies)',
    binaryHref: '/downloads/secure-linux-x86_64-static',
    binarySizeBytes: 1011112,
    binarySizeDisplay: '987.4 KB',
    binarySha256: '52eba0f07441c13151351b5c3cc2e9cc6188bad618742433ac5b980318efb74a',
    packageFilename: 'secure-v1.1.0-linux-x86_64-static.tar.gz',
    packageHref: '/downloads/secure-v1.1.0-linux-x86_64-static.tar.gz',
    packageSizeBytes: 447184,
    packageSizeDisplay: '436.7 KB',
    packageSha256: '8b32077ec1175307bf081d58763affcfee0de2ff7a7630d99b9a4fa4dd358f72',
    selfTestSummary: '6/6 C17 QA Suites Passed · ldd: not a dynamic executable',
  },
  {
    id: 'linux-x86_64-dynamic',
    filename: 'secure-linux-x86_64',
    title: 'Linux x86_64 Standard PIE Executable',
    os: 'Linux',
    arch: 'x86_64 (ELF64 PIE)',
    linking: 'Dynamically linked against system libc.so.6 and libm.so.6',
    binaryHref: '/downloads/secure-linux-x86_64',
    binarySizeBytes: 93704,
    binarySizeDisplay: '91.5 KB',
    binarySha256: 'aedb55011d124c4cad240c3144d53ca3f94b16fcb63491910fe2091ba14610df',
    packageFilename: 'secure-v1.1.0-linux-x86_64.tar.gz',
    packageHref: '/downloads/secure-v1.1.0-linux-x86_64.tar.gz',
    packageSizeBytes: 46482,
    packageSizeDisplay: '45.4 KB',
    packageSha256: 'c2317fd8c874ac46a082cf36438e6f406bf6fa827f83cfc325e33e281f5b8c5b',
    selfTestSummary: '6/6 C17 QA Suites Passed · gcc 12.2 (-std=c17 -O2 -Werror)',
  },
];

export const DEVELOPER_SOURCE_ARCHIVE = {
  filename: 'secure-v1.1.0-source.tar.gz',
  href: '/downloads/secure-v1.1.0-source.tar.gz',
  sizeBytes: 46690,
  sizeDisplay: '45.6 KB',
  sha256: 'f238e5e4ccdec8a2b956077c429eed9b91037edceacdf7d14d80c3226f9a801c',
};

export const CI_PLATFORM_TARGETS: CiTargetRow[] = [
  {
    id: 'win-x64',
    family: 'windows',
    os: 'Windows',
    arch: 'x64 (x86_64)',
    binaryName: 'secure-windows-x64.exe',
    packageName: 'secure-v1.1.0-windows-x64.zip',
    workflowJob: '.github/workflows/release.yml → build-windows (x64)',
    blocker: 'x86_64-w64-mingw32-gcc toolchain unavailable in air-gapped Linux container',
  },
  {
    id: 'win-arm64',
    family: 'windows',
    os: 'Windows',
    arch: 'ARM64 (aarch64)',
    binaryName: 'secure-windows-arm64.exe',
    packageName: 'secure-v1.1.0-windows-arm64.zip',
    workflowJob: '.github/workflows/release.yml → build-windows (arm64)',
    blocker: 'aarch64-w64-mingw32 cross-compiler unavailable in air-gapped Linux container',
  },
  {
    id: 'win-x86',
    family: 'windows',
    os: 'Windows',
    arch: 'x86 (32-bit)',
    binaryName: 'secure-windows-x86.exe',
    packageName: 'secure-v1.1.0-windows-x86.zip',
    workflowJob: '.github/workflows/release.yml → build-windows (x86)',
    blocker: 'i686-w64-mingw32-gcc toolchain unavailable in air-gapped Linux container',
  },
  {
    id: 'linux-arm64',
    family: 'linux',
    os: 'Linux',
    arch: 'ARM64 (aarch64)',
    binaryName: 'secure-linux-arm64',
    packageName: 'secure-v1.1.0-linux-arm64.tar.gz',
    workflowJob: '.github/workflows/release.yml → build-linux (arm64)',
    blocker: 'aarch64-linux-gnu-gcc & qemu-aarch64-static not installed in container',
  },
  {
    id: 'linux-x86',
    family: 'linux',
    os: 'Linux',
    arch: 'x86 (32-bit)',
    binaryName: 'secure-linux-x86',
    packageName: 'secure-v1.1.0-linux-x86.tar.gz',
    workflowJob: '.github/workflows/release.yml → build-linux (x86)',
    blocker: '32-bit multilib CRT/libc headers (Scrt1.o, crti.o) not installed in container',
  },
  {
    id: 'macos-universal',
    family: 'macos',
    os: 'macOS',
    arch: 'Intel x86_64, Apple Silicon ARM64 & Universal2',
    binaryName: 'secure-macos-universal2',
    packageName: 'secure-v1.1.0-macos-universal2.tar.gz',
    workflowJob: '.github/workflows/release.yml → build-macos (macos-14)',
    blocker: 'Requires Apple macOS runner with Darwin SDK, clang -arch, and lipo',
  },
  {
    id: 'android-arm64',
    family: 'android',
    os: 'Android',
    arch: 'arm64-v8a / armeabi-v7a / x86 / x86_64 + JNI',
    binaryName: 'secure + libsecure_jni.so',
    packageName: 'secure-v1.1.0-android-<abi>.tar.gz',
    workflowJob: '.github/workflows/release.yml → build-android (NDK r27c)',
    blocker: 'Requires Android NDK r27+ & SDK (JNI bridge implemented under android/)',
  },
];

export const ALL_VERIFIABLE_HASHES = [
  ...VERIFIED_LOCAL_BINARIES.flatMap((b) => [
    { filename: b.filename, sha256: b.binarySha256 },
    { filename: b.packageFilename, sha256: b.packageSha256 },
  ]),
  { filename: DEVELOPER_SOURCE_ARCHIVE.filename, sha256: DEVELOPER_SOURCE_ARCHIVE.sha256 },
];

export const QA_SUITES = [
  'SHA-256 NIST Vectors (empty, abc, multi-block, 1M stream)',
  'Entropy & Tiny-MLP Numerical Stability Checks',
  'Path Truncation, Validation & Strict Integer Parsing',
  'Detection Edge Cases (200 KB limit, 64 KB overlap boundary, symlinks)',
  'Quarantine Transactions, TOCTOU Guard & Manifest Recovery',
  'Model FP/FN Baseline Fixture Evaluation (5/5 within bounds)',
];
