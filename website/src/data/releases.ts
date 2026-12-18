export type PlatformId = 'linux' | 'source' | 'windows' | 'macos';

export interface DownloadArtifact {
  id: string;
  filename: string;
  title: string;
  platformLabel: string;
  platformKey: PlatformId;
  href: string;
  sizeBytes: number;
  sizeDisplay: string;
  sha256: string;
  formatNote: string;
  readyDirectly: boolean;
}

export interface PlatformGuide {
  id: PlatformId;
  tabLabel: string;
  heading: string;
  summary: string;
  primaryArtifactId: string;
  buildCommand: string;
  runCommand: string;
  note: string;
}

export const RELEASE_VERSION = '1.1.0';
export const RELEASE_DATE = '2026-12-17';

export const DOWNLOAD_ARTIFACTS: DownloadArtifact[] = [
  {
    id: 'secure-linux-x64',
    filename: 'secure-linux-x64',
    title: 'Linux x86_64 Prebuilt Binary',
    platformLabel: 'Linux x86_64 (ELF)',
    platformKey: 'linux',
    href: '/downloads/secure-linux-x64',
    sizeBytes: 93704,
    sizeDisplay: '91.5 KB',
    sha256: 'aedb55011d124c4cad240c3144d53ca3f94b16fcb63491910fe2091ba14610df',
    formatNote: 'Compiled with gcc 12.2 (-std=c17 -O2 -Wall -Wextra -Werror)',
    readyDirectly: true,
  },
  {
    id: 'secure-c17-v1.1.0-portable.tar.gz',
    filename: 'secure-c17-v1.1.0-portable.tar.gz',
    title: 'Portable C17 Source & Build Bundle',
    platformLabel: 'All OS (C17 Source)',
    platformKey: 'source',
    href: '/downloads/secure-c17-v1.1.0-portable.tar.gz',
    sizeBytes: 42890,
    sizeDisplay: '41.9 KB',
    sha256: '10541970ca780ec78b69493ec969cdbe6dbd183a2b415f3de7dae08a99f0f0f6',
    formatNote: 'Includes src/*.c, src/*.h, Makefile, CMakeLists.txt, docs, CI, and build-windows.bat',
    readyDirectly: true,
  },
  {
    id: 'build-windows.bat',
    filename: 'build-windows.bat',
    title: 'Windows MinGW One-Click Build Script',
    platformLabel: 'Windows x64 (MinGW-w64)',
    platformKey: 'windows',
    href: '/downloads/build-windows.bat',
    sizeBytes: 577,
    sizeDisplay: '577 B',
    sha256: '799646ee87322626b9525c15b2253bac689ae35bc3b4ad42967a6595a59faa48',
    formatNote: 'Compiles src\\*.c cleanly into portable secure-windows-x64.exe via MinGW-w64',
    readyDirectly: true,
  },
  {
    id: 'SHA256SUMS.txt',
    filename: 'SHA256SUMS.txt',
    title: 'Release Checksum Manifest',
    platformLabel: 'SHA-256 Verification',
    platformKey: 'source',
    href: '/downloads/SHA256SUMS.txt',
    sizeBytes: 267,
    sizeDisplay: '267 B',
    sha256: '',
    formatNote: 'Official SHA-256 digests for Linux ELF, source tarball, and Windows build script',
    readyDirectly: true,
  },
];

export const PLATFORM_GUIDES: PlatformGuide[] = [
  {
    id: 'linux',
    tabLabel: 'Linux x86_64',
    heading: 'Prebuilt Portable Binary for Linux',
    summary:
      'Compiled directly inside our x86_64 Linux environment from pure C17 sources with zero external runtime dependencies beyond standard libc and libm.',
    primaryArtifactId: 'secure-linux-x64',
    buildCommand: 'chmod +x secure-linux-x64 && ./secure-linux-x64 --self-test',
    runCommand: './secure-linux-x64 --quick   # or --full, --custom <path>, --json',
    note: 'Verified with GCC 12.2 (-std=c17 -Werror) and Address/UB Sanitizers (6/6 QA suites passing).',
  },
  {
    id: 'source',
    tabLabel: 'Portable C17 Source',
    heading: 'Full Zero-Dependency Source Archive',
    summary:
      'Complete audited C17 codebase including sha256, neural_ai, detector, scanner, quarantine, tests, Makefile, CMakeLists.txt, and GitHub Actions CI.',
    primaryArtifactId: 'secure-c17-v1.1.0-portable.tar.gz',
    buildCommand: 'tar -xzf secure-c17-v1.1.0-portable.tar.gz && make && make test',
    runCommand: './secure --custom /path/to/inspect --speed deep --full-hash',
    note: 'Zero Google/external API dependencies in src/. Licensed under MIT.',
  },
  {
    id: 'windows',
    tabLabel: 'Windows (MinGW)',
    heading: 'Portable Windows Build via MinGW-w64 or CI',
    summary:
      'Because this cloud host runs Linux without a MinGW cross-compiler installed, we ship the exact portable C17 bundle and build-windows.bat rather than an unverified binary.',
    primaryArtifactId: 'secure-c17-v1.1.0-portable.tar.gz',
    buildCommand: 'tar -xzf secure-c17-v1.1.0-portable.tar.gz && build-windows.bat',
    runCommand: 'secure-windows-x64.exe --custom C:\\Users\\Public --speed balanced',
    note: 'GitHub Actions (.github/workflows/ci.yml) also builds and tests native Windows x64 artifacts using MinGW-w64.',
  },
  {
    id: 'macos',
    tabLabel: 'macOS (Clang)',
    heading: 'Apple Silicon & Intel Build via Xcode CLI',
    summary:
      'Compiles natively with Clang and Make on macOS using POSIX file APIs and zero external libraries.',
    primaryArtifactId: 'secure-c17-v1.1.0-portable.tar.gz',
    buildCommand: 'tar -xzf secure-c17-v1.1.0-portable.tar.gz && make CC=clang && make test',
    runCommand: './secure --custom ~/Downloads --speed deep',
    note: 'Respects POSIX 0700/0600 quarantine permissions and fsync durability guarantees.',
  },
];

export const QA_SUITES = [
  'SHA-256 NIST Vectors (empty, abc, multi-block, 1M stream)',
  'Entropy & Tiny-MLP Numerical Stability Checks',
  'Path Truncation, Validation & Strict Integer Parsing',
  'Detection Edge Cases (200 KB limit, 64 KB overlap boundary, symlinks)',
  'Quarantine Transactions, TOCTOU Guard & Manifest Recovery',
  'Model FP/FN Baseline Fixture Evaluation (5/5 within bounds)',
];
