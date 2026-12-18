import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..');

function downloadHeadersPlugin(): Plugin {
  const applyHeaders = (
    reqUrl: string | undefined,
    setHeader: (name: string, value: string) => void
  ) => {
    if (!reqUrl) return;
    const cleanPath = reqUrl.split('?')[0];

    if (cleanPath.startsWith('/docs/') && cleanPath.toLowerCase().endsWith('.pdf')) {
      const pdfName = path.basename(cleanPath);
      setHeader('Content-Type', 'application/pdf');
      setHeader('Content-Disposition', `inline; filename="${pdfName}"`);
      setHeader('X-Content-Type-Options', 'nosniff');
      return;
    }

    if (!cleanPath.startsWith('/downloads/')) return;
    const filename = path.basename(cleanPath);
    if (!filename || filename === 'downloads') return;

    const lower = filename.toLowerCase();
    if (lower.endsWith('.appimage')) {
      setHeader('Content-Type', 'application/octet-stream');
    } else if (lower.endsWith('.zip')) {
      setHeader('Content-Type', 'application/zip');
    } else if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) {
      setHeader('Content-Type', 'application/gzip');
    } else if (lower.endsWith('.exe')) {
      setHeader('Content-Type', 'application/vnd.microsoft.portable-executable');
    } else if (lower.endsWith('.apk')) {
      setHeader('Content-Type', 'application/vnd.android.package-archive');
    } else if (lower.endsWith('.txt')) {
      setHeader('Content-Type', 'text/plain; charset=utf-8');
    } else if (lower.endsWith('.json')) {
      setHeader('Content-Type', 'application/json; charset=utf-8');
    }
    setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    setHeader('X-Content-Type-Options', 'nosniff');
  };

  return {
    name: 'nsa-download-headers',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        applyHeaders(req.url, (k, v) => res.setHeader(k, v));
        next();
      });
    },
    configurePreviewServer(server) {
      server.middlewares.use((req, res, next) => {
        applyHeaders(req.url, (k, v) => res.setHeader(k, v));
        next();
      });
    },
  };
}

export default defineConfig({
  root: __dirname,
  publicDir: path.resolve(__dirname, 'public'),
  plugins: [react(), tailwindcss(), downloadHeadersPlugin()],
  server: {
    port: 3000,
    host: '0.0.0.0',
    hmr: process.env.DISABLE_HMR === 'true' ? false : undefined,
    fs: {
      allow: [projectRoot],
    },
  },
  build: {
    outDir: path.resolve(projectRoot, 'dist'),
    emptyOutDir: true,
  },
});
