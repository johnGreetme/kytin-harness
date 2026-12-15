#!/usr/bin/env node
/**
 * Bundles `packages/vscode-extension` for `.vsix` distribution:
 *   1. Generates the exact 256x256 RGBA PNG `media/icon-harness.png` of the unframed Tri-Lock mark.
 *   2. Bundles `src/index.ts` -> `dist/extension.cjs` (external: `vscode`, target: `node20`).
 *   3. Bundles `../cli/src/bin.ts` -> `dist/kytin-cli.mjs` so the VSIX includes `kytin mcp` / `kytin acp` / `kytin demo` out of the box.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import esbuild from 'esbuild';

const extRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// ---------------------------------------------------------------------------
// 1. Deterministic 256x256 RGBA PNG Generator for Unframed Tri-Lock Icon
//    Geometry: viewBox 0..128 scaled 2x -> 256x256
//    Base Jaw Polygon: M51.3 76 H109.1 L90 109 H38 L35.1 104 Z
//    Rotated at 0, 120, and 240 degrees around (64, 64).
// ---------------------------------------------------------------------------

const BASE_JAW_128 = [
  [51.3, 76.0],
  [109.1, 76.0],
  [90.0, 109.0],
  [38.0, 109.0],
  [35.1, 104.0],
];

function rotatePointAround(px, py, cx, cy, deg) {
  const rad = (deg * Math.PI) / 180;
  const cos = Math.cos(rad);
  const sin = Math.sin(rad);
  const dx = px - cx;
  const dy = py - cy;
  return [cx + dx * cos - dy * sin, cy + dx * sin + dy * cos];
}

function pointInPolygon(x, y, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const xi = poly[i][0];
    const yi = poly[i][1];
    const xj = poly[j][0];
    const yj = poly[j][1];
    const intersect =
      yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi + 1e-12) + xi;
    if (intersect) {
      inside = !inside;
    }
  }
  return inside;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makePngChunk(typeAscii, dataBuf) {
  const typeBuf = Buffer.from(typeAscii, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(dataBuf.length, 0);
  const crcInput = Buffer.concat([typeBuf, dataBuf]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, dataBuf, crcBuf]);
}

function generateTriLock256Png() {
  const width = 256;
  const height = 256;
  const scale = 2.0;

  const jaws = [0, 120, 240].map((deg) =>
    BASE_JAW_128.map(([x, y]) => {
      const [rx, ry] = rotatePointAround(x, y, 64, 64, deg);
      return [rx * scale, ry * scale];
    }),
  );

  // 4x4 supersampled anti-aliasing on transparent unframed canvas
  // High-contrast sovereign Emerald -> Teal -> Cobalt Tri-Lock palette visible on BOTH
  // dark gallery banners (#0D0F14 / #1E1E1E) and light/cream editor themes (#FFFFFF / #FAF4E8).
  const jawColors = [
    [16, 185, 129], // #10B981 Emerald
    [13, 148, 136], // #0D9488 Deep Teal
    [2, 132, 199],  // #0284C7 Sovereign Sky Cobalt
  ];

  const stride = 1 + width * 4;
  const rawScanlines = Buffer.alloc(height * stride, 0);
  const samples = [0.125, 0.375, 0.625, 0.875];

  for (let y = 0; y < height; y += 1) {
    const rowOffset = y * stride;
    rawScanlines[rowOffset] = 0; // Filter type 0 (None)
    for (let x = 0; x < width; x += 1) {
      let hits0 = 0;
      let hits1 = 0;
      let hits2 = 0;
      for (const sy of samples) {
        for (const sx of samples) {
          const px = x + sx;
          const py = y + sy;
          if (pointInPolygon(px, py, jaws[0])) {
            hits0 += 1;
          } else if (pointInPolygon(px, py, jaws[1])) {
            hits1 += 1;
          } else if (pointInPolygon(px, py, jaws[2])) {
            hits2 += 1;
          }
        }
      }
      const totalHits = hits0 + hits1 + hits2;
      if (totalHits > 0) {
        const alpha = Math.round((totalHits / 16) * 255);
        const r = Math.round(
          (hits0 * jawColors[0][0] + hits1 * jawColors[1][0] + hits2 * jawColors[2][0]) /
            totalHits,
        );
        const g = Math.round(
          (hits0 * jawColors[0][1] + hits1 * jawColors[1][1] + hits2 * jawColors[2][1]) /
            totalHits,
        );
        const b = Math.round(
          (hits0 * jawColors[0][2] + hits1 * jawColors[1][2] + hits2 * jawColors[2][2]) /
            totalHits,
        );
        const pxOffset = rowOffset + 1 + x * 4;
        rawScanlines[pxOffset] = r;
        rawScanlines[pxOffset + 1] = g;
        rawScanlines[pxOffset + 2] = b;
        rawScanlines[pxOffset + 3] = alpha;
      }
    }
  }

  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // 8-bit depth
  ihdr[9] = 6; // Color type 6 = RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const compressed = zlib.deflateSync(rawScanlines, { level: 9 });
  return Buffer.concat([
    signature,
    makePngChunk('IHDR', ihdr),
    makePngChunk('IDAT', compressed),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

const mediaDir = path.join(extRoot, 'media');
fs.mkdirSync(mediaDir, { recursive: true });
const pngPath = path.join(mediaDir, 'icon-harness.png');
fs.writeFileSync(pngPath, generateTriLock256Png());

const distDir = path.join(extRoot, 'dist');
fs.mkdirSync(distDir, { recursive: true });

await esbuild.build({
  entryPoints: [path.join(extRoot, 'src', 'index.ts')],
  outfile: path.join(distDir, 'extension.cjs'),
  bundle: true,
  platform: 'node',
  target: 'node20',
  format: 'cjs',
  external: ['vscode'],
  banner: {
    js: 'const __kytinCjsImportMetaUrl = require("node:url").pathToFileURL(__filename).href;',
  },
  define: {
    'import.meta.url': '__kytinCjsImportMetaUrl',
  },
  logLevel: 'silent',
});

await esbuild.build({
  entryPoints: [path.resolve(extRoot, '..', 'cli', 'src', 'bin.ts')],
  outfile: path.join(distDir, 'kytin-cli.mjs'),
  bundle: true,
  platform: 'node',
  target: 'node20',
  format: 'esm',
  logLevel: 'silent',
});

const browserSafeCoreGlossaryPath = path.resolve(
  extRoot,
  '..',
  'core',
  'src',
  'common',
  'glossary.ts',
);

await esbuild.build({
  entryPoints: [path.join(extRoot, 'src', 'views', 'webviewClientBoot.ts')],
  outfile: path.join(distDir, 'webview-client.js'),
  bundle: true,
  platform: 'browser',
  target: 'es2022',
  format: 'iife',
  logLevel: 'silent',
  plugins: [
    {
      name: 'kytin-browser-glossary-only',
      setup(build) {
        build.onResolve({ filter: /^@kytin\/core$/ }, () => ({
          path: browserSafeCoreGlossaryPath,
        }));
      },
    },
  ],
});
