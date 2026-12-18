// Pure TypeScript bounded RFC 1951 DEFLATE, ZIP, and GZIP inspector
// Matches src/archive.c safety limits for offline Browser Scanner Lab inspection.

export const ARCHIVE_MAX_ENTRIES = 64;
export const ARCHIVE_MAX_ENTRY_OUTPUT = 2 * 1024 * 1024;
export const ARCHIVE_MAX_TOTAL_OUTPUT = 8 * 1024 * 1024;

export interface ArchiveMember {
  name: string;
  data: Uint8Array;
  encrypted: boolean;
  truncated: boolean;
}

interface HuffmanTable {
  counts: Int32Array;
  symbols: Int32Array;
}

const MAX_BITS = 15;

function buildHuffmanTable(lengths: Int32Array, numSyms: number): HuffmanTable | null {
  const counts = new Int32Array(MAX_BITS + 1);
  for (let i = 0; i < numSyms; i++) {
    const l = lengths[i];
    if (l < 0 || l > MAX_BITS) return null;
    counts[l]++;
  }

  let left = 1;
  for (let len = 1; len <= MAX_BITS; len++) {
    left <<= 1;
    left -= counts[len];
    if (left < 0) return null;
  }

  const offs = new Int32Array(MAX_BITS + 1);
  for (let len = 1; len < MAX_BITS; len++) {
    offs[len + 1] = offs[len] + counts[len];
  }

  const symbols = new Int32Array(numSyms);
  for (let sym = 0; sym < numSyms; sym++) {
    const l = lengths[sym];
    if (l !== 0) {
      symbols[offs[l]++] = sym;
    }
  }

  return { counts, symbols };
}

class BitReader {
  private pos = 0;
  private bitBuf = 0;
  private bitCount = 0;

  constructor(private readonly data: Uint8Array) {}

  readBits(n: number): number {
    while (this.bitCount < n) {
      if (this.pos >= this.data.length) {
        throw new Error('Unexpected end of DEFLATE stream');
      }
      this.bitBuf |= this.data[this.pos++] << this.bitCount;
      this.bitCount += 8;
    }
    const val = this.bitBuf & ((1 << n) - 1);
    this.bitBuf >>>= n;
    this.bitCount -= n;
    return val;
  }

  alignToByte(): void {
    this.bitBuf = 0;
    this.bitCount = 0;
  }

  readByteUnaligned(): number {
    if (this.pos >= this.data.length) {
      throw new Error('Unexpected end of stored block');
    }
    return this.data[this.pos++];
  }

  readLE16Aligned(): number {
    const lo = this.readByteUnaligned();
    const hi = this.readByteUnaligned();
    return lo | (hi << 8);
  }

  readBytes(len: number): Uint8Array {
    if (this.pos + len > this.data.length) {
      throw new Error('Stored block exceeds input');
    }
    const slice = this.data.subarray(this.pos, this.pos + len);
    this.pos += len;
    return slice;
  }

  decodeSymbol(table: HuffmanTable): number {
    let code = 0;
    let first = 0;
    let index = 0;
    for (let len = 1; len <= MAX_BITS; len++) {
      code |= this.readBits(1);
      const count = table.counts[len];
      if (code - count < first) {
        return table.symbols[index + (code - first)];
      }
      index += count;
      first = (first + count) << 1;
      code <<= 1;
    }
    throw new Error('Invalid Huffman symbol');
  }
}

const LEN_BASE = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
  35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LEN_EXTRA = [
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
  3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
  257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA = [
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
  7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];
const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

function getFixedTables(): { lit: HuffmanTable; dist: HuffmanTable } {
  const litLens = new Int32Array(288);
  for (let i = 0; i <= 143; i++) litLens[i] = 8;
  for (let i = 144; i <= 255; i++) litLens[i] = 9;
  for (let i = 256; i <= 279; i++) litLens[i] = 7;
  for (let i = 280; i <= 287; i++) litLens[i] = 8;
  const distLens = new Int32Array(32).fill(5);
  const lit = buildHuffmanTable(litLens, 288)!;
  const dist = buildHuffmanTable(distLens, 32)!;
  return { lit, dist };
}

export function inflateRawBounded(
  compressed: Uint8Array,
  maxOut: number = ARCHIVE_MAX_ENTRY_OUTPUT
): { data: Uint8Array; truncated: boolean } | null {
  try {
    const reader = new BitReader(compressed);
    const out: number[] = [];
    let truncated = false;
    let bfinal = 0;

    do {
      bfinal = reader.readBits(1);
      const btype = reader.readBits(2);

      if (btype === 0) {
        reader.alignToByte();
        const len = reader.readLE16Aligned();
        const nlen = reader.readLE16Aligned();
        if (((len + nlen) & 0xffff) !== 0xffff) return null;
        const block = reader.readBytes(len);
        for (let i = 0; i < block.length; i++) {
          if (out.length >= maxOut) {
            truncated = true;
            return { data: new Uint8Array(out), truncated };
          }
          out.push(block[i]);
        }
      } else if (btype === 1 || btype === 2) {
        let litTable: HuffmanTable;
        let distTable: HuffmanTable;

        if (btype === 1) {
          const fixed = getFixedTables();
          litTable = fixed.lit;
          distTable = fixed.dist;
        } else {
          const hlit = reader.readBits(5) + 257;
          const hdist = reader.readBits(5) + 1;
          const hclen = reader.readBits(4) + 4;
          if (hlit > 286 || hdist > 30) return null;

          const clLens = new Int32Array(19);
          for (let i = 0; i < hclen; i++) {
            clLens[CL_ORDER[i]] = reader.readBits(3);
          }
          const clTable = buildHuffmanTable(clLens, 19);
          if (!clTable) return null;

          const total = hlit + hdist;
          const lengths = new Int32Array(total);
          let idx = 0;
          while (idx < total) {
            const sym = reader.decodeSymbol(clTable);
            if (sym < 16) {
              lengths[idx++] = sym;
            } else if (sym === 16) {
              if (idx === 0) return null;
              const rep = 3 + reader.readBits(2);
              const prev = lengths[idx - 1];
              if (idx + rep > total) return null;
              for (let r = 0; r < rep; r++) lengths[idx++] = prev;
            } else if (sym === 17) {
              const rep = 3 + reader.readBits(3);
              if (idx + rep > total) return null;
              for (let r = 0; r < rep; r++) lengths[idx++] = 0;
            } else if (sym === 18) {
              const rep = 11 + reader.readBits(7);
              if (idx + rep > total) return null;
              for (let r = 0; r < rep; r++) lengths[idx++] = 0;
            } else {
              return null;
            }
          }

          if (lengths[256] === 0) return null;
          const litBuilt = buildHuffmanTable(lengths.subarray(0, hlit), hlit);
          const distBuilt = buildHuffmanTable(lengths.subarray(hlit), hdist);
          if (!litBuilt || !distBuilt) return null;
          litTable = litBuilt;
          distTable = distBuilt;
        }

        while (true) {
          const sym = reader.decodeSymbol(litTable);
          if (sym < 256) {
            if (out.length >= maxOut) {
              truncated = true;
              return { data: new Uint8Array(out), truncated };
            }
            out.push(sym);
          } else if (sym === 256) {
            break;
          } else {
            const lIdx = sym - 257;
            if (lIdx < 0 || lIdx >= LEN_BASE.length) return null;
            const length = LEN_BASE[lIdx] + (LEN_EXTRA[lIdx] ? reader.readBits(LEN_EXTRA[lIdx]) : 0);
            const dSym = reader.decodeSymbol(distTable);
            if (dSym < 0 || dSym >= DIST_BASE.length) return null;
            const distance = DIST_BASE[dSym] + (DIST_EXTRA[dSym] ? reader.readBits(DIST_EXTRA[dSym]) : 0);
            if (distance === 0 || distance > out.length) return null;

            for (let k = 0; k < length; k++) {
              if (out.length >= maxOut) {
                truncated = true;
                return { data: new Uint8Array(out), truncated };
              }
              out.push(out[out.length - distance]);
            }
          }
        }
      } else {
        return null;
      }
    } while (bfinal === 0);

    return { data: new Uint8Array(out), truncated };
  } catch {
    return null;
  }
}

function readLE16(b: Uint8Array, o: number): number {
  return b[o] | (b[o + 1] << 8);
}

function readLE32(b: Uint8Array, o: number): number {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}

export function extractZipMembers(bytes: Uint8Array): ArchiveMember[] {
  const members: ArchiveMember[] = [];
  if (bytes.length < 22) return members;

  const textDecoder = new TextDecoder('utf-8', { fatal: false });
  let totalBudget = ARCHIVE_MAX_TOTAL_OUTPUT;

  // Locate EOCD
  let eocdOff = -1;
  const searchFloor = Math.max(0, bytes.length - (65535 + 22));
  for (let i = bytes.length - 22; i >= searchFloor; i--) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) {
      const commentLen = readLE16(bytes, i + 20);
      if (i + 22 + commentLen <= bytes.length) {
        eocdOff = i;
        break;
      }
    }
  }

  if (eocdOff >= 0) {
    const cdSize = readLE32(bytes, eocdOff + 12);
    const cdOff = readLE32(bytes, eocdOff + 16);
    if (cdOff + cdSize <= bytes.length) {
      let cur = cdOff;
      const cdEnd = cdOff + cdSize;
      while (cur + 46 <= cdEnd && members.length < ARCHIVE_MAX_ENTRIES) {
        if (readLE32(bytes, cur) !== 0x02014b50) break;
        const flags = readLE16(bytes, cur + 8);
        const method = readLE16(bytes, cur + 10);
        const compSz = readLE32(bytes, cur + 20);
        const nameLen = readLE16(bytes, cur + 28);
        const extraLen = readLE16(bytes, cur + 30);
        const commentLen = readLE16(bytes, cur + 32);
        const lfhOff = readLE32(bytes, cur + 42);
        const nextCur = cur + 46 + nameLen + extraLen + commentLen;
        if (nextCur > cdEnd) break;

        const name = textDecoder.decode(bytes.subarray(cur + 46, cur + 46 + nameLen));
        cur = nextCur;

        if (name.endsWith('/')) continue;
        if (lfhOff + 30 > bytes.length || readLE32(bytes, lfhOff) !== 0x04034b50) continue;

        const lNameLen = readLE16(bytes, lfhOff + 26);
        const lExtraLen = readLE16(bytes, lfhOff + 28);
        const dataOff = lfhOff + 30 + lNameLen + lExtraLen;
        const encrypted = (flags & 0x01) !== 0;

        if (encrypted || dataOff + compSz > bytes.length || compSz === 0 || totalBudget <= 0) {
          members.push({ name, data: new Uint8Array(0), encrypted, truncated: false });
          continue;
        }

        const cap = Math.min(ARCHIVE_MAX_ENTRY_OUTPUT, totalBudget);
        const compSlice = bytes.subarray(dataOff, dataOff + compSz);
        if (method === 0) {
          const take = Math.min(compSlice.length, cap);
          const copy = new Uint8Array(compSlice.subarray(0, take));
          totalBudget -= copy.length;
          members.push({ name, data: copy, encrypted: false, truncated: take < compSlice.length });
        } else if (method === 8) {
          const inf = inflateRawBounded(compSlice, cap);
          if (inf) {
            totalBudget -= inf.data.length;
            members.push({ name, data: inf.data, encrypted: false, truncated: inf.truncated });
          } else {
            members.push({ name, data: new Uint8Array(0), encrypted: false, truncated: false });
          }
        } else {
          members.push({ name, data: new Uint8Array(0), encrypted: false, truncated: false });
        }
      }
      return members;
    }
  }

  // Fallback Local File Header sequential walk
  let cur = 0;
  while (cur + 30 <= bytes.length && members.length < ARCHIVE_MAX_ENTRIES) {
    if (readLE32(bytes, cur) !== 0x04034b50) break;
    const flags = readLE16(bytes, cur + 6);
    const method = readLE16(bytes, cur + 8);
    const compSz = readLE32(bytes, cur + 18);
    const nameLen = readLE16(bytes, cur + 26);
    const extraLen = readLE16(bytes, cur + 28);
    const dataOff = cur + 30 + nameLen + extraLen;
    if (dataOff > bytes.length) break;
    const name = textDecoder.decode(bytes.subarray(cur + 30, cur + 30 + nameLen));
    const encrypted = (flags & 0x01) !== 0;

    if ((flags & 0x08) !== 0 && compSz === 0) break;
    if (dataOff + compSz > bytes.length) break;
    cur = dataOff + compSz;
    if (name.endsWith('/')) continue;

    if (encrypted || compSz === 0 || totalBudget <= 0) {
      members.push({ name, data: new Uint8Array(0), encrypted, truncated: false });
      continue;
    }

    const cap = Math.min(ARCHIVE_MAX_ENTRY_OUTPUT, totalBudget);
    const compSlice = bytes.subarray(dataOff, dataOff + compSz);
    if (method === 0) {
      const take = Math.min(compSlice.length, cap);
      const copy = new Uint8Array(compSlice.subarray(0, take));
      totalBudget -= copy.length;
      members.push({ name, data: copy, encrypted: false, truncated: take < compSlice.length });
    } else if (method === 8) {
      const inf = inflateRawBounded(compSlice, cap);
      if (inf) {
        totalBudget -= inf.data.length;
        members.push({ name, data: inf.data, encrypted: false, truncated: inf.truncated });
      }
    }
  }

  return members;
}

export function extractGzipMember(bytes: Uint8Array, fallbackName: string): ArchiveMember | null {
  if (bytes.length < 18) return null;
  if (bytes[0] !== 0x1f || bytes[1] !== 0x8b || bytes[2] !== 0x08) return null;
  const flg = bytes[3];
  let pos = 10;
  if ((flg & 0x04) !== 0) {
    if (pos + 2 > bytes.length) return null;
    const xlen = readLE16(bytes, pos);
    pos += 2 + xlen;
  }
  const dec = new TextDecoder('utf-8', { fatal: false });
  let name = fallbackName.replace(/\.gz$/i, '') || 'gzip_payload.bin';
  if ((flg & 0x08) !== 0) {
    const start = pos;
    while (pos < bytes.length && bytes[pos] !== 0) pos++;
    if (pos >= bytes.length) return null;
    if (pos > start) name = dec.decode(bytes.subarray(start, pos));
    pos++;
  }
  if ((flg & 0x10) !== 0) {
    while (pos < bytes.length && bytes[pos] !== 0) pos++;
    if (pos >= bytes.length) return null;
    pos++;
  }
  if ((flg & 0x02) !== 0) {
    pos += 2;
  }
  if (pos + 8 > bytes.length) return null;
  const deflated = bytes.subarray(pos, bytes.length - 8);
  const inf = inflateRawBounded(deflated, ARCHIVE_MAX_ENTRY_OUTPUT);
  if (!inf) return null;
  return {
    name,
    data: inf.data,
    encrypted: false,
    truncated: inf.truncated,
  };
}
