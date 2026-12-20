// SPDX-License-Identifier: MIT

const copyChunkSize = 0x10000;

function encodeUleb128(value: number): number[] {
  const out: number[] = [];
  let n = value >>> 0;
  do {
    let byte = n & 0x7f;
    n >>>= 7;
    if (n !== 0) byte |= 0x80;
    out.push(byte);
  } while (n !== 0);
  return out;
}

function encodeSection(id: number, bytes: number[]): number[] {
  return [id, ...encodeUleb128(bytes.length), ...bytes];
}

function encodeName(name: string): number[] {
  const out = [name.length];
  for (let i = 0; i < name.length; i++) out.push(name.charCodeAt(i));
  return out;
}

function buildSimdAnyNonzeroModuleBytes(is64: boolean): Uint8Array<ArrayBuffer> {
  const addrType = is64 ? 0x7e : 0x7f;
  const geU = is64 ? 0x5a : 0x4f;
  const const64 = is64 ? [0x42, 0xc0, 0x00] : [0x41, 0xc0, 0x00];
  const add = is64 ? 0x7c : 0x6a;
  const memFlags = is64 ? 0x07 : 0x03; // has_max | shared (| memory64)
  const memMax = is64 ? 262144 : 65536; // V8 memory64 limit: 262144 pages (16 GiB) / i32: 65536 (4 GiB)
  const body = [
    0x01, 0x01, 0x7b, // local v128
    0x02, 0x40, // block
    0x03, 0x40, // loop
    0x20, 0x00, 0x20, 0x01, geU, 0x0d, 0x01, // if off >= end: break
    0x20, 0x00, 0xfd, 0x00, 0x04, 0x00, // v128.load offset=0
    0x20, 0x00, 0xfd, 0x00, 0x04, 0x10, // v128.load offset=16
    0xfd, 0x50, // v128.or
    0x20, 0x00, 0xfd, 0x00, 0x04, 0x20, // v128.load offset=32
    0x20, 0x00, 0xfd, 0x00, 0x04, 0x30, // v128.load offset=48
    0xfd, 0x50, // v128.or
    0xfd, 0x50, // v128.or
    0xfd, 0x53, // v128.any_true
    0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b, // if: return 1
    0x20, 0x00, ...const64, add, 0x21, 0x00, // off += 64
    0x0c, 0x00, // continue
    0x0b, // end loop
    0x0b, // end block
    0x41, 0x00, // return 0
    0x0b,
  ];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encodeSection(1, [0x01, 0x60, 0x02, addrType, addrType, 0x01, 0x7f]),
    ...encodeSection(2, [
      0x01,
      ...encodeName("env"),
      ...encodeName("memory"),
      0x02,
      memFlags,
      0x00,
      ...encodeUleb128(memMax),
    ]),
    ...encodeSection(3, [0x01, 0x00]),
    ...encodeSection(7, [0x01, ...encodeName("any_nz"), 0x00, 0x00]),
    ...encodeSection(10, [0x01, ...encodeUleb128(body.length), ...body]),
  ]);
}

let simdModule32: WebAssembly.Module | null | undefined;
let simdModule64: WebAssembly.Module | null | undefined;

type SimdSpanScanner = (offset: number, end: number) => boolean;

function createSimdSpanScanner(
  sourceMemory: WebAssembly.Memory | undefined,
  address: "i32" | "i64" | undefined,
  sourceByteOffset: number,
  sourceLength: number,
): SimdSpanScanner | null {
  if (!sourceMemory || sourceByteOffset !== 0 || typeof WebAssembly?.Module !== "function") {
    return null;
  }
  const is64 = address === "i64";
  if (!is64 && sourceLength > 0xffffffff) return null;
  try {
    const mod = is64
      ? (simdModule64 === undefined
          ? (simdModule64 = new WebAssembly.Module(buildSimdAnyNonzeroModuleBytes(true)))
          : simdModule64)
      : (simdModule32 === undefined
          ? (simdModule32 = new WebAssembly.Module(buildSimdAnyNonzeroModuleBytes(false)))
          : simdModule32);
    if (!mod) return null;
    const instance = new WebAssembly.Instance(mod, { env: { memory: sourceMemory } });
    const anyNz = instance.exports.any_nz;
    if (typeof anyNz !== "function") return null;
    if (is64) {
      return (offset, end) => anyNz(BigInt(offset), BigInt(end)) !== 0;
    }
    return (offset, end) => anyNz(offset >>> 0, end >>> 0) !== 0;
  } catch {
    if (is64) simdModule64 = null;
    else simdModule32 = null;
    return null;
  }
}

function containsNonzeroByteSlow(source: Uint8Array, start: number, end: number): boolean {
  for (let index = start; index < end; index++) {
    if (source[index] !== 0) return true;
  }
  return false;
}

export interface ForkCopySkipRange {
  address: number;
  length: number;
}

interface NormalizedInterval {
  start: number;
  end: number;
}

function normalizeSkipRanges(
  skipRanges: readonly ForkCopySkipRange[] | undefined,
  length: number,
): NormalizedInterval[] {
  if (!skipRanges?.length || length === 0) return [];
  const raw: NormalizedInterval[] = [];
  for (const r of skipRanges) {
    if (r.length <= 0) continue;
    const start = Math.max(0, r.address);
    const end = Math.min(length, r.address + r.length);
    if (end > start) raw.push({ start, end });
  }
  if (raw.length === 0) return [];
  raw.sort((a, b) => a.start - b.start || a.end - b.end);
  const merged: NormalizedInterval[] = [raw[0]!];
  for (let i = 1; i < raw.length; i++) {
    const cur = raw[i]!;
    const last = merged[merged.length - 1]!;
    if (cur.start <= last.end) {
      if (cur.end > last.end) last.end = cur.end;
    } else {
      merged.push(cur);
    }
  }
  return merged;
}

function copySpanIfNonzero(
  source: Uint8Array,
  destination: Uint8Array,
  u32: Uint32Array | null,
  simdScan: SimdSpanScanner | null,
  offset: number,
  end: number,
): void {
  let nonzero = false;
  if (simdScan !== null && (offset & 63) === 0 && (end & 63) === 0) {
    nonzero = simdScan(offset, end);
  } else if (u32 !== null && (offset & 3) === 0 && (end & 3) === 0) {
    // Use Uint32Array (never BigUint64Array, which boxes millions of BigInts in
    // cold Workers on one-shot fork() copy, and never Float64Array, where -0.0 === 0).
    let word = offset >>> 2;
    const wordEnd = end >>> 2;
    for (; word + 8 <= wordEnd; word += 8) {
      if (
        (u32[word]! |
          u32[word + 1]! |
          u32[word + 2]! |
          u32[word + 3]! |
          u32[word + 4]! |
          u32[word + 5]! |
          u32[word + 6]! |
          u32[word + 7]!) !==
        0
      ) {
        nonzero = true;
        break;
      }
    }
    if (!nonzero) {
      for (; word < wordEnd; word++) {
        if (u32[word]! !== 0) {
          nonzero = true;
          break;
        }
      }
    }
  } else {
    nonzero = containsNonzeroByteSlow(source, offset, end);
  }
  if (nonzero) destination.set(source.subarray(offset, end), offset);
}

/** Copy an immutable fork snapshot into a distinct, freshly zeroed target.
 * Both views must have equal lengths. The caller owns source immutability and
 * the fresh-zero target precondition for the duration of this synchronous copy.
 * All-zero chunks and `skipRanges` (e.g. MADV_WIPEONFORK) retain the target's
 * existing zero backing without writes.
 */
export function copy_fork_memory_to_fresh_target(
  source: Uint8Array,
  destination: Uint8Array,
  skipRanges?: readonly ForkCopySkipRange[],
  sourceMemory?: WebAssembly.Memory,
  address?: "i32" | "i64",
): void {
  const length = source.byteLength;
  if (length !== destination.byteLength)
    throw new RangeError("fork memory copy views must have equal lengths");
  const simdScan = createSimdSpanScanner(sourceMemory, address, source.byteOffset, length);
  const u32 =
    (source.byteOffset & 3) === 0
      ? new Uint32Array(source.buffer, source.byteOffset, length >>> 2)
      : null;
  const mergedSkips = normalizeSkipRanges(skipRanges, length);
  let skipIdx = 0;

  for (let offset = 0; offset < length; offset += copyChunkSize) {
    const end = Math.min(offset + copyChunkSize, length);
    while (skipIdx < mergedSkips.length && mergedSkips[skipIdx]!.end <= offset) {
      skipIdx++;
    }
    if (skipIdx >= mergedSkips.length || mergedSkips[skipIdx]!.start >= end) {
      copySpanIfNonzero(source, destination, u32, simdScan, offset, end);
      continue;
    }

    let cursor = offset;
    let j = skipIdx;
    while (cursor < end && j < mergedSkips.length && mergedSkips[j]!.start < end) {
      const s = mergedSkips[j]!;
      if (s.start > cursor) {
        copySpanIfNonzero(source, destination, u32, simdScan, cursor, s.start);
      }
      if (s.end > cursor) cursor = s.end;
      if (cursor >= end) break;
      j++;
    }
    if (cursor < end) {
      copySpanIfNonzero(source, destination, u32, simdScan, cursor, end);
    }
  }
}
