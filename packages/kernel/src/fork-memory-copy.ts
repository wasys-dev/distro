// SPDX-License-Identifier: MIT

const copyChunkSize = 0x10000;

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
  offset: number,
  end: number,
): void {
  let nonzero = false;
  if (u32 !== null && (offset & 3) === 0 && (end & 3) === 0) {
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
): void {
  const length = source.byteLength;
  if (length !== destination.byteLength)
    throw new RangeError("fork memory copy views must have equal lengths");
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
      copySpanIfNonzero(source, destination, u32, offset, end);
      continue;
    }

    let cursor = offset;
    let j = skipIdx;
    while (cursor < end && j < mergedSkips.length && mergedSkips[j]!.start < end) {
      const s = mergedSkips[j]!;
      if (s.start > cursor) {
        copySpanIfNonzero(source, destination, u32, cursor, s.start);
      }
      if (s.end > cursor) cursor = s.end;
      if (cursor >= end) break;
      j++;
    }
    if (cursor < end) {
      copySpanIfNonzero(source, destination, u32, cursor, end);
    }
  }
}
