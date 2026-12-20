// SPDX-License-Identifier: MIT

export const VM_MMAP_MIN_ADDR = 0x10000; // 64 KiB (standard Linux /proc/sys/vm/mmap_min_addr)
export const DEFAULT_FAST_CUTOFF = VM_MMAP_MIN_ADDR;
export const ENTRY_BYTES = 16; // [u64 keyAddr, u64 slotValue]
export const FIB_MULT_64 = 0x9e3779b97f4a7c15n;

function isPowerOfTwo(n) {
  return Number.isInteger(n) && n >= 2 && (n & (n - 1)) === 0;
}

/**
 * Allocates an isolated 32-bit WebAssembly.Memory (`memory 1`) sized for a
 * per-Worker exec lookup table at offset 0 (zero footprint in user memory 0).
 */
export function createPrivateLookupMemory(capacity = 4096) {
  if (!isPowerOfTwo(capacity)) {
    throw new RangeError(`capacity must be a power of 2 >= 2 (got ${capacity})`);
  }
  const pages = Math.max(1, Math.ceil((capacity * ENTRY_BYTES + 8) / 65536));
  return new WebAssembly.Memory({ initial: pages, maximum: pages });
}

/**
 * Zero-tombstone open-addressing hash table backed directly by WebAssembly.Memory.
 * Uses 64-bit Fibonacci multiplicative hashing to eliminate stride clustering,
 * Knuth Algorithm R backward-shift deletion for zero-tombstone churn, and an
 * optional 8-byte trailer slot at `baseOffset + byteLength` for dynamic fastCutoff.
 */
export function createExecLookupTable({
  memory,
  baseOffset = 0,
  capacity = 4096,
  fastCutoff = DEFAULT_FAST_CUTOFF,
  maxLoadFactor = null,
  onEvict = null,
  dynamicCutoff = false,
} = {}) {
  if (!(memory instanceof WebAssembly.Memory)) {
    throw new TypeError("memory must be a WebAssembly.Memory");
  }
  if (!isPowerOfTwo(capacity)) {
    throw new RangeError(`capacity must be a power of 2 >= 2 (got ${capacity})`);
  }
  if (maxLoadFactor !== null && (typeof maxLoadFactor !== "number" || maxLoadFactor <= 0 || maxLoadFactor >= 1)) {
    throw new RangeError(`maxLoadFactor must be in (0, 1) (got ${maxLoadFactor})`);
  }
  const base = Number(baseOffset);
  if (!Number.isSafeInteger(base) || base < 0 || (base & 7) !== 0) {
    throw new RangeError(`baseOffset must be an 8-byte aligned non-negative integer (got ${baseOffset})`);
  }
  const byteLength = capacity * ENTRY_BYTES;
  const cutoffOffset = base + byteLength;
  const hasDynamicCutoff = Boolean(dynamicCutoff);
  const requiredEnd = cutoffOffset + (hasDynamicCutoff ? 8 : 0);
  if (requiredEnd > memory.buffer.byteLength) {
    throw new RangeError(
      `lookup table [${base}..${requiredEnd}) exceeds memory.buffer.byteLength (${memory.buffer.byteLength})`,
    );
  }

  const log2Cap = Math.log2(capacity) | 0;
  const shift = BigInt(64 - log2Cap);
  const maskNum = capacity - 1;
  let cachedBuffer = null;
  let u64 = null;
  let cutoffView = null;
  let count = 0;
  let evictHand = 0;
  let evictions = 0;
  let currentFastCutoff = BigInt(fastCutoff);

  function view() {
    const buf = memory.buffer;
    if (buf !== cachedBuffer) {
      cachedBuffer = buf;
      u64 = new BigUint64Array(buf, base, capacity * 2);
      cutoffView = hasDynamicCutoff ? new BigUint64Array(buf, cutoffOffset, 1) : null;
    }
    return u64;
  }

  function writeCutoffTrailer(val) {
    if (!hasDynamicCutoff) return;
    view();
    cutoffView[0] = val;
  }

  function hashAddr(addr) {
    return Number(((addr * FIB_MULT_64) & 0xffffffffffffffffn) >> shift);
  }

  function clear() {
    view().fill(0n);
    count = 0;
    writeCutoffTrailer(currentFastCutoff);
  }

  clear();

  function set(addr, slot) {
    const key = BigInt(addr);
    const val = BigInt(slot);
    if (key === 0n) {
      throw new RangeError("lookup key address cannot be 0");
    }
    const arr = view();
    const hashIdx = hashAddr(key);
    let idx = hashIdx;
    let emptyIdx = -1;
    for (let step = 0; step < capacity; step++) {
      const k = arr[idx * 2];
      if (k === 0n) {
        emptyIdx = idx;
        break;
      }
      if (k === key) {
        arr[idx * 2 + 1] = val;
        return true;
      }
      idx = (idx + 1) & maskNum;
    }

    let evicted = false;
    if (maxLoadFactor !== null && (count + 1) / capacity > maxLoadFactor) {
      for (let s = 0; s < capacity; s++) {
        const pos = (evictHand + s) & maskNum;
        const evictedKey = arr[pos * 2];
        if (evictedKey !== 0n) {
          const evictedVal = arr[pos * 2 + 1];
          del(evictedKey);
          evictHand = (pos + 1) & maskNum;
          evictions++;
          evicted = true;
          if (typeof onEvict === "function") onEvict(evictedKey, evictedVal);
          break;
        }
      }
    }

    if (!evicted && emptyIdx >= 0) {
      arr[emptyIdx * 2] = key;
      arr[emptyIdx * 2 + 1] = val;
      count++;
      return true;
    }

    idx = hashIdx;
    for (let step = 0; step < capacity; step++) {
      const k = arr[idx * 2];
      if (k === 0n) {
        arr[idx * 2] = key;
        arr[idx * 2 + 1] = val;
        count++;
        return true;
      }
      if (k === key) {
        arr[idx * 2 + 1] = val;
        return true;
      }
      idx = (idx + 1) & maskNum;
    }
    throw new RangeError(`exec lookup table full (capacity=${capacity})`);
  }

  function get(addr) {
    const key = BigInt(addr);
    if (key === 0n) return 0n;
    const arr = view();
    let idx = hashAddr(key);
    for (let step = 0; step < capacity; step++) {
      const k = arr[idx * 2];
      if (k === 0n) return 0n;
      if (k === key) return arr[idx * 2 + 1];
      idx = (idx + 1) & maskNum;
    }
    return 0n;
  }

  function del(addr) {
    const key = BigInt(addr);
    if (key === 0n) return false;
    const arr = view();
    let i = hashAddr(key);
    let found = false;
    for (let step = 0; step < capacity; step++) {
      const k = arr[i * 2];
      if (k === 0n) return false;
      if (k === key) {
        found = true;
        break;
      }
      i = (i + 1) & maskNum;
    }
    if (!found) return false;

    // Knuth Algorithm R: backward-shift deletion (leaves zero tombstones).
    let j = i;
    while (true) {
      arr[i * 2] = 0n;
      arr[i * 2 + 1] = 0n;
      let r;
      while (true) {
        j = (j + 1) & maskNum;
        const k = arr[j * 2];
        if (k === 0n) {
          count--;
          return true;
        }
        r = hashAddr(k);
        const inInterval = i <= j ? (i < r && r <= j) : (i < r || r <= j);
        if (!inInterval) break;
      }
      arr[i * 2] = arr[j * 2];
      arr[i * 2 + 1] = arr[j * 2 + 1];
      i = j;
    }
  }

  function stats() {
    const arr = view();
    let maxProbeDist = 0;
    for (let idx = 0; idx < capacity; idx++) {
      const k = arr[idx * 2];
      if (k === 0n) continue;
      const home = hashAddr(k);
      const dist = (idx - home) & maskNum;
      if (dist > maxProbeDist) maxProbeDist = dist;
    }
    return {
      baseOffset: base,
      capacity,
      byteLength,
      fastCutoff,
      currentFastCutoff,
      hasDynamicCutoff,
      cutoffOffset,
      maxLoadFactor,
      count,
      evictions,
      loadFactor: count / capacity,
      maxProbeDist,
    };
  }

  function getFastCutoff() {
    return currentFastCutoff;
  }

  function setFastCutoff(newCutoff) {
    const next = BigInt(newCutoff);
    if (next < 0n) {
      throw new RangeError(`fastCutoff must be non-negative (got ${newCutoff})`);
    }
    currentFastCutoff = next;
    writeCutoffTrailer(next);
    return currentFastCutoff;
  }

  function registerStaticSlot(slot) {
    const s = BigInt(slot);
    if (s < currentFastCutoff) return false;
    set(s, s);
    return true;
  }

  function registerStaticRange(startSlot, count) {
    let registered = 0;
    const cutoff = currentFastCutoff;
    const start = BigInt(startSlot);
    const n = Number(count);
    for (let i = 0; i < n; i++) {
      const s = start + BigInt(i);
      if (s >= cutoff) {
        set(s, s);
        registered++;
      }
    }
    return registered;
  }

  return {
    memory,
    baseOffset: base,
    capacity,
    byteLength,
    fastCutoff,
    hasDynamicCutoff,
    cutoffOffset,
    getFastCutoff,
    setFastCutoff,
    set,
    get,
    delete: del,
    registerStaticSlot,
    registerStaticRange,
    clear,
    stats,
  };
}
