// SPDX-License-Identifier: MIT
// Adapted in part from MIT pithings/unkernel (js/core/jit.ts) and
// MIT/Apache-2.0 tidemarksh/tidemark (packages/engine/src/index.ts); see THIRD_PARTY_NOTICES.md.
import { inspectGeneratedCode } from "./generated-code-module.js";
import { createWasmModuleGcNudger } from "./persistent-code-cache.js";

const BLOCK_EXPORT_NAMES = Array.from({ length: 256 }, (_, i) => `b${i}`);
const HAS_SHARED_ARRAY_BUFFER = typeof SharedArrayBuffer === "function";
const nowMs = typeof performance?.now === "function" ? () => performance.now() : () => Date.now();

/** Own raw generated code separately from the process dynamic-linker table.
 * maxSlots counts callable entries, excluding reserved null slot zero;
 * maxBytes bounds live input bytes, not engine native-code allocation.
 */
export class GeneratedCodeArena {
  #memory;
  #helpers;
  #table;
  #tableLength = 1;
  #funcs = [null];
  #maxSlots;
  #maxBytes;
  #bytes = 0;
  #nextSlot = 1;
  #free = [];
  #leases = new Map();
  #active = 0;
  #retired = false;
  #closed = false;
  #codeCache = null;
  #gcNudger = null;
  #importObject = null;
  #lastLease = null;
  #publishCount = 0;
  #publishFailures = 0;
  #releaseCount = 0;
  #totalPublishMs = 0;
  #totalInstantiateMs = 0;
  #pendingFunctionCount = 0;
  #cacheOptsCopy = null;

  constructor({ memory, helpers = {}, maxSlots, maxBytes, codeCache = null, gcNudger = null }) {
    if (!(memory instanceof WebAssembly.Memory)) throw new TypeError("expected Wasm memory");
    if (!Number.isSafeInteger(maxSlots) || maxSlots <= 0 || maxSlots >= Number.MAX_SAFE_INTEGER)
      throw new RangeError("maxSlots must be a positive safe slot capacity");
    if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0)
      throw new RangeError("maxBytes must be a positive safe byte capacity");
    if (helpers === null || typeof helpers !== "object")
      throw new TypeError("expected helpers object");
    if (Object.hasOwn(helpers, "memory") || Object.hasOwn(helpers, "__indirect_function_table"))
      throw new TypeError("helpers cannot override arena memory or table");
    const env = Object.create(null);
    for (const name in helpers) {
      if (!Object.hasOwn(helpers, name)) continue;
      const helper = helpers[name];
      if (typeof helper !== "function") throw new TypeError(`helper ${name} must be a function`);
      env[name] = helper;
    }
    this.#table = new WebAssembly.Table({
      element: "anyfunc",
      address: "i64",
      initial: 1n,
      maximum: BigInt(maxSlots) + 1n,
    });
    this.#memory = memory;
    this.#helpers = env;
    this.#maxSlots = maxSlots;
    this.#maxBytes = maxBytes;
    this.#codeCache = codeCache ?? null;
    this.#gcNudger = gcNudger ?? (this.#codeCache ? null : createWasmModuleGcNudger());
    if (this.#codeCache) {
      const beforeCompile = (owned) => inspectGeneratedCode(owned, this.#pendingFunctionCount);
      this.#cacheOptsCopy = { takeOwnership: false, beforeCompile };
    }
    env.memory = this.#memory;
    env.__indirect_function_table = this.#table;
    this.#importObject = Object.freeze({
      env: Object.freeze(env),
    });
  }

  publish(bytes, functionCount) {
    if (this.#closed || this.#retired) throw new Error("generated code arena is closed");
    if (!(bytes instanceof Uint8Array)) throw new TypeError("expected generated code bytes");
    if (
      !Number.isSafeInteger(functionCount) ||
      functionCount <= 0 ||
      functionCount > this.#maxSlots
    )
      throw new RangeError("invalid generated function count");
    if (bytes.byteLength > this.#maxBytes - this.#bytes)
      throw new RangeError("generated code byte capacity exceeded");
    const free = this.#free;
    let freeIndex = -1;
    if (free.length > 0) {
      for (let i = 0; i < free.length; i++) {
        if (free[i].count >= functionCount) {
          freeIndex = i;
          break;
        }
      }
    }
    const firstSlot = freeIndex < 0 ? this.#nextSlot : free[freeIndex].first;
    if (functionCount > this.#maxSlots + 1 - firstSlot)
      throw new RangeError("generated code slot capacity exceeded");

    // Neither the caller's view nor an admission-only module is retained.
    const publishStart = nowMs();
    const byteLength = bytes.byteLength;
    let lease;
    try {
      let module;
      let standaloneCompiled = false;
      if (this.#codeCache) {
        // Pass bytes directly (including SharedArrayBuffer views) so cache hits
        // hash in-place with zero copy; misses copy once via takeOwnership:false.
        this.#pendingFunctionCount = functionCount;
        try {
          module = this.#codeCache.getOrCompile(bytes, this.#cacheOptsCopy);
        } finally {
          this.#pendingFunctionCount = 0;
        }
      } else {
        const isSab = HAS_SHARED_ARRAY_BUFFER && bytes.buffer instanceof SharedArrayBuffer;
        const ownedBytes = isSab ? new Uint8Array(bytes) : bytes;
        inspectGeneratedCode(ownedBytes, functionCount);
        module = new WebAssembly.Module(ownedBytes);
        standaloneCompiled = true;
        this.#gcNudger?.onCompile(module);
      }
      const instStart = nowMs();
      let instance;
      const publishedModule = module;
      try {
        instance = new WebAssembly.Instance(module, this.#importObject);
      } finally {
        this.#totalInstantiateMs += Math.max(0, nowMs() - instStart);
        module = null;
        if (standaloneCompiled) {
          this.#gcNudger?.onRelease();
        }
      }
      const leaseResult = this.#installInstance(instance, firstSlot, functionCount, byteLength, freeIndex, publishStart);
      this.#lastPublishedModule = publishedModule;
      this.#lastPublishedByteLength = byteLength;
      this.#lastPublishedFunctionCount = functionCount;
      return leaseResult;
    } catch (error) {
      this.#publishFailures++;
      throw error;
    }
  }

  #lastPublishedModule = null;
  #lastPublishedByteLength = 0;
  #lastPublishedFunctionCount = 0;

  takeLastPublishedMeta() {
    const module = this.#lastPublishedModule;
    if (!module) return null;
    const meta = {
      module,
      byteLength: this.#lastPublishedByteLength,
      functionCount: this.#lastPublishedFunctionCount,
    };
    this.#lastPublishedModule = null;
    this.#lastPublishedByteLength = 0;
    this.#lastPublishedFunctionCount = 0;
    return meta;
  }

  publishModule(module, functionCount, byteLength) {
    if (this.#closed || this.#retired) throw new Error("generated code arena is closed");
    if (!(module instanceof WebAssembly.Module)) throw new TypeError("expected compiled WebAssembly.Module");
    if (
      !Number.isSafeInteger(functionCount) ||
      functionCount <= 0 ||
      functionCount > this.#maxSlots
    )
      throw new RangeError("invalid generated function count");
    const size = byteLength >>> 0;
    if (size > this.#maxBytes - this.#bytes)
      throw new RangeError("generated code byte capacity exceeded");
    const free = this.#free;
    let freeIndex = -1;
    if (free.length > 0) {
      for (let i = 0; i < free.length; i++) {
        if (free[i].count >= functionCount) {
          freeIndex = i;
          break;
        }
      }
    }
    const firstSlot = freeIndex < 0 ? this.#nextSlot : free[freeIndex].first;
    if (functionCount > this.#maxSlots + 1 - firstSlot)
      throw new RangeError("generated code slot capacity exceeded");
    const publishStart = nowMs();
    try {
      const instStart = nowMs();
      let instance;
      try {
        instance = new WebAssembly.Instance(module, this.#importObject);
      } finally {
        this.#totalInstantiateMs += Math.max(0, nowMs() - instStart);
      }
      return this.#installInstance(instance, firstSlot, functionCount, size, freeIndex, publishStart);
    } catch (error) {
      this.#publishFailures++;
      throw error;
    }
  }

  #installInstance(instance, firstSlot, functionCount, byteLength, freeIndex, publishStart) {
    let lease;
    {
      const end = firstSlot + functionCount;
      lease = Object.freeze({ firstSlot, functionCount });
      let installed = 0;
      try {
        this.#leases.set(lease, byteLength);
        this.#lastLease = lease;
        const currentLength = this.#tableLength;
        if (end > currentLength) {
          const maximumLength = this.#maxSlots + 1;
          let capacity = currentLength * 2;
          if (capacity < end) capacity = end;
          if (capacity > maximumLength) capacity = maximumLength;
          // Spare entries stay null. Only the slots installed below are leased.
          this.#table.grow(BigInt(capacity - currentLength), null);
          this.#tableLength = capacity;
          this.#funcs.length = capacity;
          this.#funcs.fill(null, currentLength, capacity);
        }
        let exports = instance.exports;
        instance = null;
        const table = this.#table;
        const funcs = this.#funcs;
        if (functionCount === 1) {
          const fn = exports.b0;
          table.set(BigInt(firstSlot), fn);
          funcs[firstSlot] = fn;
          installed = 1;
        } else {
          for (; installed < functionCount; installed++) {
            const exportName = installed < BLOCK_EXPORT_NAMES.length ? BLOCK_EXPORT_NAMES[installed] : `b${installed}`;
            const fn = exports[exportName];
            table.set(BigInt(firstSlot + installed), fn);
            funcs[firstSlot + installed] = fn;
          }
        }
        exports = null;
      } catch (error) {
        const table = this.#table;
        const funcs = this.#funcs;
        for (let index = 0; index < installed; index++) {
          table.set(BigInt(firstSlot + index), null);
          funcs[firstSlot + index] = null;
        }
        this.#leases.delete(lease);
        if (this.#lastLease === lease) {
          this.#lastLease = null;
        }
        throw error;
      }

      if (freeIndex < 0) {
        this.#nextSlot = end;
      } else {
        const range = this.#free[freeIndex];
        range.first += functionCount;
        range.count -= functionCount;
        if (range.count === 0) this.#free.splice(freeIndex, 1);
      }
      this.#bytes += byteLength;
      this.#publishCount++;
      this.#totalPublishMs += Math.max(0, nowMs() - publishStart);
      return lease;
    }
  }

  invoke(lease, ordinal, frame) {
    if (this.#closed) throw new Error("generated code arena is closed");
    if (lease !== this.#lastLease) {
      if (!this.#leases.has(lease)) throw new TypeError("unknown or released generated code lease");
      this.#lastLease = lease;
    }
    if (!Number.isSafeInteger(ordinal) || ordinal < 0 || ordinal >= lease.functionCount)
      throw new RangeError("generated code ordinal is out of range");
    if (typeof frame !== "bigint") throw new TypeError("generated code frame must be i64");
    this.#active++;
    try {
      return this.#funcs[lease.firstSlot + ordinal](frame);
    } catch (error) {
      console.error(
        `[fex-jit-trap] firstSlot=${lease.firstSlot} ord=${ordinal} funcs=${lease.functionCount} frame=0x${frame.toString(16)} err=${error?.message ?? error}`,
      );
      throw error;
    } finally {
      this.#active--;
      if (this.#active === 0 && this.#retired && !this.#closed) {
        this.close();
      }
    }
  }

  release(lease) {
    if (this.#closed) return false;
    if (this.#active !== 0) return false;
    const recordBytes = this.#leases.get(lease);
    if (recordBytes === undefined) return false;
    if (lease === this.#lastLease) {
      this.#lastLease = null;
    }
    const first = lease.firstSlot;
    const count = lease.functionCount;
    const table = this.#table;
    const funcs = this.#funcs;
    if (count === 1) {
      table.set(BigInt(first), null);
      funcs[first] = null;
    } else {
      for (let index = 0; index < count; index++) {
        table.set(BigInt(first + index), null);
        funcs[first + index] = null;
      }
    }
    this.#leases.delete(lease);
    this.#bytes -= recordBytes;
    const free = this.#free;
    let lo = 0;
    let hi = free.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (free[mid].first > first) {
        hi = mid;
      } else {
        lo = mid + 1;
      }
    }
    const index = lo;
    const prev = index > 0 ? free[index - 1] : null;
    const next = index < free.length ? free[index] : null;
    const mergePrev = prev !== null && prev.first + prev.count === first;
    const mergeNext = next !== null && first + count === next.first;
    if (mergePrev && mergeNext) {
      prev.count += count + next.count;
      free.splice(index, 1);
    } else if (mergePrev) {
      prev.count += count;
    } else if (mergeNext) {
      next.first = first;
      next.count += count;
    } else {
      free.splice(index, 0, { first, count });
    }
    const last = free.length > 0 ? free[free.length - 1] : null;
    if (last && last.first + last.count === this.#nextSlot) {
      this.#nextSlot = last.first;
      free.pop();
    }
    this.#releaseCount++;
    return true;
  }

  getStats() {
    const codeCacheStats = this.#codeCache ? this.#codeCache.getStats() : null;
    return {
      liveLeases: this.#leases.size,
      liveBytes: this.#bytes,
      maxBytes: this.#maxBytes,
      nextSlot: this.#nextSlot,
      maxSlots: this.#maxSlots,
      freeRanges: this.#free.length,
      tableLength: this.#tableLength,
      active: this.#active,
      retired: this.#retired,
      closed: this.#closed,
      publishCount: this.#publishCount,
      publishFailures: this.#publishFailures,
      releaseCount: this.#releaseCount,
      totalPublishMs: this.#totalPublishMs,
      avgPublishMs: this.#publishCount > 0 ? this.#totalPublishMs / this.#publishCount : 0,
      totalHashMs: codeCacheStats ? (codeCacheStats.totalHashMs ?? 0) : 0,
      totalInstantiateMs: this.#totalInstantiateMs,
      codeCacheStats,
      gcStats: codeCacheStats ? codeCacheStats.gcStats : (this.#gcNudger ? this.#gcNudger.getStats() : null),
    };
  }

  retire() {
    if (this.#retired || this.#closed) return;
    this.#retired = true;
    if (this.#active === 0) {
      this.close();
    }
  }

  close() {
    if (this.#active !== 0) throw new Error("cannot close generated code arena during invocation");
    if (this.#closed) return;
    this.#retired = true;
    try {
      for (const lease of this.#leases.keys())
        for (let index = 0; index < lease.functionCount; index++)
          this.#table.set(BigInt(lease.firstSlot + index), null);
    } finally {
      this.#leases.clear();
      this.#lastLease = null;
      this.#importObject = null;
      this.#free.length = 0;
      this.#bytes = 0;
      this.#tableLength = 0;
      this.#nextSlot = 1;
      this.#memory = null;
      this.#helpers = null;
      this.#table = null;
      this.#funcs = null;
      this.#codeCache = null;
      this.#gcNudger = null;
      this.#cacheOptsCopy = null;
      this.#pendingFunctionCount = 0;
      this.#closed = true;
    }
  }
}
