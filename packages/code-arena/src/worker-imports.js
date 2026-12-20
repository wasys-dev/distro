// SPDX-License-Identifier: MIT

import { createGeneratedCodeImports } from "./generated-code-imports.js";
import { GuestPreIrCache } from "./guest-pre-ir-cache.js";
import { createPersistentCodeCache } from "./persistent-code-cache.js";

const DEFAULT_NAMESPACE = "wasm_code_arena";
const METHODS = ["create", "destroy", "publish", "release", "invoke"];
const functionType = (parameters, results) => ({ parameters, results });

/** The declarations are used by the kernel's inert, type-checked import probe. */
const functionsForNamespaces = (namespaces) =>
  namespaces.flatMap((module) => [
    { module, name: "create", ...functionType([], [0x7f]) },
    { module, name: "destroy", ...functionType([0x7f], [0x7f]) },
    { module, name: "publish", ...functionType([0x7f, 0x7f, 0x7e, 0x7e, 0x7f], [0x7e]) },
    { module, name: "release", ...functionType([0x7f, 0x7f], [0x7f]) },
    { module, name: "invoke", ...functionType([0x7f, 0x7f, 0x7f, 0x7e], [0x7e]) },
  ]);
export const workerImportFunctions = functionsForNamespaces([DEFAULT_NAMESPACE]);

function providerNamespaces(options) {
  const namespaces = options?.namespaces ?? [DEFAULT_NAMESPACE];
  if (
    !Array.isArray(namespaces) ||
    namespaces.length === 0 ||
    !namespaces.every((name) => typeof name === "string" && name.trim()) ||
    new Set(namespaces).size !== namespaces.length
  )
    throw new TypeError("code-arena Worker import namespaces must be unique non-empty strings");
  return [...namespaces];
}

function now() {
  return typeof performance?.now === "function" ? performance.now() : Date.now();
}

const ignoreMessage = () => {};

function getNodeReceiveMessageOnPort() {
  try {
    const getBuiltin = globalThis.process?.getBuiltinModule;
    if (typeof getBuiltin !== "function") return null;
    const mod = getBuiltin("node:worker_threads");
    return typeof mod?.receiveMessageOnPort === "function" ? mod.receiveMessageOnPort : null;
  } catch {
    return null;
  }
}

const nodeReceiveMessageOnPort = getNodeReceiveMessageOnPort();
const syncHydrateWaitBuf =
  nodeReceiveMessageOnPort && typeof SharedArrayBuffer === "function"
    ? new Int32Array(new SharedArrayBuffer(4))
    : null;

function createCacheHost(options, emit) {
  const hasWorkerHost = emit !== ignoreMessage && typeof MessageChannel === "function";
  const pendingHydrations = new Set();
  let closing = false;
  const compiledHashes = new Set();
  const guestPreIrCache = new GuestPreIrCache();
  let knownGuestPreIrGen = 0;
  let guestPreIrShareQueue = [];
  let guestPreIrShareTimer;
  let moduleShareQueue = [];
  let moduleShareTimer;
  let publishCount = 0;
  let totalPublishMs = 0;
  let rehydratedOnce = false;
  let syncHydrate = null;
  let syncHydrateDrained = false;

  const flushGuestPreIrEntries = () => {
    if (guestPreIrShareTimer !== undefined) {
      clearTimeout(guestPreIrShareTimer);
      guestPreIrShareTimer = undefined;
    }
    if (guestPreIrShareQueue.length === 0) return;
    const entries = guestPreIrShareQueue;
    guestPreIrShareQueue = [];
    try {
      emit({ type: "guest_pre_ir_share", dbName: options.dbName, entries });
    } catch {}
  };

  const recordGuestPreIrEntry = (entry) => {
    try {
      guestPreIrShareQueue.push(entry);
      if (guestPreIrShareQueue.length >= 32) flushGuestPreIrEntries();
      else if (guestPreIrShareTimer === undefined && typeof setTimeout === "function") {
        guestPreIrShareTimer = setTimeout(flushGuestPreIrEntries, 32);
        guestPreIrShareTimer?.unref?.();
      }
    } catch {}
  };

  const flushCompiledModules = () => {
    if (moduleShareTimer !== undefined) {
      clearTimeout(moduleShareTimer);
      moduleShareTimer = undefined;
    }
    if (moduleShareQueue.length === 0) return;
    const modules = moduleShareQueue;
    moduleShareQueue = [];
    try {
      emit({ type: "code_cache_module_share", dbName: options.dbName, modules });
    } catch {}
  };

  const emitStats = (cache) => {
    if (!cache) return;
    try {
      const stats = cache.getStats();
      emit({
        type: "code_cache_stats",
        stats:
          stats && typeof stats === "object"
            ? {
                ...stats,
                totalPublishMs: stats.totalPublishMs ?? totalPublishMs,
                totalHashMs: stats.totalHashMs ?? 0,
                totalInstantiateMs: stats.totalInstantiateMs ?? 0,
                rehydrateAttempts: stats.rehydrateAttempts ?? 0,
                rehydrateHits: stats.rehydrateHits ?? 0,
              }
            : stats,
      });
    } catch {}
  };

  function requestHostSnapshot(rehydrate, knownCount, timeoutMs) {
    if (closing) return Promise.resolve(null);
    return new Promise((resolve) => {
      const channel = new MessageChannel();
      const finish = (data) => {
        if (!pendingHydrations.delete(cancel)) return;
        if (syncHydrate?.finish === finish) syncHydrate = null;
        clearTimeout(timer);
        channel.port1.onmessage = null;
        channel.port1.onmessageerror = null;
        channel.port1.removeEventListener("close", cancel);
        channel.port1.close();
        channel.port2.close();
        resolve(data);
      };
      const cancel = () => finish(null);
      const timer = setTimeout(cancel, timeoutMs);
      pendingHydrations.add(cancel);
      if (!rehydrate && !syncHydrateDrained && nodeReceiveMessageOnPort) {
        syncHydrate = { port: channel.port1, finish };
      }
      channel.port1.onmessage = ({ data }) => finish(data);
      channel.port1.onmessageerror = cancel;
      channel.port1.addEventListener("close", cancel);
      try {
        emit(
          {
            type: "code_cache_hydrate_req",
            dbName: options.dbName,
            supportsPacked: typeof SharedArrayBuffer === "function",
            supportsCompiledModules: true,
            rehydrate,
            knownCount,
            guestPreIrKnownGen: knownGuestPreIrGen,
            port: channel.port2,
          },
          [channel.port2],
        );
      } catch {
        cancel();
      }
    });
  }

  let cache;
  try {
    cache = createPersistentCodeCache({
      ...options,
      onPersist(batch) {
        try {
          const transfer = [];
          const seen = new Set();
          for (const op of batch?.ops ?? []) {
            const buffer = op?.bytes?.buffer;
            if (buffer instanceof ArrayBuffer && !seen.has(buffer)) {
              seen.add(buffer);
              transfer.push(buffer);
            }
          }
          emit({ type: "code_cache_put", batch }, transfer);
        } catch {}
      },
      hydrateFromHost: hasWorkerHost
        ? async (info) => {
            const data = await requestHostSnapshot(
              Boolean(info?.rehydrate),
              Number.isFinite(info?.hydratedEntries) ? info.hydratedEntries : 0,
              30000,
            );
            if (Array.isArray(data?.guestPreIrEntries)) {
              guestPreIrCache.hydrateEntries(data.guestPreIrEntries);
            }
            if (Number.isInteger(data?.guestPreIrGen)) {
              knownGuestPreIrGen = Math.max(knownGuestPreIrGen, data.guestPreIrGen);
            }
            if (data?.sharedBuffer || data?.compiledModules) return data;
            return Array.isArray(data?.rows) ? data.rows : null;
          }
        : null,
      onModuleCompiled(hash, module) {
        try {
          if (!hash || !module || compiledHashes.has(hash)) return;
          if (compiledHashes.size >= 6144) {
            const oldest = compiledHashes.values().next().value;
            if (oldest !== undefined) compiledHashes.delete(oldest);
          }
          compiledHashes.add(hash);
          moduleShareQueue.push([hash, module]);
          if (moduleShareQueue.length >= 64) flushCompiledModules();
          else if (moduleShareTimer === undefined && typeof setTimeout === "function") {
            moduleShareTimer = setTimeout(flushCompiledModules, 32);
            moduleShareTimer?.unref?.();
          }
        } catch {}
      },
    });
  } catch {
    cache = null;
  }

  const maybeRehydrate = () => {
    if (
      rehydratedOnce ||
      !cache ||
      !hasWorkerHost ||
      typeof cache.hydrateIncremental !== "function"
    )
      return;
    const stats = cache.getStats?.();
    const debug = stats?.hydrateDebug;
    if (
      !debug ||
      (debug.sharedBufferBytes > 0 &&
        debug.skipReason !== "all_early_keys" &&
        (debug.rowCount || 0) >= 1024 &&
        (debug.modCount || 0) >= 1024)
    )
      return;
    rehydratedOnce = true;
    const hasPacked =
      debug.sharedBufferBytes > 0 &&
      debug.skipReason !== "all_early_keys" &&
      (debug.rowCount || 0) >= 1024;
    void requestHostSnapshot(true, Number.isFinite(stats?.hydratedEntries) ? stats.hydratedEntries : 0, 35000)
      .then((data) => {
        if (!data || !cache) return;
        if (Array.isArray(data.guestPreIrEntries)) {
          guestPreIrCache.hydrateEntries(data.guestPreIrEntries);
        }
        if (Number.isInteger(data.guestPreIrGen)) {
          knownGuestPreIrGen = Math.max(knownGuestPreIrGen, data.guestPreIrGen);
        }
        cache.hydrateIncremental({
          sharedBuffer: hasPacked ? null : (data.sharedBuffer ?? null),
          count: hasPacked ? undefined : data.count,
          deltaRows: Array.isArray(data.deltaRows) ? data.deltaRows : null,
          compiledModules: data.compiledModules ?? null,
        });
      })
      .catch(() => {});
  };

  const drainSyncHydrate = () => {
    if (syncHydrateDrained) return;
    const pending = syncHydrate;
    if (!pending || !nodeReceiveMessageOnPort || !cache || typeof cache.hydrateIncremental !== "function")
      return;
    syncHydrateDrained = true;
    try {
      let received = nodeReceiveMessageOnPort(pending.port);
      if (!received && syncHydrateWaitBuf && typeof Atomics?.wait === "function") {
        const deadline = now() + 3;
        while (!received && !closing && now() < deadline) {
          Atomics.wait(syncHydrateWaitBuf, 0, 0, 1);
          received = nodeReceiveMessageOnPort(pending.port);
        }
      }
      const data = received?.message;
      if (!data) return;
      if (Array.isArray(data.guestPreIrEntries)) {
        guestPreIrCache.hydrateEntries(data.guestPreIrEntries);
      }
      if (Number.isInteger(data.guestPreIrGen)) {
        knownGuestPreIrGen = Math.max(knownGuestPreIrGen, data.guestPreIrGen);
      }
      const deltaRows = Array.isArray(data.deltaRows)
        ? data.deltaRows
        : Array.isArray(data.rows)
          ? data.rows
          : null;
      cache.hydrateIncremental({
        sharedBuffer: data.sharedBuffer ?? null,
        count: data.count,
        deltaRows,
        compiledModules: data.compiledModules ?? null,
      });
      // Pass null so the awaiting hydrateFromHost promise does not apply the
      // same snapshot a second time asynchronously.
      pending.finish(null);
    } catch {}
  };

  let guestPreIrRetryDone = false;
  const syncRefreshGuestPreIr = () => {
    if (
      guestPreIrRetryDone ||
      guestPreIrCache.size > 0 ||
      !hasWorkerHost ||
      !nodeReceiveMessageOnPort ||
      !syncHydrateWaitBuf
    ) {
      return;
    }
    guestPreIrRetryDone = true;
    try {
      const channel = new MessageChannel();
      emit(
        {
          type: "code_cache_hydrate_req",
          dbName: options.dbName,
          supportsPacked: typeof SharedArrayBuffer === "function",
          supportsCompiledModules: true,
          rehydrate: true,
          knownCount: 0,
          guestPreIrKnownGen: knownGuestPreIrGen,
          port: channel.port2,
        },
        [channel.port2],
      );
      let received = nodeReceiveMessageOnPort(channel.port1);
      if (!received && typeof Atomics?.wait === "function") {
        const deadline = now() + 5;
        while (!received && !closing && now() < deadline) {
          Atomics.wait(syncHydrateWaitBuf, 0, 0, 1);
          received = nodeReceiveMessageOnPort(channel.port1);
        }
      }
      channel.port1.close();
      const data = received?.message;
      if (data && Array.isArray(data.guestPreIrEntries)) {
        guestPreIrCache.hydrateEntries(data.guestPreIrEntries);
      }
      if (data && Number.isInteger(data.guestPreIrGen)) {
        knownGuestPreIrGen = Math.max(knownGuestPreIrGen, data.guestPreIrGen);
      }
    } catch {}
  };

  void cache?.ready?.then(() => {}).catch(() => {});
  return {
    get cache() {
      return cache;
    },
    get guestPreIrCache() {
      return guestPreIrCache;
    },
    onRecordGuest: recordGuestPreIrEntry,
    publish(operation) {
      if (!syncHydrateDrained) drainSyncHydrate();
      if (!guestPreIrRetryDone && guestPreIrCache.size === 0) syncRefreshGuestPreIr();
      const started = now();
      const result = operation();
      totalPublishMs += Math.max(0, now() - started);
      if ((++publishCount & 63) === 0 && cache) {
        if (publishCount >= 128) maybeRehydrate();
        emitStats(cache);
      }
      return result;
    },
    close() {
      closing = true;
      for (const cancel of pendingHydrations) cancel();
      flushCompiledModules();
      flushGuestPreIrEntries();
      compiledHashes.clear();
      guestPreIrCache.clear();
      const current = cache;
      cache = null;
      if (current) {
        current.flushSync?.();
        emitStats(current);
        void current.close().catch(() => {});
      }
    },
  };
}

/** Create the public code-arena ABI as an opt-in kernel Worker provider. */
export function createWorkerImportProvider(options = {}, emit = ignoreMessage) {
  const namespaces = providerNamespaces(options);
  const helperNames = Array.isArray(options?.helperNames) ? [...options.helperNames] : [];
  const codeCacheOptions = {
    dbName: "wasm-code-arena-cache-v1",
    maxEntries: 65536,
    maxTotalBytes: 512 * 1024 * 1024,
    ...(options?.codeCache ?? {}),
  };
  let cacheHost;
  const adapters = new Set();

  return {
    createInstance({ module, memory, address, getMainInstance }) {
      const requested = WebAssembly.Module.imports(module).some((entry) =>
        namespaces.includes(entry.module),
      );
      if (!requested) return {};
      if (address !== "i64") throw new TypeError("code-arena Worker imports require wasm64");
      cacheHost ??= createCacheHost(codeCacheOptions, emit);

      let generated;
      let retired = false;
      const generatedImports = () => {
        if (retired) throw new Error("code-arena Worker imports were retired");
        if (!generated) {
          const main = getMainInstance();
          const helpers = Object.create(null);
          for (const name of helperNames) {
            const helper = main.exports[name];
            if (typeof helper !== "function")
              throw new Error(`missing generated code helper: ${name}`);
            helpers[name] = helper;
          }
          generated = createGeneratedCodeImports({
            memory,
            helpers,
            maxSlots: options?.maxSlots ?? 32768,
            maxBytes: options?.maxBytes ?? 192 * 1024 * 1024,
            maxArenas: options?.maxArenas ?? 4,
            codeCache: cacheHost.cache,
            guestPreIrCache: cacheHost.guestPreIrCache,
            onRecordGuest: cacheHost.onRecordGuest,
          });
        }
        return generated.imports.wasm_code_arena;
      };
      const functions = {
        create: () => generatedImports().create(),
        destroy: (arena) => generatedImports().destroy(arena),
        publish: (arena, generation, bytes, size, count) =>
          cacheHost.publish(() =>
            generatedImports().publish(arena, generation, bytes, size, count),
          ),
        release: (arena, generation) => generatedImports().release(arena, generation),
        invoke: (arena, generation, ordinal, frame) =>
          generatedImports().invoke(arena, generation, ordinal, frame),
      };
      const functionMap = new Map(METHODS.map((name) => [name, functions[name]]));
      const hostFunctions = new Map(namespaces.map((namespace) => [namespace, functionMap]));
      const retire = () => {
        if (retired) return;
        retired = true;
        adapters.delete(retire);
        generated?.retire();
      };
      adapters.add(retire);
      const imports = Object.fromEntries(namespaces.map((namespace) => [namespace, functions]));
      return {
        imports,
        hostFunctions,
        retire,
      };
    },
    close() {
      for (const retire of [...adapters]) retire();
      adapters.clear();
      cacheHost?.close();
    },
  };
}
