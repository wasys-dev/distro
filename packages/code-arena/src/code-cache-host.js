// SPDX-License-Identifier: MIT
import { GuestPreIrCache } from "./guest-pre-ir-cache.js";
function invalidatePackedDeltaRows(packed) {
  if (packed) {
    packed.deltaRowsCache = undefined;
    packed.deltaRowsCacheSize = undefined;
  }
}

function getPackedDeltaRows(packed, mirrorEntry) {
  const deltaHashCount = packed.deltaHashes?.size || 0;
  if (packed.deltaRowsCache !== undefined && packed.deltaRowsCacheSize === deltaHashCount) {
    return packed.deltaRowsCache;
  }
  let rows = null;
  if (deltaHashCount > 0 && mirrorEntry?.rows?.size > 0) {
    rows = [];
    for (const hash of packed.deltaHashes) {
      const row = mirrorEntry.rows.get(hash);
      if (row?.bytes && row.bytes.byteLength > 0) rows.push(row);
    }
    if (rows.length === 0) rows = null;
  }
  packed.deltaRowsCache = rows;
  packed.deltaRowsCacheSize = deltaHashCount;
  return rows;
}

function shouldRebuildPacked(host, packed, mirrorEntry, message, nowMs) {
  if (!packed) return true;
  const mirrorRows = mirrorEntry?.rows?.size || 0;
  const pendingDeltaRows = packed.deltaHashes?.size || 0;
  const rawDirtyThresh = host.__fexCodeCacheHostPackedDirtyThreshold;
  const dirtyThresh = typeof rawDirtyThresh === "number"
    && Number.isFinite(rawDirtyThresh)
    && rawDirtyThresh >= 1
    ? rawDirtyThresh
    : 16384;
  const rawRebuildTtl = host.__fexCodeCacheHostPackedRebuildTtlMs;
  const rebuildTtlMs = typeof rawRebuildTtl === "number"
    && Number.isFinite(rawRebuildTtl)
    && rawRebuildTtl >= 0
    ? rawRebuildTtl
    : 1800000;
  return (
    packed.forceRebuild
    || packed.dirtyOps >= dirtyThresh
    || (packed.dirtyOps >= 512 && packed.count < 2048)
    || (mirrorRows >= 1024 && packed.count < 1024)
    || (packed.dirtyOps > 0 && mirrorRows >= 256 && mirrorRows > packed.count * 2 && packed.count < 4096)
    || (packed.dirtyOps > 0 && (mirrorEntry?.totalBytes || 0) >= 60 * 1024 * 1024)
    || (message.rehydrate === true && packed.dirtyOps >= 1024 && mirrorRows >= 1024 && (packed.count < 4096 || packed.dirtyOps >= 4096))
    || (message.rehydrate !== true && packed.count >= 2048 && pendingDeltaRows >= 2048 && mirrorRows >= 1024)
    || (packed.dirtyOps > 0 && (nowMs - packed.builtAtMs) >= rebuildTtlMs)
  );
}

function tryGrowPackedBuffer(buffer, byteLength) {
  try {
    buffer.grow(byteLength);
    return true;
  } catch {
    return false;
  }
}

function ensureHostCacheCleanup(host) {
  if (host.__fexCloseHostCodeCache) return;
  host.__fexCloseHostCodeCache = () => {
    host.__fexCodeCacheHostPrecompileGen = (host.__fexCodeCacheHostPrecompileGen || 0) + 1;
    host.__fexCodeCacheHostSeen?.clear();
    if (host.__fexCodeCacheHostMirror) {
      for (const mEntry of host.__fexCodeCacheHostMirror.values()) {
        mEntry?.rows?.clear();
        if (mEntry) mEntry.totalBytes = 0;
      }
      host.__fexCodeCacheHostMirror.clear();
    }
    if (host.__fexCodeCacheHostPacked) {
      for (const pEntry of host.__fexCodeCacheHostPacked.values()) {
        if (pEntry) {
          pEntry.sharedBuffer = null;
          invalidatePackedDeltaRows(pEntry);
          pEntry.deltaHashes?.clear();
          pEntry.deletedHashes?.clear();
          pEntry.packedHashes?.clear();
        }
      }
      host.__fexCodeCacheHostPacked.clear();
    }
    if (host.__fexCodeCacheHostCompiledModules) {
      for (const modMap of host.__fexCodeCacheHostCompiledModules.values()) {
        if (modMap) modMap.__cachedEntries = null;
        modMap?.__hits?.clear();
        modMap?.clear();
      }
      host.__fexCodeCacheHostCompiledModules.clear();
    }
    host.__fexCodeCacheHostHydratePromises?.clear();
    const hTimers = host.__fexCodeCacheHostHydrateTimers;
    if (hTimers) {
      for (const t of hTimers.values()) {
        clearTimeout(t);
      }
      hTimers.clear();
    }
    const dbs = host.__fexCodeCacheHostDbs;
    if (!dbs)
      return;
    for (const entry of dbs.values()) {
      try {
        entry.db?.close?.();
      }
      catch { }
    }
    dbs.clear();
    if (typeof ArrayBuffer === "function" && typeof ArrayBuffer.prototype.transfer === "function") {
      try {
        new ArrayBuffer(64 * 1024 * 1024).transfer(0);
      }
      catch { }
    }
  };
}

function sendHydrationReply(host, message, dbName, payload) {
  const modules = message.supportsCompiledModules === true
    ? host.__fexCodeCacheHostCompiledModules?.get(dbName)
    : null;
  const guestPreIr = host.__fexGuestPreIrCache?.get(dbName);
  const hostPreIrGen = host.__fexGuestPreIrGen?.get(dbName) ?? 0;
  const knownPreIrGen = Number.isInteger(message.guestPreIrKnownGen) ? message.guestPreIrKnownGen : -1;
  const guestPreIrEntries =
    guestPreIr?.size && hostPreIrGen !== knownPreIrGen ? guestPreIr.exportEntries() : null;
  const enriched =
    guestPreIrEntries || hostPreIrGen > 0
      ? {
          ...payload,
          ...(guestPreIrEntries ? { guestPreIrEntries } : {}),
          guestPreIrGen: hostPreIrGen,
        }
      : payload;
  if (modules?.size) {
    const compiledModules = modules.__cachedEntries ??= Array.from(modules.entries());
    const stats = host.__fexCodeCacheHostHydrateStats;
    try {
      message.port.postMessage({ ...enriched, compiledModules });
      if (stats) stats.compiledModuleShares = (stats.compiledModuleShares || 0) + 1;
      return;
    } catch {
      if (stats) stats.compiledModuleFallbacks = (stats.compiledModuleFallbacks || 0) + 1;
    }
  }
  message.port.postMessage(enriched);
}

export function handleCodeCacheHostMessage(message, context = {}) {
  const host = context.host ?? globalThis;
  const getIndexedDB = () => {
    try {
      return context.indexedDB ?? host.indexedDB;
    } catch {
      return undefined;
    }
  };
  if (!message || typeof message.type !== "string") return false;
  switch (message.type) {
    case "code_cache_put": {
        const indexedDB = getIndexedDB();
        const batch = message.batch;
        if (batch && host.__fexCodeCacheHostCompiledModules?.size) {
            const dbName = batch.dbName || "wasys-code-cache";
            const modules = host.__fexCodeCacheHostCompiledModules.get(dbName);
            if (batch.clear && modules) {
                modules.__cachedEntries = null;
                modules.__hits?.clear();
                modules.clear();
                host.__fexCodeCacheHostCompiledModules.delete(dbName);
                host.__fexGuestPreIrCache?.delete(dbName);
                host.__fexGuestPreIrGen?.delete(dbName);
            } else if (modules && Array.isArray(batch.ops)) {
                for (const op of batch.ops) {
                    if (op?.op === "delete" && modules.delete(op.hash)) {
                        modules.__hits?.delete(op.hash);
                        modules.__cachedEntries = null;
                    }
                }
            }
        }
        if (batch) {
            const hasIndexedDB = typeof indexedDB?.open === "function";
            if (!host.__fexCodeCacheHostSeen) {
                host.__fexCodeCacheHostSeen = new Set();
            }
            if (!host.__fexCodeCacheHostDbs) {
                host.__fexCodeCacheHostDbs = new Map();
            }
            if (!host.__fexCodeCacheHostMirror) {
                host.__fexCodeCacheHostMirror = new Map();
            }
            ensureHostCacheCleanup(host);
            const dbName = batch.dbName || "wasys-code-cache";
            const seen = host.__fexCodeCacheHostSeen;
            const mirrorMap = host.__fexCodeCacheHostMirror;
            let mirror = mirrorMap.get(dbName);
            if (!mirror) {
                mirror = { rows: new Map(), totalBytes: 0 };
                mirrorMap.set(dbName, mirror);
            }
            if (batch.clear) {
                seen.clear();
                mirror.rows.clear();
                mirror.totalBytes = 0;
            }
            const rawOps = Array.isArray(batch.ops) ? batch.ops : [];
            const filtered = [];
            const newlySeen = [];
            for (let i = 0; i < rawOps.length; i++) {
                const op = rawOps[i];
                if (!op || !op.hash)
                    continue;
                if (op.op === "delete") {
                    seen.delete(op.hash);
                    const prevMirror = mirror.rows.get(op.hash);
                    if (prevMirror) {
                        mirror.totalBytes = Math.max(0, mirror.totalBytes - (prevMirror.bytes?.byteLength || 0));
                        mirror.rows.delete(op.hash);
                    }
                    filtered.push(op);
                }
                else {
                    const alreadySeen = seen.has(op.hash);
                    if (alreadySeen && mirror.rows.has(op.hash)) {
                        const existingMirror = mirror.rows.get(op.hash);
                        mirror.rows.delete(op.hash);
                        mirror.rows.set(op.hash, existingMirror);
                    }
                    else if (op.bytes && op.bytes.byteLength > 0) {
                        const prevMirror = mirror.rows.get(op.hash);
                        if (prevMirror) {
                            mirror.totalBytes = Math.max(0, mirror.totalBytes - (prevMirror.bytes?.byteLength || 0));
                            mirror.rows.delete(op.hash);
                        }
                        mirror.rows.set(op.hash, { hash: op.hash, abiKey: op.abiKey || "", bytes: op.bytes });
                        mirror.totalBytes += op.bytes.byteLength;
                        while (mirror.rows.size > 16384 || (mirror.totalBytes > 64 * 1024 * 1024 && mirror.rows.size > 0)) {
                            const oldestKey = mirror.rows.keys().next().value;
                            const oldestRow = mirror.rows.get(oldestKey);
                            mirror.rows.delete(oldestKey);
                            if (oldestRow)
                                mirror.totalBytes = Math.max(0, mirror.totalBytes - (oldestRow.bytes?.byteLength || 0));
                        }
                    }
                    if (!alreadySeen) {
                        if (seen.size < 65536) {
                            seen.add(op.hash);
                            newlySeen.push(op.hash);
                        }
                        filtered.push(op);
                    }
                }
            }
            if (rawOps.length > 0) {
                invalidatePackedDeltaRows(host.__fexCodeCacheHostPacked?.get(dbName));
            }
            const rollbackSeen = (hashes) => {
                for (let i = 0; i < hashes.length; i++)
                    seen.delete(hashes[i]);
            };
            if (hasIndexedDB && (batch.clear || filtered.length > 0)) {
                if (batch.clear) {
                    const clearPacked = host.__fexCodeCacheHostPacked?.get(dbName);
                    if (clearPacked) {
                        clearPacked.sharedBuffer = null;
                        invalidatePackedDeltaRows(clearPacked);
                        clearPacked.deltaHashes?.clear();
                        clearPacked.deletedHashes?.clear();
                        clearPacked.packedHashes?.clear();
                    }
                    host.__fexCodeCacheHostPacked?.delete(dbName);
                    host.__fexCodeCacheHostHydratePromises?.delete(dbName);
                    const clearTimer = host.__fexCodeCacheHostHydrateTimers?.get(dbName);
                    if (clearTimer !== undefined) {
                        clearTimeout(clearTimer);
                        host.__fexCodeCacheHostHydrateTimers.delete(dbName);
                    }
                }
                else {
                    const packedEntry = host.__fexCodeCacheHostPacked?.get(dbName);
                    if (packedEntry) {
                        for (let i = 0; i < filtered.length; i++) {
                            const fop = filtered[i];
                            if (fop.op === "delete") {
                                if (fop.hash)
                                    packedEntry.deletedHashes?.add(fop.hash);
                                if ((packedEntry.deletedHashes?.size || 0) >= 8192)
                                    packedEntry.forceRebuild = true;
                            }
                            else if (fop.hash) {
                                packedEntry.deltaHashes.add(fop.hash);
                            }
                        }
                        packedEntry.dirtyOps += filtered.length;
                    }
                }
                const dbs = host.__fexCodeCacheHostDbs;
                let hostEntry = dbs.get(dbName);
                if (!hostEntry) {
                    const entry = { db: null, promise: null };
                    entry.promise = new Promise((resolve) => {
                        try {
                            const req = indexedDB.open(dbName, 1);
                            req.onupgradeneeded = () => {
                                const db = req.result;
                                if (!db.objectStoreNames.contains("modules")) {
                                    db.createObjectStore("modules", { keyPath: "hash" });
                                }
                            };
                            req.onsuccess = () => {
                                const db = req.result;
                                entry.db = db;
                                db.onclose = () => {
                                    if (dbs.get(dbName) === entry)
                                        dbs.delete(dbName);
                                };
                                db.onversionchange = () => {
                                    try {
                                        db.close?.();
                                    }
                                    catch { }
                                    if (dbs.get(dbName) === entry)
                                        dbs.delete(dbName);
                                };
                                resolve(db);
                            };
                            req.onerror = () => {
                                if (dbs.get(dbName) === entry)
                                    dbs.delete(dbName);
                                resolve(null);
                            };
                            req.onblocked = () => {
                                if (dbs.get(dbName) === entry)
                                    dbs.delete(dbName);
                                resolve(null);
                            };
                        }
                        catch {
                            if (dbs.get(dbName) === entry)
                                dbs.delete(dbName);
                            resolve(null);
                        }
                    });
                    dbs.set(dbName, entry);
                    hostEntry = entry;
                }
                const submitHostBatch = (db) => {
                    if (!db) {
                        rollbackSeen(newlySeen);
                        filtered.length = 0;
                        return;
                    }
                    const MAX_HOST_BATCH = 64;
                    const chunks = filtered.length === 0 ? 1 : Math.ceil(filtered.length / MAX_HOST_BATCH);
                    for (let c = 0; c < chunks; c++) {
                        const start = c * MAX_HOST_BATCH;
                        const end = Math.min(filtered.length, start + MAX_HOST_BATCH);
                        const chunkHashes = [];
                        for (let i = start; i < end; i++) {
                            if (filtered[i].op !== "delete")
                                chunkHashes.push(filtered[i].hash);
                        }
                        try {
                            const tx = db.transaction("modules", "readwrite");
                            tx.onerror = () => rollbackSeen(chunkHashes);
                            tx.onabort = () => rollbackSeen(chunkHashes);
                            const store = tx.objectStore("modules");
                            if (c === 0 && batch.clear)
                                store.clear();
                            for (let i = start; i < end; i++) {
                                const op = filtered[i];
                                filtered[i] = null;
                                if (op.op === "delete")
                                    store.delete(op.hash);
                                else {
                                    store.put({ hash: op.hash, abiKey: op.abiKey || "", bytes: op.bytes });
                                    op.bytes = null;
                                }
                            }
                            if (typeof tx.commit === "function")
                                tx.commit();
                        }
                        catch {
                            rollbackSeen(chunkHashes);
                            if (dbs.get(dbName) === hostEntry)
                                dbs.delete(dbName);
                        }
                    }
                    filtered.length = 0;
                };
                batch.ops = null;
                if (hostEntry.db)
                    submitHostBatch(hostEntry.db);
                else
                    void hostEntry.promise.then(submitHostBatch);
            }
        }
        break;
    }
    case "code_cache_hydrate_req": {
        const port = message.port;
        if (port && typeof port.postMessage === "function") {
            const indexedDB = getIndexedDB();
            const dbName = message.dbName || "wasys-code-cache";
            const respond = (rows, mirrorEntry) => {
                try {
                    if (typeof indexedDB?.open === "function" && message.supportsPacked === true && typeof SharedArrayBuffer === "function") {
                        if (!host.__fexCodeCacheHostPacked) {
                            host.__fexCodeCacheHostPacked = new Map();
                        }
                        let packed = host.__fexCodeCacheHostPacked.get(dbName);
                        const hasRows = Array.isArray(rows) && rows.length > 0;
                        if (hasRows || packed?.sharedBuffer) {
                            const nowMs = Date.now();
                            const needRebuild = shouldRebuildPacked(host, packed, mirrorEntry, message, nowMs);
                            let didRebuild = false;
                            if (needRebuild && (hasRows || (packed?.sharedBuffer && mirrorEntry && mirrorEntry.rows.size > 0))) {
                                const packHostCacheRows = (rowList) => {
                                    const enc = typeof TextEncoder === "function" ? new TextEncoder() : null;
                                    const isAscii = (s) => {
                                        for (let j = 0; j < s.length; j++) {
                                            if (s.charCodeAt(j) >= 0x80) return false;
                                        }
                                        return true;
                                    };
                                    const n = rowList.length;
                                    const validHashes = new Array(n);
                                    const validAbis = new Array(n);
                                    const validBytes = new Array(n);
                                    const packedHashes = new Map();
                                    let totalBytes = 16;
                                    let validCount = 0;
                                    for (let i = 0; i < n; i++) {
                                        const r = rowList[i];
                                        const rb = r?.bytes instanceof Uint8Array ? r.bytes : r?.bytes instanceof ArrayBuffer ? new Uint8Array(r.bytes) : null;
                                        if (!r?.hash || !rb)
                                            continue;
                                        const hs = typeof r.hash === "string" ? r.hash : String(r.hash);
                                        const hb = isAscii(hs) ? hs : (enc ? enc.encode(hs) : hs);
                                        const hLen = typeof hb === "string" ? hb.length : hb.byteLength;
                                        const as = r.abiKey ? (typeof r.abiKey === "string" ? r.abiKey : String(r.abiKey)) : "";
                                        packedHashes.set(hs, as);
                                        const ab = as ? (isAscii(as) ? as : (enc ? enc.encode(as) : as)) : "";
                                        const abLen = typeof ab === "string" ? ab.length : ab.byteLength;
                                        const recBytes = (12 + hLen + abLen + rb.byteLength + 3) & ~3;
                                        validHashes[validCount] = hb;
                                        validAbis[validCount] = ab;
                                        validBytes[validCount] = rb;
                                        validCount += 1;
                                        totalBytes += recBytes;
                                    }
                                    const rawMaxBytes = host.__fexCodeCacheHostPackedMaxBytes;
                                    const maxByteLength = typeof rawMaxBytes === "number" && Number.isFinite(rawMaxBytes) && rawMaxBytes >= totalBytes
                                        ? Math.floor(rawMaxBytes)
                                        : Math.max(totalBytes, 512 * 1024 * 1024);
                                    let sab;
                                    if (maxByteLength > totalBytes) {
                                        try {
                                            sab = new SharedArrayBuffer(totalBytes, { maxByteLength });
                                        }
                                        catch {
                                            sab = new SharedArrayBuffer(totalBytes);
                                        }
                                    }
                                    else {
                                        sab = new SharedArrayBuffer(totalBytes);
                                    }
                                    const u8 = new Uint8Array(sab);
                                    const dv = new DataView(sab);
                                    dv.setUint32(0, 0x46455843, true);
                                    dv.setUint32(4, 1, true);
                                    dv.setUint32(8, validCount, true);
                                    dv.setUint32(12, 0, true);
                                    let off = 16;
                                    for (let i = 0; i < validCount; i++) {
                                        const hb = validHashes[i];
                                        const ab = validAbis[i];
                                        const rb = validBytes[i];
                                        validHashes[i] = null;
                                        validAbis[i] = null;
                                        validBytes[i] = null;
                                        const hLen = typeof hb === "string" ? hb.length : hb.byteLength;
                                        const abLen = typeof ab === "string" ? ab.length : ab.byteLength;
                                        dv.setUint32(off, hLen, true);
                                        dv.setUint32(off + 4, abLen, true);
                                        dv.setUint32(off + 8, rb.byteLength, true);
                                        off += 12;
                                        if (typeof hb === "string") {
                                            for (let j = 0; j < hLen; j++) u8[off + j] = hb.charCodeAt(j) & 0x7f;
                                        }
                                        else {
                                            u8.set(hb, off);
                                        }
                                        off += hLen;
                                        if (abLen > 0) {
                                            if (typeof ab === "string") {
                                                for (let j = 0; j < abLen; j++) u8[off + j] = ab.charCodeAt(j) & 0x7f;
                                            }
                                            else {
                                                u8.set(ab, off);
                                            }
                                            off += abLen;
                                        }
                                        u8.set(rb, off);
                                        off += rb.byteLength;
                                        off = (off + 3) & ~3;
                                    }
                                    validHashes.length = 0;
                                    validAbis.length = 0;
                                    validBytes.length = 0;
                                    const packedEntry = {
                                        sharedBuffer: sab,
                                        maxByteLength: sab.maxByteLength ?? totalBytes,
                                        count: validCount,
                                        writeOffset: totalBytes,
                                        packedHashes,
                                        builtAtMs: nowMs,
                                        dirtyOps: 0,
                                        forceRebuild: false,
                                        deltaHashes: new Set(),
                                        deltaRowsCache: undefined,
                                        deltaRowsCacheSize: undefined,
                                        deletedHashes: new Set(),
                                    };
                                    return packedEntry;
                                };
                                let appendedInPlace = false;
                                if (
                                    !hasRows
                                    && !packed?.forceRebuild
                                    && packed?.sharedBuffer?.growable === true
                                    && typeof packed.sharedBuffer.grow === "function"
                                    && (!packed.deletedHashes || packed.deletedHashes.size === 0)
                                    && mirrorEntry
                                    && mirrorEntry.rows.size > 0
                                    && packed.packedHashes
                                    && Number.isSafeInteger(packed.writeOffset)
                                ) {
                                    const enc = typeof TextEncoder === "function" ? new TextEncoder() : null;
                                    const isAscii = (s) => {
                                        for (let j = 0; j < s.length; j++) {
                                            if (s.charCodeAt(j) >= 0x80) return false;
                                        }
                                        return true;
                                    };
                                    let canAppend = true;
                                    let appendBytes = 0;
                                    const appendRows = [];
                                    for (const [mh, mr] of mirrorEntry.rows) {
                                        const rb = mr?.bytes instanceof Uint8Array ? mr.bytes : mr?.bytes instanceof ArrayBuffer ? new Uint8Array(mr.bytes) : null;
                                        if (!mh || !rb || rb.byteLength === 0)
                                            continue;
                                        const hs = typeof mh === "string" ? mh : String(mh);
                                        const as = mr.abiKey ? (typeof mr.abiKey === "string" ? mr.abiKey : String(mr.abiKey)) : "";
                                        if (packed.packedHashes.has(hs)) {
                                            if (packed.packedHashes.get(hs) === as) {
                                                continue;
                                            }
                                            canAppend = false;
                                            break;
                                        }
                                        const hb = isAscii(hs) ? hs : (enc ? enc.encode(hs) : hs);
                                        const hLen = typeof hb === "string" ? hb.length : hb.byteLength;
                                        const ab = as ? (isAscii(as) ? as : (enc ? enc.encode(as) : as)) : "";
                                        const abLen = typeof ab === "string" ? ab.length : ab.byteLength;
                                        const recBytes = (12 + hLen + abLen + rb.byteLength + 3) & ~3;
                                        appendRows.push({ hs, as, hb, hLen, ab, abLen, rb });
                                        appendBytes += recBytes;
                                    }
                                    if (canAppend && appendRows.length === 0) {
                                        packed.builtAtMs = nowMs;
                                        packed.dirtyOps = 0;
                                        packed.forceRebuild = false;
                                        packed.deltaHashes?.clear();
                                        invalidatePackedDeltaRows(packed);
                                        mirrorEntry.rows.clear();
                                        mirrorEntry.totalBytes = 0;
                                        hStats.lastRowCount = packed.count;
                                        didRebuild = true;
                                        appendedInPlace = true;
                                    }
                                    else if (canAppend && appendRows.length > 0 && packed.writeOffset + appendBytes <= packed.maxByteLength) {
                                        const pSab = packed.sharedBuffer;
                                        const newTotalBytes = packed.writeOffset + appendBytes;
                                        if (tryGrowPackedBuffer(pSab, newTotalBytes)) {
                                            const pU8 = new Uint8Array(pSab);
                                            const pDv = new DataView(pSab);
                                            let off = packed.writeOffset;
                                            for (let i = 0; i < appendRows.length; i++) {
                                                const item = appendRows[i];
                                                pDv.setUint32(off, item.hLen, true);
                                                pDv.setUint32(off + 4, item.abLen, true);
                                                pDv.setUint32(off + 8, item.rb.byteLength, true);
                                                off += 12;
                                                if (typeof item.hb === "string") {
                                                    for (let j = 0; j < item.hLen; j++) pU8[off + j] = item.hb.charCodeAt(j) & 0x7f;
                                                }
                                                else {
                                                    pU8.set(item.hb, off);
                                                }
                                                off += item.hLen;
                                                if (item.abLen > 0) {
                                                    if (typeof item.ab === "string") {
                                                        for (let j = 0; j < item.abLen; j++) pU8[off + j] = item.ab.charCodeAt(j) & 0x7f;
                                                    }
                                                    else {
                                                        pU8.set(item.ab, off);
                                                    }
                                                    off += item.abLen;
                                                }
                                                pU8.set(item.rb, off);
                                                off += item.rb.byteLength;
                                                off = (off + 3) & ~3;
                                                packed.packedHashes.set(item.hs, item.as);
                                            }
                                            const newCount = packed.count + appendRows.length;
                                            pDv.setUint32(8, newCount, true);
                                            packed.count = newCount;
                                            packed.writeOffset = off;
                                            packed.builtAtMs = nowMs;
                                            packed.dirtyOps = 0;
                                            packed.forceRebuild = false;
                                            packed.deltaHashes?.clear();
                                            invalidatePackedDeltaRows(packed);
                                            mirrorEntry.rows.clear();
                                            mirrorEntry.totalBytes = 0;
                                            hStats.packedAppends = (hStats.packedAppends || 0) + 1;
                                            hStats.lastRowCount = packed.count;
                                            didRebuild = true;
                                            appendedInPlace = true;
                                        }
                                    }
                                }
                                if (!appendedInPlace) {
                                let rowsToPack = rows;
                                let mergedMap = null;
                                if (!hasRows && packed?.sharedBuffer && mirrorEntry && mirrorEntry.rows.size > 0) {
                                    mergedMap = new Map();
                                    const pSab = packed.sharedBuffer;
                                    const pU8 = new Uint8Array(pSab);
                                    const pDv = new DataView(pSab);
                                    if (pU8.byteLength >= 16 && pDv.getUint32(0, true) === 0x46455843 && pDv.getUint32(4, true) === 1) {
                                        const pCount = Math.min(packed.count >>> 0, pDv.getUint32(8, true));
                                        const pDec = typeof TextDecoder === "function" ? new TextDecoder() : null;
                                        const decStr = (s, l) => {
                                            if (l === 0) return "";
                                            let out = "";
                                            for (let j = 0; j < l; j++) {
                                                const c = pU8[s + j];
                                                if (c >= 0x80 && pDec) return pDec.decode(pU8.slice(s, s + l));
                                                out += String.fromCharCode(c);
                                            }
                                            return out;
                                        };
                                        let pOff = 16;
                                        for (let pi = 0; pi < pCount && pOff + 12 <= pU8.byteLength; pi++) {
                                            const hl = pDv.getUint32(pOff, true);
                                            const al = pDv.getUint32(pOff + 4, true);
                                            const bl = pDv.getUint32(pOff + 8, true);
                                            pOff += 12;
                                            if (pOff + hl + al + bl > pU8.byteLength) break;
                                            const ph = decStr(pOff, hl);
                                            pOff += hl;
                                            const pa = decStr(pOff, al);
                                            pOff += al;
                                            const pb = pU8.subarray(pOff, pOff + bl);
                                            pOff = (pOff + bl + 3) & ~3;
                                            if (ph && (!packed.deletedHashes || !packed.deletedHashes.has(ph))) {
                                                mergedMap.set(ph, { hash: ph, abiKey: pa, bytes: pb });
                                            }
                                        }
                                    }
                                    for (const [mh, mr] of mirrorEntry.rows) {
                                        if (mr && mr.bytes && mr.bytes.byteLength > 0) {
                                            mergedMap.set(mh, mr);
                                        }
                                    }
                                    rowsToPack = Array.from(mergedMap.values());
                                }
                                const prevPacked = packed;
                                packed = packHostCacheRows(rowsToPack);
                                rowsToPack = null;
                                if (mergedMap) {
                                    mergedMap.clear();
                                    mergedMap = null;
                                }
                                host.__fexCodeCacheHostPacked.set(dbName, packed);
                                if (prevPacked && prevPacked !== packed) {
                                    prevPacked.sharedBuffer = null;
                                    invalidatePackedDeltaRows(prevPacked);
                                    prevPacked.deltaHashes?.clear();
                                    prevPacked.deletedHashes?.clear();
                                    prevPacked.packedHashes?.clear();
                                }
                                hStats.packedRebuilds = (hStats.packedRebuilds || 0) + 1;
                                hStats.lastRowCount = packed.count;
                                didRebuild = true;
                                if (mirrorEntry && mirrorEntry.rows.size > 0) {
                                    mirrorEntry.rows.clear();
                                    mirrorEntry.totalBytes = 0;
                                }
                                }
                                const curHp = host.__fexCodeCacheHostHydratePromises?.get(dbName);
                                if (curHp && !curHp.__fexPackedBacked) {
                                    const compactSentinel = Promise.resolve([]);
                                    compactSentinel.__fexPackedBacked = true;
                                    compactSentinel.__fexPackedOwnerId = curHp.__fexHydrateId;
                                    host.__fexCodeCacheHostHydratePromises.set(dbName, compactSentinel);
                                }
                                const payload = { sharedBuffer: packed.sharedBuffer, count: packed.count };
                                sendHydrationReply(host, message, dbName, payload);
                            }
                            if (!didRebuild) {
                                const deltaRows = getPackedDeltaRows(packed, mirrorEntry);
                                const payload = deltaRows ? { sharedBuffer: packed.sharedBuffer, count: packed.count, deltaRows } : { sharedBuffer: packed.sharedBuffer, count: packed.count };
                                sendHydrationReply(host, message, dbName, payload);
                            }
                        }
                        else {
                            sendHydrationReply(host, message, dbName, { rows });
                        }
                    }
                    else {
                        sendHydrationReply(host, message, dbName, { rows });
                    }
                }
                catch { }
                finally {
                    try {
                        port.close?.();
                    }
                    catch { }
                }
            };
            if (typeof indexedDB?.open !== "function") {
                const mirrorEntry = host.__fexCodeCacheHostMirror?.get(dbName);
                const hasCompiledMods = (host.__fexCodeCacheHostCompiledModules?.get(dbName)?.size ?? 0) > 0;
                const hasGuestPreIr = (host.__fexGuestPreIrCache?.get(dbName)?.size ?? 0) > 0;
                if (mirrorEntry?.rows?.size || hasCompiledMods || hasGuestPreIr) {
                    const rows = mirrorEntry?.rows?.size ? Array.from(mirrorEntry.rows.values()) : [];
                    try {
                        sendHydrationReply(host, message, dbName, { rows });
                    }
                    catch { }
                    finally {
                        try {
                            port.close?.();
                        }
                        catch { }
                    }
                } else {
                    respond(null);
                }
                break;
            }
            if (!host.__fexCodeCacheHostDbs) {
                host.__fexCodeCacheHostDbs = new Map();
            }
            if (!host.__fexCodeCacheHostHydratePromises) {
                host.__fexCodeCacheHostHydratePromises = new Map();
            }
            if (!host.__fexCodeCacheHostHydrateTimers) {
                host.__fexCodeCacheHostHydrateTimers = new Map();
            }
            if (!host.__fexCodeCacheHostHydrateStats) {
                host.__fexCodeCacheHostHydrateStats = {
                    requests: 0,
                    idbReads: 0,
                    sharedHits: 0,
                    errors: 0,
                    ttlEvictions: 0,
                    lastRowCount: 0,
                    lastHydrateMs: 0,
                    packedRebuilds: 0,
                    packedAppends: 0,
                };
            }
            if (!host.__fexCodeCacheHostMirror) {
                host.__fexCodeCacheHostMirror = new Map();
            }
            const hStats = host.__fexCodeCacheHostHydrateStats;
            hStats.requests += 1;
            ensureHostCacheCleanup(host);
            const hydratePromises = host.__fexCodeCacheHostHydratePromises;
            let hydratePromise = hydratePromises.get(dbName);
            if (hydratePromise && message.supportsPacked === true && typeof SharedArrayBuffer === "function") {
                const fastPacked = host.__fexCodeCacheHostPacked?.get(dbName);
                if (fastPacked) {
                    const nowMs = Date.now();
                    const mirrorEntry = host.__fexCodeCacheHostMirror?.get(dbName);
                    const needRebuild = shouldRebuildPacked(host, fastPacked, mirrorEntry, message, nowMs);
                    if (!needRebuild) {
                        hStats.sharedHits += 1;
                        const deltaRows = getPackedDeltaRows(fastPacked, mirrorEntry);
                        const payload = deltaRows ? { sharedBuffer: fastPacked.sharedBuffer, count: fastPacked.count, deltaRows } : { sharedBuffer: fastPacked.sharedBuffer, count: fastPacked.count };
                        try {
                            sendHydrationReply(host, message, dbName, payload);
                        } catch {
                            // The requesting Worker may have already exited.
                        } finally {
                            port.close?.();
                        }
                        break;
                    }
                }
            }
            if (hydratePromise) {
                hStats.sharedHits += 1;
            } else {
                const tHydrateStart = typeof performance?.now === "function" ? performance.now() : Date.now();
                hStats.idbReads += 1;
                const dbs = host.__fexCodeCacheHostDbs;
                let hostEntry = dbs.get(dbName);
                if (!hostEntry) {
                    const entry = { db: null, promise: null };
                    entry.promise = new Promise((resolve) => {
                        try {
                            const req = indexedDB.open(dbName, 1);
                            req.onupgradeneeded = () => {
                                const db = req.result;
                                if (!db.objectStoreNames.contains("modules")) {
                                    db.createObjectStore("modules", { keyPath: "hash" });
                                }
                            };
                            req.onsuccess = () => {
                                const db = req.result;
                                entry.db = db;
                                db.onclose = () => {
                                    if (dbs.get(dbName) === entry)
                                        dbs.delete(dbName);
                                };
                                db.onversionchange = () => {
                                    try {
                                        db.close?.();
                                    }
                                    catch { }
                                    if (dbs.get(dbName) === entry)
                                        dbs.delete(dbName);
                                };
                                resolve(db);
                            };
                            req.onerror = () => {
                                if (dbs.get(dbName) === entry)
                                    dbs.delete(dbName);
                                resolve(null);
                            };
                            req.onblocked = () => {
                                if (dbs.get(dbName) === entry)
                                    dbs.delete(dbName);
                                resolve(null);
                            };
                        }
                        catch {
                            if (dbs.get(dbName) === entry)
                                dbs.delete(dbName);
                            resolve(null);
                        }
                    });
                    dbs.set(dbName, entry);
                    hostEntry = entry;
                }
                hydratePromise = (hostEntry.db ? Promise.resolve(hostEntry.db) : hostEntry.promise).then((db) => {
                    if (!db) {
                        hStats.errors += 1;
                        if (hydratePromises.get(dbName) === hydratePromise)
                            hydratePromises.delete(dbName);
                        return null;
                    }
                    return new Promise((resolve) => {
                        try {
                            const tx = db.transaction("modules", "readonly");
                            const store = tx.objectStore("modules");
                            const req = store.getAll();
                            req.onsuccess = () => {
                                const res = Array.isArray(req.result) ? req.result : [];
                                hStats.lastRowCount = res.length;
                                hStats.lastHydrateMs = Math.max(0, (typeof performance?.now === "function" ? performance.now() : Date.now()) - tHydrateStart);
                                resolve(res);
                            };
                            req.onerror = () => {
                                hStats.errors += 1;
                                if (hydratePromises.get(dbName) === hydratePromise)
                                    hydratePromises.delete(dbName);
                                resolve(null);
                            };
                            tx.onerror = () => {
                                hStats.errors += 1;
                                if (hydratePromises.get(dbName) === hydratePromise)
                                    hydratePromises.delete(dbName);
                                resolve(null);
                            };
                            tx.onabort = () => {
                                hStats.errors += 1;
                                if (hydratePromises.get(dbName) === hydratePromise)
                                    hydratePromises.delete(dbName);
                                resolve(null);
                            };
                        }
                        catch {
                            hStats.errors += 1;
                            if (hydratePromises.get(dbName) === hydratePromise)
                                hydratePromises.delete(dbName);
                            resolve(null);
                        }
                    });
                });
                hydratePromise.__fexHydrateId = (host.__fexCodeCacheHostHydrateSeq = (host.__fexCodeCacheHostHydrateSeq || 0) + 1);
                hydratePromises.set(dbName, hydratePromise);
                void hydratePromise.then((rows) => {
                    if (!rows || hydratePromises.get(dbName) !== hydratePromise)
                        return;
                    const hTimers = host.__fexCodeCacheHostHydrateTimers;
                    const prevTimer = hTimers?.get(dbName);
                    if (prevTimer !== undefined)
                        clearTimeout(prevTimer);
                    const rawTtl = host.__fexCodeCacheHostHydrateTtlMs;
                    const ttlMs = typeof rawTtl === "number" && Number.isFinite(rawTtl) && rawTtl >= 0 ? rawTtl : 1800000;
                    const timer = setTimeout(() => {
                        if (hTimers?.get(dbName) === timer)
                            hTimers.delete(dbName);
                        const curHp = hydratePromises.get(dbName);
                        if (curHp === hydratePromise || (hydratePromise.__fexHydrateId && curHp?.__fexPackedOwnerId === hydratePromise.__fexHydrateId)) {
                            hydratePromises.delete(dbName);
                            hStats.ttlEvictions += 1;
                        }
                    }, ttlMs);
                    timer?.unref?.();
                    hTimers?.set(dbName, timer);
                    if (!hydratePromise.__fexPrecompileStarted && typeof WebAssembly?.compile === "function" && rows.length > 0) {
                        hydratePromise.__fexPrecompileStarted = true;
                        const existingModMap = host.__fexCodeCacheHostCompiledModules?.get(dbName);
                        const rawMaxPre = host.__fexCodeCacheHostPrecompileMax;
                        const maxPre = typeof rawMaxPre === "number" && Number.isFinite(rawMaxPre) && rawMaxPre >= 0 ? Math.floor(rawMaxPre) : 2048;
                        const gen = host.__fexCodeCacheHostPrecompileGen || 0;
                        if (maxPre > 0 && !(existingModMap && existingModMap.size >= 1024)) {
                            const ranked = [];
                            for (let idx = 0; idx < rows.length; idx++) {
                                const r = rows[idx];
                                if (!r || !r.hash || !r.bytes)
                                    continue;
                                const len = r.bytes.byteLength || 0;
                                if (len < 8)
                                    continue;
                                const hitScore = Number.isFinite(r.hits) ? r.hits : (Number.isFinite(r.hitCount) ? r.hitCount : 0);
                                if (hitScore <= 0 && len > 16384)
                                    continue;
                                ranked.push({ r, hits: hitScore > 0 ? hitScore : 0, len, idx });
                            }
                            rows = null;
                            ranked.sort((a, b) => {
                                if (b.hits !== a.hits) return b.hits - a.hits;
                                if (a.len !== b.len) return a.len - b.len;
                                const ah = String(a.r.hash || "");
                                const bh = String(b.r.hash || "");
                                if (ah !== bh) return ah < bh ? -1 : 1;
                                return b.idx - a.idx;
                            });
                            if (ranked.length > maxPre)
                                ranked.length = maxPre;
                            const tPrecompileStart = typeof performance?.now === "function" ? performance.now() : Date.now();
                            void (async () => {
                                if (!host.__fexCodeCacheHostCompiledModules) {
                                    host.__fexCodeCacheHostCompiledModules = new Map();
                                }
                                let modMap = host.__fexCodeCacheHostCompiledModules.get(dbName);
                                if (!modMap) {
                                    modMap = new Map();
                                    host.__fexCodeCacheHostCompiledModules.set(dbName, modMap);
                                }
                                const rawMaxMods = host.__fexCodeCacheHostMaxCompiledModules;
                                const maxMods = typeof rawMaxMods === "number" && Number.isFinite(rawMaxMods) && rawMaxMods >= 1 ? Math.floor(rawMaxMods) : 32768;
                                for (let i = 0; i < ranked.length; i += 2) {
                                    if ((host.__fexCodeCacheHostPrecompileGen || 0) !== gen || modMap.size >= maxMods) {
                                        ranked.length = 0;
                                        return;
                                    }
                                    const batchPromises = [];
                                    let addedInBatch = false;
                                    for (let j = i; j < i + 2 && j < ranked.length; j++) {
                                        const rowItem = ranked[j];
                                        const r = rowItem?.r;
                                        const hitScore = rowItem?.hits || 0;
                                        ranked[j] = null;
                                        if (!r || !r.hash || !r.bytes)
                                            continue;
                                        const key = r.abiKey ? `${r.abiKey}:${r.hash}` : r.hash;
                                        if (modMap.has(key))
                                            continue;
                                        let src = r.bytes;
                                        if (ArrayBuffer.isView(src)) {
                                            src = (typeof SharedArrayBuffer === "function" && src.buffer instanceof SharedArrayBuffer)
                                                ? src.slice()
                                                : new Uint8Array(src.buffer, src.byteOffset, src.byteLength);
                                        }
                                        else if (!(src instanceof ArrayBuffer)) {
                                            continue;
                                        }
                                        if (src.byteLength === 0)
                                            continue;
                                        const compilePromise = WebAssembly.compile(src).then((mod) => {
                                            if ((host.__fexCodeCacheHostPrecompileGen || 0) !== gen)
                                                return;
                                            if (!modMap.has(key) && modMap.size < maxMods) {
                                                modMap.set(key, mod);
                                                addedInBatch = true;
                                                if (!modMap.__hits)
                                                    modMap.__hits = new Map();
                                                modMap.__hits.set(key, Math.max(modMap.__hits.get(key) || 0, hitScore, 2));
                                                hStats.precompiledModules = (hStats.precompiledModules || 0) + 1;
                                            }
                                        }).catch(() => { });
                                        src = null;
                                        batchPromises.push(compilePromise);
                                    }
                                    if (batchPromises.length > 0) {
                                        await Promise.all(batchPromises);
                                        if (addedInBatch)
                                            modMap.__cachedEntries = null;
                                        if (i + 2 < ranked.length && typeof setTimeout === "function") {
                                            await new Promise((r) => setTimeout(r, 0));
                                        }
                                    }
                                }
                                ranked.length = 0;
                                if ((host.__fexCodeCacheHostPrecompileGen || 0) === gen) {
                                    hStats.precompileMs = Math.max(0, (typeof performance?.now === "function" ? performance.now() : Date.now()) - tPrecompileStart);
                                }
                            })();
                        }
                    }
                });
            }
            void hydratePromise.then((baseRows) => {
                const mirrorEntry = host.__fexCodeCacheHostMirror?.get(dbName);
                let effectiveBase = baseRows;
                if ((!Array.isArray(effectiveBase) || effectiveBase.length === 0) && hydratePromise.__fexPackedBacked) {
                    const curPacked = host.__fexCodeCacheHostPacked?.get(dbName);
                    let skipUnpackForAppend = false;
                    if (
                        !curPacked?.forceRebuild
                        && curPacked?.sharedBuffer?.growable === true
                        && typeof curPacked.sharedBuffer.grow === "function"
                        && (!curPacked.deletedHashes || curPacked.deletedHashes.size === 0)
                        && mirrorEntry
                        && mirrorEntry.rows.size > 0
                        && curPacked.packedHashes
                        && Number.isSafeInteger(curPacked.writeOffset)
                    ) {
                        let appendEst = 0;
                        let noOverwrite = true;
                        for (const [mh, mr] of mirrorEntry.rows) {
                            const rbLen = mr?.bytes?.byteLength || 0;
                            if (!mh || rbLen === 0) continue;
                            const hs = typeof mh === "string" ? mh : String(mh);
                            const as = mr.abiKey ? (typeof mr.abiKey === "string" ? mr.abiKey : String(mr.abiKey)) : "";
                            if (curPacked.packedHashes.has(hs)) {
                                if (curPacked.packedHashes.get(hs) === as) {
                                    continue;
                                }
                                noOverwrite = false;
                                break;
                            }
                            const asLen = as ? as.length * 3 : 0;
                            appendEst += (12 + hs.length * 3 + asLen + rbLen + 3) & ~3;
                        }
                        if (noOverwrite && curPacked.writeOffset + appendEst <= curPacked.maxByteLength) {
                            skipUnpackForAppend = true;
                        }
                    }
                    if (skipUnpackForAppend) {
                        respond([], mirrorEntry);
                        effectiveBase = null;
                        baseRows = null;
                        return;
                    }
                    if (curPacked?.sharedBuffer && curPacked.count > 0) {
                        const sab = curPacked.sharedBuffer;
                        const u8 = new Uint8Array(sab);
                        const dv = new DataView(sab);
                        if (u8.byteLength >= 16 && dv.getUint32(0, true) === 0x46455843 && dv.getUint32(4, true) === 1) {
                            const rowCount = Math.min(curPacked.count >>> 0, dv.getUint32(8, true));
                            const dec = typeof TextDecoder === "function" ? new TextDecoder() : null;
                            const decAscii = (start, len) => {
                                if (len === 0) return "";
                                let s = "";
                                for (let k = 0; k < len; k++) {
                                    const c = u8[start + k];
                                    if (c >= 0x80 && dec) return dec.decode(u8.slice(start, start + len));
                                    s += String.fromCharCode(c);
                                }
                                return s;
                            };
                            const unpacked = [];
                            let off = 16;
                            for (let k = 0; k < rowCount && off + 12 <= u8.byteLength; k++) {
                                const hLen = dv.getUint32(off, true);
                                const aLen = dv.getUint32(off + 4, true);
                                const bLen = dv.getUint32(off + 8, true);
                                off += 12;
                                if (off + hLen + aLen + bLen > u8.byteLength) break;
                                const hash = decAscii(off, hLen);
                                off += hLen;
                                const abiKey = aLen > 0 ? decAscii(off, aLen) : "";
                                off += aLen;
                                const bytes = u8.subarray(off, off + bLen);
                                off = (off + bLen + 3) & ~3;
                                if (hash && !curPacked.deletedHashes?.has(hash)) {
                                    unpacked.push({ hash, abiKey, bytes });
                                }
                            }
                            effectiveBase = unpacked;
                        }
                    }
                }
                if (!mirrorEntry || mirrorEntry.rows.size === 0) {
                    respond(effectiveBase, mirrorEntry);
                    effectiveBase = null;
                    baseRows = null;
                    return;
                }
                if (!Array.isArray(effectiveBase) || effectiveBase.length === 0) {
                    const mRows = Array.from(mirrorEntry.rows.values());
                    hStats.lastRowCount = mRows.length;
                    respond(mRows, mirrorEntry);
                    effectiveBase = null;
                    baseRows = null;
                    return;
                }
                const merged = [];
                const seenMerge = new Set();
                for (const mr of mirrorEntry.rows.values()) {
                    if (mr?.hash && !seenMerge.has(mr.hash)) {
                        seenMerge.add(mr.hash);
                        merged.push(mr);
                    }
                }
                for (let i = effectiveBase.length - 1; i >= 0 && merged.length < 65536; i--) {
                    const br = effectiveBase[i];
                    if (br?.hash && !seenMerge.has(br.hash)) {
                        seenMerge.add(br.hash);
                        merged.push(br);
                    }
                }
                merged.reverse();
                hStats.lastRowCount = merged.length;
                respond(merged, mirrorEntry);
                merged.length = 0;
                seenMerge.clear();
                effectiveBase = null;
                baseRows = null;
            });
        }
        break;
    }
    case "code_cache_module_share": {
        ensureHostCacheCleanup(host);
        const dbName = typeof message.dbName === "string" && message.dbName ? message.dbName : "wasys-code-cache";
        if (!host.__fexCodeCacheHostCompiledModules) {
            host.__fexCodeCacheHostCompiledModules = new Map();
        }
        let modMap = host.__fexCodeCacheHostCompiledModules.get(dbName);
        if (!modMap) {
            modMap = new Map();
            host.__fexCodeCacheHostCompiledModules.set(dbName, modMap);
        }
        if (!modMap.__hits)
            modMap.__hits = new Map();
        const modHits = modMap.__hits;
        const rawMaxMods = host.__fexCodeCacheHostMaxCompiledModules;
        const maxMods = typeof rawMaxMods === "number" && Number.isFinite(rawMaxMods) && rawMaxMods >= 1 ? Math.floor(rawMaxMods) : 32768;
        const recordMod = (hash, mod) => {
            if (!hash || !(mod instanceof WebAssembly.Module))
                return;
            modHits.set(hash, (modHits.get(hash) || 0) + 1);
            if (modMap.has(hash)) {
                modMap.delete(hash);
            }
            else if (modMap.size >= maxMods) {
                let victim;
                let victimHits = Infinity;
                let probed = 0;
                for (const k of modMap.keys()) {
                    const h = modHits.get(k) || 0;
                    if (h < victimHits) {
                        victim = k;
                        victimHits = h;
                        if (h <= 1)
                            break;
                    }
                    if (++probed >= 16)
                        break;
                }
                if (victim !== undefined) {
                    modMap.delete(victim);
                    modHits.delete(victim);
                }
            }
            modMap.set(hash, mod);
            modMap.__cachedEntries = null;
        };
        if (Array.isArray(message.modules)) {
            for (let i = 0; i < message.modules.length; i++) {
                const pair = message.modules[i];
                if (Array.isArray(pair) && pair.length >= 2)
                    recordMod(pair[0], pair[1]);
            }
        }
        else {
            recordMod(message.hash, message.module);
        }
        break;
    }
    case "guest_pre_ir_share": {
        ensureHostCacheCleanup(host);
        const dbName = typeof message.dbName === "string" && message.dbName ? message.dbName : "wasys-code-cache";
        if (!host.__fexGuestPreIrCache) {
            host.__fexGuestPreIrCache = new Map();
        }
        if (!host.__fexGuestPreIrGen) {
            host.__fexGuestPreIrGen = new Map();
        }
        let preIr = host.__fexGuestPreIrCache.get(dbName);
        if (!preIr) {
            preIr = new GuestPreIrCache();
            host.__fexGuestPreIrCache.set(dbName, preIr);
        }
        let changed = 0;
        if (Array.isArray(message.entries)) {
            changed = preIr.hydrateEntries(message.entries);
        }
        else if (message.entry) {
            changed = preIr.record(message.entry) ? 1 : 0;
        }
        if (changed > 0) {
            host.__fexGuestPreIrGen.set(dbName, (host.__fexGuestPreIrGen.get(dbName) ?? 0) + 1);
        }
        break;
    }
    case "code_cache_stats": {
        const sink = host.__fexCodeCacheSink ?? host.__fexDisplaySink;
        sink?.(message, context.round);
        break;
    }
    default: return false;
  }
  return true;
}
