// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";
import { handleCodeCacheHostMessage } from "../src/code-cache-host.js";
import { createGeneratedCodeImports } from "../src/generated-code-imports.js";
import {
  GUEST_PRE_IR_BIND_BYTES,
  GUEST_PRE_IR_OP_BIND,
  GUEST_PRE_IR_OP_PEEK,
  GUEST_PRE_IR_OP_RECORD,
  GUEST_PRE_IR_RECORD_BYTES,
  GuestPreIrCache,
} from "../src/guest-pre-ir-cache.js";

// Valid generated code module importing env.memory (i64, shared, min 0) +
// env.__indirect_function_table (i64, funcref, min 0), exporting b0: (i64)->(i64) = frame + 7.
function makeB0Add7ModuleBytes() {
  const encStr = (s) => [s.length, ...Buffer.from(s, "ascii")];
  const sec = (id, payload) => [id, payload.length, ...payload];
  const types = sec(1, [1, 0x60, 1, 0x7e, 1, 0x7e]); // (i64)->(i64)
  const memImp = [...encStr("env"), ...encStr("memory"), 0x02, 0x07, 0x00, 0x04]; // i64, shared, min=0, max=4
  const tableImp = [...encStr("env"), ...encStr("__indirect_function_table"), 0x01, 0x70, 0x04, 0x00]; // i64 table
  const imports = sec(2, [2, ...memImp, ...tableImp]);
  const funcs = sec(3, [1, 0]);
  const exports = sec(7, [1, ...encStr("b0"), 0x00, 0x00]);
  const code = sec(10, [1, 7, 0, 0x20, 0x00, 0x42, 0x07, 0x7c, 0x0b]);
  return new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...types, ...imports, ...funcs, ...exports, ...code]);
}
const b0Add7ModuleBytes = makeB0Add7ModuleBytes();

test("PEEK (-1), RECORD (-2), BIND (-3) round-trip and mismatch handling", () => {
  const memory = new WebAssembly.Memory({ initial: 2n, maximum: 4n, shared: true, address: "i64" });
  const cache = new GuestPreIrCache(4);
  const shared = [];
  const gci = createGeneratedCodeImports({
    memory,
    helpers: {},
    maxSlots: 16,
    maxBytes: 1024 * 1024,
    guestPreIrCache: cache,
    onRecordGuest: (entry) => shared.push(entry),
  });
  const ops = gci.imports.wasm_code_arena;
  const arena = ops.create();
  assert.ok(arena > 0);

  const mem = new Uint8Array(memory.buffer);
  const dv = new DataView(memory.buffer);
  const recPtr = 64;
  const bindPtr = 128;
  const codePtr = 256;

  // 1. PEEK miss returns 0n
  dv.setBigUint64(recPtr + 0, 0x1111n, true);
  dv.setBigUint64(recPtr + 8, 0x2222n, true);
  dv.setBigUint64(recPtr + 16, 0x401000n, true);
  assert.equal(ops.publish(arena, 0, BigInt(recPtr), BigInt(GUEST_PRE_IR_RECORD_BYTES), GUEST_PRE_IR_OP_PEEK), 0n);

  // 2. Normal publish (count=1) + RECORD (-2)
  mem.set(b0Add7ModuleBytes, codePtr);
  const firstSlot = ops.publish(arena, 1, BigInt(codePtr), BigInt(b0Add7ModuleBytes.byteLength), 1);
  assert.ok(firstSlot > 0n);
  assert.equal(ops.invoke(arena, 1, 0, 100n), 107n);

  dv.setUint32(recPtr + 24, 32, true); // span_len
  dv.setUint32(recPtr + 28, 0, true); // flags
  dv.setBigUint64(recPtr + 32, 0xaaaabbbbccccddddn, true); // code_hash_hi
  dv.setBigUint64(recPtr + 40, 0x1111222233334444n, true); // code_hash_lo
  assert.equal(ops.publish(arena, 1, BigInt(recPtr), BigInt(GUEST_PRE_IR_RECORD_BYTES), GUEST_PRE_IR_OP_RECORD), 1n);
  assert.equal(shared.length, 1);

  // 3. PEEK hit writes span/flags/hash and returns token > 0n
  dv.setUint32(recPtr + 24, 0, true);
  dv.setBigUint64(recPtr + 32, 0n, true);
  dv.setBigUint64(recPtr + 40, 0n, true);
  const tok1 = ops.publish(arena, 0, BigInt(recPtr), BigInt(GUEST_PRE_IR_RECORD_BYTES), GUEST_PRE_IR_OP_PEEK);
  assert.ok(tok1 > 0n);
  assert.equal(dv.getUint32(recPtr + 24, true), 32);
  assert.equal(dv.getUint32(recPtr + 28, true), 0);
  assert.equal(dv.getBigUint64(recPtr + 32, true), 0xaaaabbbbccccddddn);
  assert.equal(dv.getBigUint64(recPtr + 40, true), 0x1111222233334444n);

  // 4. BIND with wrong expected_code_hash_lo returns 0n and consumes token
  dv.setBigUint64(bindPtr + 0, tok1, true);
  dv.setBigUint64(bindPtr + 8, 0xdeadbeefn, true);
  assert.equal(ops.publish(arena, 2, BigInt(bindPtr), BigInt(GUEST_PRE_IR_BIND_BYTES), GUEST_PRE_IR_OP_BIND), 0n);
  // Token consumed -> retry fails even with right hash
  dv.setBigUint64(bindPtr + 8, 0x1111222233334444n, true);
  assert.equal(ops.publish(arena, 2, BigInt(bindPtr), BigInt(GUEST_PRE_IR_BIND_BYTES), GUEST_PRE_IR_OP_BIND), 0n);

  // 5. Fresh PEEK + BIND with matching hash binds and executes b0
  const tok2 = ops.publish(arena, 0, BigInt(recPtr), BigInt(GUEST_PRE_IR_RECORD_BYTES), GUEST_PRE_IR_OP_PEEK);
  assert.ok(tok2 > tok1);
  dv.setBigUint64(bindPtr + 0, tok2, true);
  dv.setBigUint64(bindPtr + 8, 0x1111222233334444n, true);
  const boundSlot = ops.publish(arena, 2, BigInt(bindPtr), BigInt(GUEST_PRE_IR_BIND_BYTES), GUEST_PRE_IR_OP_BIND);
  assert.ok(boundSlot > firstSlot);
  assert.equal(ops.invoke(arena, 2, 0, 200n), 207n);

  gci.close();
});

test("GuestPreIrCache enforces LRU eviction and cross-Worker hydration via code-cache-host", () => {
  const mod = new WebAssembly.Module(b0Add7ModuleBytes);
  const cache = new GuestPreIrCache(2);
  const base = {
    keyHi: 1n,
    keyLo: 2n,
    spanLen: 16,
    flags: 0,
    codeHashHi: 3n,
    codeHashLo: 4n,
    module: mod,
    byteLength: b0Add7ModuleBytes.byteLength,
    functionCount: 1,
  };
  assert.equal(cache.record({ ...base, guestRip: 0x1000n }), true);
  assert.equal(cache.record({ ...base, guestRip: 0x2000n }), true);
  assert.ok(cache.peek(1n, 2n, 0x1000n)); // refresh 0x1000
  assert.equal(cache.record({ ...base, guestRip: 0x3000n }), true); // evicts 0x2000
  assert.equal(cache.size, 2);
  assert.equal(cache.peek(1n, 2n, 0x2000n), null);
  assert.ok(cache.peek(1n, 2n, 0x1000n));
  assert.ok(cache.peek(1n, 2n, 0x3000n));

  // Cross-Worker hydration through code-cache-host.js
  const host = Object.create(null);
  assert.equal(
    handleCodeCacheHostMessage(
      {
        type: "guest_pre_ir_share",
        dbName: "test-pre-ir",
        entries: cache.exportEntries(),
      },
      { host },
    ),
    true,
  );
  let reply = null;
  handleCodeCacheHostMessage(
    {
      type: "code_cache_hydrate_req",
      dbName: "test-pre-ir",
      supportsCompiledModules: true,
      port: { postMessage(m) { reply = m; }, close() {} },
    },
    { host },
  );
  assert.equal(reply?.guestPreIrEntries?.length, 2);
  assert.equal(reply?.guestPreIrGen, 1);

  // Same guestPreIrKnownGen skips re-exporting guestPreIrEntries.
  let replySame = null;
  handleCodeCacheHostMessage(
    {
      type: "code_cache_hydrate_req",
      dbName: "test-pre-ir",
      supportsCompiledModules: true,
      guestPreIrKnownGen: 1,
      port: { postMessage(m) { replySame = m; }, close() {} },
    },
    { host },
  );
  assert.equal(replySame?.guestPreIrGen, 1);
  assert.equal(replySame?.guestPreIrEntries, undefined);

  // Sharing a new entry increments guestPreIrGen and triggers re-delivery.
  handleCodeCacheHostMessage(
    {
      type: "guest_pre_ir_share",
      dbName: "test-pre-ir",
      entry: { ...base, guestRip: 0x4000n },
    },
    { host },
  );
  let replyUpdated = null;
  handleCodeCacheHostMessage(
    {
      type: "code_cache_hydrate_req",
      dbName: "test-pre-ir",
      supportsCompiledModules: true,
      guestPreIrKnownGen: 1,
      port: { postMessage(m) { replyUpdated = m; }, close() {} },
    },
    { host },
  );
  assert.equal(replyUpdated?.guestPreIrGen, 2);
  assert.equal(replyUpdated?.guestPreIrEntries?.length, 3);

  // Span length boundaries matching fex-wasm-jit kGuestPreIRMaxSpan (65536).
  const spanCache = new GuestPreIrCache(4);
  assert.equal(spanCache.record({ ...base, guestRip: 0x5000n, spanLen: 8192 }), true);
  assert.equal(spanCache.record({ ...base, guestRip: 0x6000n, spanLen: 65536 }), true);
  assert.equal(spanCache.record({ ...base, guestRip: 0x7000n, spanLen: 65537 }), false);
  assert.equal(spanCache.size, 2);
});
