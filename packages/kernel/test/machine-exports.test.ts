import assert from "node:assert/strict";
import { test } from "node:test";
import type { Machine } from "../src/index.ts";

test("Machine type exposes optional exports, sharedMemory, and irqAddr for Profiler", () => {
  const mem = new WebAssembly.Memory({ initial: 1 });
  const exportsObj: WebAssembly.Exports = {
    kw_prof: new WebAssembly.Global({ value: "i32", mutable: false }, 64),
  };
  const m: Machine = {
    memory: mem,
    bootConsole: new ReadableStream<Uint8Array>(),
    closed: Promise.resolve(),
    exports: exportsObj,
    sharedMemory: false,
    irqAddr: undefined,
    close() {},
    [Symbol.dispose]() {},
    async [Symbol.asyncDispose]() {},
  };
  assert.equal(m.exports, exportsObj);
  assert.equal(m.sharedMemory, false);
  assert.equal(m.irqAddr, undefined);
});
