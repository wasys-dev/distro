// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";
import {
  ExecFileCache,
  formatExecFileCacheKey,
  resolveExecMemoryMaximum,
} from "../src/exec-cache-key.ts";

const baseMeta = {
  addressWidth: "i64" as const,
  dev: 1n,
  ino: 42n,
  size: 12454829n,
  mtimeSec: 1700000000n,
  mtimeNsec: 123456,
  ctimeSec: 1700000000n,
  ctimeNsec: 123456,
  imageOffset: 0n,
};

test("exec file cache hits on identical metadata and misses on mtime/ctime/size/offset changes", () => {
  const cache = new ExecFileCache<{ id: string }>(256);
  const key = formatExecFileCacheKey(baseMeta);
  assert.equal(cache.get(key), undefined);

  const entry = { id: "fex" };
  cache.set(key, entry);
  assert.equal(cache.get(key), entry);

  assert.equal(cache.get(formatExecFileCacheKey({ ...baseMeta, mtimeNsec: 123457 })), undefined);
  assert.equal(cache.get(formatExecFileCacheKey({ ...baseMeta, mtimeSec: 1700000001n })), undefined);
  assert.equal(cache.get(formatExecFileCacheKey({ ...baseMeta, ctimeNsec: 999 })), undefined);
  assert.equal(cache.get(formatExecFileCacheKey({ ...baseMeta, ctimeSec: 1700000002n })), undefined);
  assert.equal(cache.get(formatExecFileCacheKey({ ...baseMeta, size: 12454830n })), undefined);
  assert.equal(cache.get(formatExecFileCacheKey({ ...baseMeta, imageOffset: 64n })), undefined);
  assert.equal(cache.get(formatExecFileCacheKey({ ...baseMeta, addressWidth: "i32" })), undefined);
});

test("exec file cache enforces bounded LRU eviction", () => {
  const cache = new ExecFileCache<number>(3);
  cache.set("a", 1);
  cache.set("b", 2);
  cache.set("c", 3);
  assert.equal(cache.get("a"), 1); // refresh a
  cache.set("d", 4); // evicts b
  assert.equal(cache.size, 3);
  assert.equal(cache.get("b"), undefined);
  assert.equal(cache.get("a"), 1);
  assert.equal(cache.get("c"), 3);
  assert.equal(cache.get("d"), 4);
});

test("resolveExecMemoryMaximum enforces rlimit_pages identically to compile_end", () => {
  assert.equal(resolveExecMemoryMaximum(16, 1024, 512), 512);
  assert.equal(resolveExecMemoryMaximum(16, 256, 1024), 256);
  assert.equal(resolveExecMemoryMaximum(16, 1024, 15), -12);
  assert.equal(resolveExecMemoryMaximum(16, 1024, 16), 16);
});
