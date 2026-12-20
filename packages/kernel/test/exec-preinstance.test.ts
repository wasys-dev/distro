// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";
import {
  ExecFileCache,
  formatExecFileCacheKey,
  resolveExecMemoryMaximum,
} from "../src/exec-cache-key.ts";
import {
  ActiveUserBindingHolder,
  StandbyPreinstantiatedExec,
  canPreinstantiateImports,
  wasmModuleHasStartSection,
} from "../src/exec-preinstance.ts";

const minimalModule = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
// Minimal module with type ()->(), function [0], start [0]
const startSectionModule = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type section
  0x03, 0x02, 0x01, 0x00, // function section
  0x08, 0x01, 0x00, // start section (id = 8)
  0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code section
]);

test("wasmModuleHasStartSection detects start section and rejects invalid headers conservatively", () => {
  assert.equal(wasmModuleHasStartSection(minimalModule), false);
  assert.equal(wasmModuleHasStartSection(startSectionModule), true);
  assert.equal(wasmModuleHasStartSection(new Uint8Array([0x00, 0x61])), true);
  assert.equal(wasmModuleHasStartSection(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])), true);
  assert.equal(
    wasmModuleHasStartSection(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x05])),
    true,
  );
});

test("standby preinstantiated slot enforces consume-at-most-once, guards, and cleanup", () => {
  const holder = new StandbyPreinstantiatedExec<string>();
  let disposed = 0;

  // Rejects start section
  assert.equal(
    holder.store({
      key: "k1",
      minimumPages: 1,
      maximumPages: 16,
      hasStartSection: true,
      value: "bad-start",
      dispose: () => { disposed++; },
    }),
    false,
  );
  assert.equal(holder.hasSlot, false);
  assert.equal(disposed, 1);

  // Rejects initial memory > 64 MiB
  assert.equal(
    holder.store({
      key: "k2",
      minimumPages: 1025,
      maximumPages: 2048,
      hasStartSection: false,
      value: "too-big",
      dispose: () => { disposed++; },
    }),
    false,
  );
  assert.equal(disposed, 2);

  // Claim-once hit
  assert.equal(
    holder.store({
      key: "fex",
      minimumPages: 192,
      maximumPages: 4096,
      hasStartSection: false,
      value: "inst-1",
      dispose: () => { disposed++; },
    }),
    true,
  );
  assert.equal(holder.hasSlot, true);
  const claimed = holder.claim("fex", 4096);
  assert.equal(claimed?.value, "inst-1");
  assert.equal(holder.hasSlot, false);
  assert.equal(holder.claim("fex", 4096), null);
  assert.equal(disposed, 2);

  // Key mismatch clears & disposes
  holder.store({
    key: "fex",
    minimumPages: 192,
    maximumPages: 4096,
    hasStartSection: false,
    value: "inst-2",
    dispose: () => { disposed++; },
  });
  assert.equal(holder.claim("other", 4096), null);
  assert.equal(holder.hasSlot, false);
  assert.equal(disposed, 3);

  // rlimit / maximum mismatch clears & disposes
  holder.store({
    key: "fex",
    minimumPages: 192,
    maximumPages: 4096,
    hasStartSection: false,
    value: "inst-3",
    dispose: () => { disposed++; },
  });
  assert.equal(holder.claim("fex", 2048), null);
  assert.equal(holder.hasSlot, false);
  assert.equal(disposed, 4);

  // Replacement and explicit clear (abort/stop) dispose cleanly
  holder.store({
    key: "fex",
    minimumPages: 192,
    maximumPages: 4096,
    hasStartSection: false,
    value: "inst-4",
    dispose: () => { disposed++; },
  });
  holder.store({
    key: "fex",
    minimumPages: 192,
    maximumPages: 4096,
    hasStartSection: false,
    value: "inst-5",
    dispose: () => { disposed++; },
  });
  assert.equal(disposed, 5);
  holder.clear();
  assert.equal(holder.hasSlot, false);
  assert.equal(disposed, 6);
});

test("ActiveUserBindingHolder rebinds cleanly and rejects unbound access", () => {
  const holder = new ActiveUserBindingHolder<{ pid: number; syscall: (n: number) => number }>();
  assert.equal(holder.get(), null);
  assert.throws(() => holder.require(), /without active process binding/);

  holder.bind({ pid: 10, syscall: (n) => n + 10 });
  assert.equal(holder.require().pid, 10);
  assert.equal(holder.require().syscall(5), 15);

  holder.bind({ pid: 20, syscall: (n) => n + 20 });
  assert.equal(holder.require().pid, 20);
  assert.equal(holder.require().syscall(5), 25);

  holder.unbind();
  assert.equal(holder.get(), null);
  assert.throws(() => holder.require(), /without active process binding/);
});

test("canPreinstantiateImports allows only rebindable namespaces and expected non-function imports", () => {
  const ok: WebAssembly.ModuleImportDescriptor[] = [
    { module: "env", name: "memory", kind: "memory" },
    { module: "linux", name: "syscall", kind: "function" },
    { module: "linux_user_poll", name: "thread_pointer", kind: "global" },
    { module: "linux_user_poll", name: "checkpoint", kind: "function" },
    { module: "wasm_code_arena", name: "invoke", kind: "function" },
  ];
  assert.equal(canPreinstantiateImports(ok, new Set(["wasm_code_arena"])), true);
  assert.equal(canPreinstantiateImports(ok), false);
  assert.equal(
    canPreinstantiateImports([{ module: "unknown", name: "fn", kind: "function" }]),
    false,
  );
  assert.equal(
    canPreinstantiateImports([{ module: "linux", name: "extra_global", kind: "global" }]),
    false,
  );
  assert.equal(
    canPreinstantiateImports([{ module: "env", name: "table", kind: "table" }]),
    false,
  );
});

test("compile_cache_lookup + standbyExecSlot claim stack cleanly and abort disposes claimed pending slot", () => {
  const fileCache = new ExecFileCache<{ digestKey: string; minimum: number; rawMaximum: number }>(16);
  const standby = new StandbyPreinstantiatedExec<{
    holder: ActiveUserBindingHolder<{ ok: boolean }>;
    retire: () => void;
  }>();
  const fileKey = formatExecFileCacheKey({
    addressWidth: "i64",
    dev: 1n,
    ino: 77n,
    size: 12463535n,
    mtimeSec: 1700000000n,
    mtimeNsec: 1,
    ctimeSec: 1700000000n,
    ctimeNsec: 1,
    imageOffset: 0n,
  });
  const digestKey = "i64:deadbeef";
  fileCache.set(fileKey, { digestKey, minimum: 192, rawMaximum: 262144 });

  let retired = 0;
  const holder = new ActiveUserBindingHolder<{ ok: boolean }>();
  holder.bind({ ok: true });
  standby.store({
    key: digestKey,
    minimumPages: 192,
    maximumPages: 262144,
    hasStartSection: false,
    value: { holder, retire: () => { retired++; } },
    dispose: () => {
      holder.unbind();
      retired++;
    },
  });

  // Simulate compile_cache_lookup hitting fileCache -> claiming standby slot
  const record = fileCache.get(fileKey);
  assert.ok(record);
  const max = resolveExecMemoryMaximum(record.minimum, record.rawMaximum, 262144);
  assert.equal(max, 262144);
  const claimed = standby.claim(record.digestKey, max);
  assert.ok(claimed);
  assert.equal(standby.hasSlot, false);
  assert.equal(retired, 0);

  // Simulate compile_abort() cleaning up the already-claimed pending slot
  const pending = { preinstantiated: claimed.value };
  standby.clear();
  pending.preinstantiated.holder.unbind();
  pending.preinstantiated.retire();
  assert.equal(retired, 1);
  assert.equal(holder.get(), null);
});

test("standbyExecSlot exposes slotKey and disposes smaller helper when replaced by larger module", () => {
  const standby = new StandbyPreinstantiatedExec<string>();
  assert.equal(standby.slotKey, null);

  let smallDisposed = 0;
  let largeDisposed = 0;
  assert.equal(
    standby.store({
      key: "i64:helper-707k",
      minimumPages: 16,
      maximumPages: 256,
      hasStartSection: false,
      value: "helper",
      dispose: () => {
        smallDisposed++;
      },
    }),
    true,
  );
  assert.equal(standby.slotKey, "i64:helper-707k");

  assert.equal(
    standby.store({
      key: "i64:fex-12m",
      minimumPages: 192,
      maximumPages: 262144,
      hasStartSection: false,
      value: "fex",
      dispose: () => {
        largeDisposed++;
      },
    }),
    true,
  );
  assert.equal(smallDisposed, 1);
  assert.equal(largeDisposed, 0);
  assert.equal(standby.slotKey, "i64:fex-12m");

  const claimed = standby.claim("i64:fex-12m", 262144);
  assert.equal(claimed?.value, "fex");
  assert.equal(standby.slotKey, null);
});
