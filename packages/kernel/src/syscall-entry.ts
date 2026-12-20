// SPDX-License-Identifier: MIT
import { HALT_KERNEL } from "./kernel-halt.ts";
import type { Instance } from "./wasm.ts";

type Syscall = Instance["exports"]["syscall"];
let module64: WebAssembly.Module | undefined;
const directModules64 = new Map<number, WebAssembly.Module | null>();

const leb = (n: number): number[] => (n < 128 ? [n] : [(n & 0x7f) | 0x80, ...leb(n >>> 7)]);

const i64Const = (n: number | bigint): number[] => {
  const bytes: number[] = [];
  let v = BigInt(n);
  for (;;) {
    const byte = Number(v & 0x7fn);
    v >>= 7n;
    const done = (v === 0n && (byte & 0x40) === 0) || (v === -1n && (byte & 0x40) !== 0);
    bytes.push(done ? byte : byte | 0x80);
    if (done) return bytes;
  }
};

// Both sides of a wasm64 syscall already speak (i64 x 7) -> i64. Pass just
// the syscall number to the JS entry guard. The arguments and return value
// stay in private globals of this particular import, never in user memory.
function compile_entry() {
  const header = [0, 97, 115, 109, 1, 0, 0, 0];
  const section = (id: number, bytes: number[]) => {
    if (bytes.length >= 128) throw new Error("syscall section needs a longer size encoding");
    return [id, bytes.length, ...bytes];
  };
  const name = (s: string) => [s.length, ...new TextEncoder().encode(s)];
  const registers = [0, 1, 2, 3, 4, 5, 6];
  const signature = [0x60, 7, ...registers.map(() => 0x7e), 1, 0x7e];
  const imports = ["kernel", "slow", "guard"].flatMap((key, i) => [
    ...name("e"),
    ...name(key),
    0,
    i === 2 ? 1 : 0,
  ]);
  const busy = [0x7f, 1, 0x41, 0, 0x0b]; // global 0: mutable i32
  const words = Array.from({ length: 8 }, () => [0x7e, 1, 0x42, 0, 0x0b]).flat();
  const exports = [...name("busy"), 3, 0, ...name("invoke"), 0, 3, ...name("call"), 0, 4];

  const invoke = [
    0,
    ...registers.flatMap((i) => [0x23, i + 1]), // global.get arguments
    0x10,
    0,
    0x24,
    8,
    0x0b, // call kernel, global.set result
  ];
  // The existing JS adapter owns clone (220), clone3 (435), unusual
  // numbers and nested calls. Never let a nested entry overwrite the live
  // registers, including re-entry during the pre- and post-call checkpoints.
  const slow = [
    0x23,
    0, // busy
    0x20,
    0,
    0x42,
    0xdc,
    1,
    0x51,
    0x72, // || nr == 220
    0x20,
    0,
    0x42,
    0xb3,
    3,
    0x51,
    0x72, // || nr == 435
    0x20,
    0,
    0x42,
    0xff,
    0xff,
    0xff,
    0xff,
    7,
    0x56,
    0x72, // || nr > INT_MAX (unsigned)
    0x04,
    0x40,
    ...registers.flatMap((i) => [0x20, i]),
    0x10,
    1,
    0x0f,
    0x0b, // return slow(all original words)
  ];
  const call = [
    0,
    ...slow,
    0x41,
    1,
    0x24,
    0, // busy = 1
    ...registers.flatMap((i) => [0x20, i, 0x24, i + 1]),
    0x20,
    0,
    0xa7,
    0x10,
    2, // guard(i32.wrap_i64(nr))
    0x41,
    0,
    0x24,
    0,
    0x23,
    8,
    0x0b, // busy = 0, return result
  ];
  return new WebAssembly.Module(
    new Uint8Array([
      ...header,
      ...section(1, [3, ...signature, 0x60, 1, 0x7f, 0, 0x60, 0, 0]),
      ...section(2, [3, ...imports]),
      ...section(3, [2, 2, 0]),
      ...section(6, [9, ...busy, ...words]),
      ...section(7, [3, ...exports]),
      ...section(10, [2, invoke.length, ...invoke, call.length, ...call]),
    ]),
  );
}

export function bind_syscall64(
  kernel: Syscall,
  slow: Syscall,
  enter: (nr: number, invoke: () => void) => void,
  protect?: (invoke: () => void) => () => void,
): Syscall {
  const guard = (nr: number) => {
    try {
      enter(nr, invoke);
    } catch (error) {
      // A signal jump or engine trap bypasses the normal Wasm epilogue.
      // Clear only our private state and propagate the original exception.
      busy.value = 0;
      throw error;
    }
  };
  const bridge = new WebAssembly.Instance((module64 ??= compile_entry()), {
    e: { kernel, slow, guard },
  });
  const busy = bridge.exports.busy as WebAssembly.Global;
  const raw = bridge.exports.invoke as () => void;
  const invoke = protect ? protect(raw) : raw;
  return bridge.exports.call as Syscall;
}

export type DirectSyscall64Options = {
  kernel: Syscall;
  kernelFast0?: (nr: bigint) => bigint;
  kernelTryLeaf0?: (nr: bigint) => bigint;
  kernelFast3?: (nr: bigint, arg0: bigint, arg1: bigint, arg2: bigint) => bigint;
  vdsoClockMonoNs?: () => bigint;
  userMemory?: WebAssembly.Memory;
  slow: Syscall;
  stack: WebAssembly.Global;
  restore: (phase: number) => number;
  depth: WebAssembly.Global;
  stage: WebAssembly.Global;
  saved: WebAssembly.Global;
  joined: WebAssembly.Global;
  refreshGettid: boolean;
};

function compile_direct_entry(narrow: boolean, vdso: boolean, tryLeaf0: boolean): WebAssembly.Module {
  const header = [0, 97, 115, 109, 1, 0, 0, 0];
  const section = (id: number, bytes: number[]) => [id, ...leb(bytes.length), ...bytes];
  const name = (s: string) => [s.length, ...new TextEncoder().encode(s)];
  const registers = [0, 1, 2, 3, 4, 5, 6];
  const sig7 = [0x60, 7, ...registers.map(() => 0x7e), 1, 0x7e];
  const sig0 = [0x60, 0, 0];
  const sigFast0 = [0x60, 1, 0x7e, 1, 0x7e];
  const sigFast3 = [0x60, 4, 0x7e, 0x7e, 0x7e, 0x7e, 1, 0x7e];
  const sigVdso = [0x60, 0, 1, 0x7e];

  const funcImport = (key: string, typeIdx: number) => [...name("e"), ...name(key), 0, typeIdx];
  const globalImport = (key: string, valType: number, mut: number) => [
    ...name("e"),
    ...name(key),
    3,
    valType,
    mut,
  ];
  const memImport = [...name("e"), ...name("user"), 2, 7, 0, ...leb(262144)];
  let nextFuncIdx = 3;
  const kernelFast0Idx = narrow ? nextFuncIdx++ : -1;
  const kernelFast3Idx = narrow ? nextFuncIdx++ : -1;
  const vdsoIdx = vdso ? nextFuncIdx++ : -1;
  const tryLeaf0Idx = tryLeaf0 ? nextFuncIdx++ : -1;
  const imports = [
    ...funcImport("kernel", 0),
    ...funcImport("slow", 0),
    ...funcImport("on_unwind", 1),
    ...(narrow ? [...funcImport("kernel_fast0", 2), ...funcImport("kernel_fast3", 3)] : []),
    ...(vdso ? [...funcImport("vdso_mono_ns", 4), ...memImport] : []),
    ...(tryLeaf0 ? [...funcImport("kernel_try_leaf0", 2)] : []),
    ...globalImport("stack", 0x7e, 1),
    ...globalImport("depth", 0x7f, 1),
    ...globalImport("stage", 0x7f, 1),
    ...globalImport("saved", 0x7e, 1),
    ...globalImport("joined", 0x7f, 1),
    ...globalImport("refresh_gettid", 0x7f, 0),
  ];

  const rethrowIndex = nextFuncIdx;
  const exnGlobal = [0x69, 1, 0xd0, 0x69, 0x0b]; // (mut exnref) = ref.null exn
  const exports = [...name("rethrow"), 0, rethrowIndex, ...name("call"), 0, rethrowIndex + 1];

  const rethrowCode = [
    1,
    1,
    0x69, // 1 local exnref
    0x23,
    6, // global.get $exn
    0x21,
    0, // local.set 0
    0xd0,
    0x69, // ref.null exn
    0x24,
    6, // global.set $exn
    0x20,
    0, // local.get 0
    0x0a, // throw_ref
    0x0b,
  ];

  const nrEq = (n: number) => [0x20, 0, 0x42, ...i64Const(n), 0x51];
  const slowReturn = [
    ...registers.flatMap((i) => [0x20, i]),
    0x10,
    1, // call $slow
    0x0f, // return
  ];
  const slowGuardPrefix = [
    0x23,
    1, // global.get $depth
    0x23,
    2,
    0x72, // | global.get $stage
    0x23,
    4,
    0x72, // | global.get $joined
    0x04,
    0x40, // if
    ...slowReturn,
    0x0b, // end
  ];
  const leaf0Fast = tryLeaf0
    ? [
        ...nrEq(173),
        ...nrEq(172),
        0x72,
        ...nrEq(178),
        0x23,
        5, // global.get $refresh_gettid
        0x45, // i32.eqz
        0x71, // &
        0x72, // |
        0x04,
        0x40, // if getppid / getpid / gettid(!refresh_gettid)
        0x20,
        0,
        0x10,
        tryLeaf0Idx, // call $kernel_try_leaf0
        0x22,
        7, // local.tee 7
        0x42,
        0,
        0x59, // >= 0 (signed)
        0x04,
        0x40, // if
        0x20,
        7,
        0x0f, // return
        0x0b, // end
        0x0b, // end
      ]
    : [];
  const slowGuard = [
    ...slowGuardPrefix,
    ...leaf0Fast,
    0x20,
    0,
    0x42,
    ...i64Const(178),
    0x5a, // nr >= 178 (unsigned)
    0x04,
    0x40, // if
    0x20,
    0,
    0x42,
    0xff,
    0xff,
    0xff,
    0xff,
    7,
    0x56, // nr > INT_MAX (unsigned)
    ...nrEq(220),
    0x72, // | nr == clone
    ...nrEq(435),
    0x72, // | nr == clone3
    ...nrEq(221),
    0x72, // | nr == execve
    ...nrEq(281),
    0x72, // | nr == execveat
    ...nrEq(244),
    0x72, // | nr == set_thread_area
    ...nrEq(178),
    0x23,
    5,
    0x71,
    0x72, // | (nr == gettid & refresh_gettid)
    0x04,
    0x40, // if
    ...slowReturn,
    0x0b, // end
    0x0b, // end
  ];

  const vdsoClock = vdso
    ? [
        ...nrEq(113),
        0x20,
        1,
        0x42,
        1,
        0x51, // arg0 == CLOCK_MONOTONIC (1)
        0x20,
        1,
        0x42,
        6,
        0x51, // arg0 == CLOCK_MONOTONIC_COARSE (6)
        0x72, // ||
        0x71,
        0x20,
        2,
        0x42,
        0,
        0x52, // arg1 != 0
        0x71,
        0x04,
        0x40, // if
        0x3f,
        0x00, // memory.size 0
        0x42,
        16,
        0x86, // << 16
        0x22,
        9, // local.tee 9 (memBytes)
        0x42,
        16,
        0x5a, // >= 16 (unsigned)
        0x04,
        0x40, // if
        0x20,
        2, // tp
        0x20,
        9, // memBytes
        0x42,
        16,
        0x7d, // memBytes - 16
        0x58, // <= (unsigned)
        0x04,
        0x40, // if
        0x10,
        vdsoIdx, // call $vdso_mono_ns
        0x22,
        8, // local.tee 8 (ns)
        0x42,
        0,
        0x59, // >= 0 (signed)
        0x04,
        0x40, // if
        0x20,
        2,
        0x20,
        8,
        0x42,
        ...i64Const(1_000_000_000n),
        0x80, // i64.div_u
        0x22,
        10, // local.tee 10 (sec)
        0x37,
        0x00,
        0x00, // i64.store align=0 offset=0
        0x20,
        2,
        0x20,
        8,
        0x20,
        10,
        0x42,
        ...i64Const(1_000_000_000n),
        0x7e, // i64.mul
        0x7d, // i64.sub
        0x37,
        0x00,
        0x08, // i64.store align=0 offset=8
        0x41,
        0,
        0x24,
        2, // stage = 0
        0x42,
        0,
        0x0f, // return 0
        0x0b,
        0x0b,
        0x0b,
        0x0b,
      ]
    : [];

  const dispatchKernel = narrow
    ? [
        0x20,
        0,
        0x42,
        ...i64Const(-172),
        0x7c,
        0x42,
        5,
        0x58, // (nr - 172) <=u 5 (getpid/getppid/getuid/geteuid/getgid/getegid)
        0x04,
        0x7e, // if (result i64) getpid..getegid
        0x20,
        0,
        0x10,
        kernelFast0Idx, // call $kernel_fast0
        0x05,
        0x20,
        0,
        0x42,
        ...i64Const(-63),
        0x7c,
        0x42,
        1,
        0x58, // (nr - 63) <=u 1
        0x04,
        0x7e, // if (result i64) read / write
        0x20,
        0,
        0x20,
        1,
        0x20,
        2,
        0x20,
        3,
        0x10,
        kernelFast3Idx, // call $kernel_fast3
        0x05,
        ...vdsoClock,
        ...(tryLeaf0
          ? nrEq(178)
          : [...nrEq(178)]),
        0x04,
        0x7e, // if (result i64) gettid
        0x20,
        0,
        0x10,
        kernelFast0Idx, // call $kernel_fast0
        0x05,
        ...nrEq(113),
        0x04,
        0x7e, // if (result i64) clock_gettime
        0x20,
        0,
        0x20,
        1,
        0x20,
        2,
        0x20,
        3,
        0x10,
        kernelFast3Idx, // call $kernel_fast3
        0x05,
        ...registers.flatMap((i) => [0x20, i]),
        0x10,
        0, // call $kernel
        0x0b,
        0x0b,
        0x0b,
        0x0b,
      ]
    : [...registers.flatMap((i) => [0x20, i]), 0x10, 0];

  const callCode = [
    1,
    vdso ? 4 : 1,
    0x7e, // local 7 = res(i64) [, local 8 = ns, local 9 = memBytes, local 10 = sec]
    ...slowGuard,
    0x23,
    0,
    0x24,
    3, // saved = stack
    0x41,
    1,
    0x24,
    2, // stage = 1
    0x02,
    0x69, // block (result exnref)
    0x1f,
    0x40,
    1,
    0x03,
    0, // try_table () (catch_all_ref 0)
    ...dispatchKernel,
    0x21,
    7, // res = result
    0x41,
    0,
    0x24,
    2, // stage = 0
    0x20,
    7,
    0x0f, // return res
    0x0b, // end try_table
    0x00, // unreachable
    0x0b, // end block
    0x24,
    6, // global.set $exn
    0x10,
    2, // call $on_unwind
    0x00, // unreachable
    0x0b, // end func
  ];

  const types = vdso
    ? [5, ...sig7, ...sig0, ...sigFast0, ...sigFast3, ...sigVdso]
    : narrow
      ? [4, ...sig7, ...sig0, ...sigFast0, ...sigFast3]
      : [2, ...sig7, ...sig0];

  const importCount = 9 + (narrow ? 2 : 0) + (vdso ? 2 : 0) + (tryLeaf0 ? 1 : 0);
  return new WebAssembly.Module(
    new Uint8Array([
      ...header,
      ...section(1, types),
      ...section(2, [importCount, ...imports]),
      ...section(3, [2, 1, 0]),
      ...section(6, [1, ...exnGlobal]),
      ...section(7, [2, ...exports]),
      ...section(10, [
        2,
        ...leb(rethrowCode.length),
        ...rethrowCode,
        ...leb(callCode.length),
        ...callCode,
      ]),
    ]),
  );
}

/** Direct Wasm->Wasm wasm64 syscall fast path using standard Wasm EH try_table.
 * Returns null if the engine does not support try_table / exnref. */
export function bind_direct_syscall64(options: DirectSyscall64Options): Syscall | null {
  const {
    kernel,
    kernelFast0,
    kernelTryLeaf0,
    kernelFast3,
    vdsoClockMonoNs,
    userMemory,
    slow,
    stack,
    restore,
    depth,
    stage,
    saved,
    joined,
    refreshGettid,
  } = options;
  const narrow = Boolean(kernelFast0 && kernelFast3);
  const wantVdso = Boolean(narrow && vdsoClockMonoNs && userMemory);
  const wantTryLeaf0 = false;
  const getModule = (useVdso: boolean, useTryLeaf0: boolean): WebAssembly.Module | null => {
    const key = (narrow ? 1 : 0) | (useVdso ? 2 : 0) | (useTryLeaf0 ? 4 : 0);
    let mod = directModules64.get(key);
    if (mod === undefined) {
      try {
        mod = compile_direct_entry(narrow, useVdso, useTryLeaf0);
      } catch (error) {
        if (!(error instanceof WebAssembly.CompileError)) throw error;
        mod = null;
      }
      directModules64.set(key, mod);
    }
    return mod;
  };
  let useVdso = wantVdso;
  let useTryLeaf0 = wantTryLeaf0;
  let module = getModule(useVdso, useTryLeaf0);
  if (!module && useVdso) {
    useVdso = false;
    module = getModule(false, useTryLeaf0);
  }
  if (!module && useTryLeaf0) {
    useTryLeaf0 = false;
    module = getModule(useVdso, false);
  }
  if (!module) return null;

  let rethrow: () => never;
  const on_unwind = () => {
    try {
      rethrow();
    } catch (error) {
      const currentStage = stage.value as number;
      if (currentStage !== 0) stack.value = saved.value;
      stage.value = 0;
      if (currentStage === 1 && error !== HALT_KERNEL) {
        try {
          restore(1);
        } catch (failure) {
          stack.value = saved.value;
          throw failure;
        }
      }
      throw error;
    }
  };
  const makeImports = (withVdso: boolean, withTryLeaf0: boolean): WebAssembly.Imports => ({
    e: {
      kernel,
      ...(narrow ? { kernel_fast0: kernelFast0, kernel_fast3: kernelFast3 } : {}),
      ...(withVdso ? { vdso_mono_ns: vdsoClockMonoNs, user: userMemory } : {}),
      ...(withTryLeaf0 ? { kernel_try_leaf0: kernelTryLeaf0 } : {}),
      slow,
      on_unwind,
      stack,
      depth,
      stage,
      saved,
      joined,
      refresh_gettid: new WebAssembly.Global(
        { value: "i32", mutable: false },
        refreshGettid ? 1 : 0,
      ),
    },
  });
  let bridge: WebAssembly.Instance;
  try {
    bridge = new WebAssembly.Instance(module, makeImports(useVdso, useTryLeaf0));
  } catch (error) {
    if (!(error instanceof WebAssembly.LinkError) || (!useVdso && !useTryLeaf0)) throw error;
    const fallback = getModule(false, false);
    if (!fallback) return null;
    bridge = new WebAssembly.Instance(fallback, makeImports(false, false));
  }
  rethrow = bridge.exports.rethrow as () => never;
  return bridge.exports.call as Syscall;
}

export function module_imports_syscall_flags(module: WebAssembly.Module): boolean {
  return WebAssembly.Module.imports(module).some(
    (entry) => entry.module === "linux" && entry.name === "syscall_flags",
  );
}

export const HOOKED_MEMORY_SYSCALLS = [167, 215, 216, 222, 226, 233, 283, 288, 289] as const;

export function normalize_syscall_hook_arg(value: number | bigint): bigint {
  return typeof value === "bigint" ? value : BigInt(value >>> 0);
}

export function normalize_syscall_hook_result(value: number | bigint): bigint {
  return typeof value === "bigint" ? value : value < -4095 ? BigInt(value >>> 0) : BigInt(value);
}

const hookFilterModules = new Map<string, WebAssembly.Module>();

const i32Const = (n: number): number[] => {
  const bytes: number[] = [];
  let v = n | 0;
  for (;;) {
    const byte = v & 0x7f;
    v >>= 7;
    const done = (v === 0 && (byte & 0x40) === 0) || (v === -1 && (byte & 0x40) !== 0);
    bytes.push(done ? byte : byte | 0x80);
    if (done) return bytes;
  }
};

function normalizeSyscallFilterNumbers(syscallNumbers: readonly number[]): number[] | null {
  const unique = new Set<number>();
  for (const nr of syscallNumbers) {
    if (!Number.isSafeInteger(nr) || nr < 0 || nr > 0x7fffffff) return null;
    unique.add(nr);
  }
  return [...unique].sort((a, b) => a - b);
}

function compile_syscall_hook_filter(
  address: "i32" | "i64",
  sortedNumbers: readonly number[],
): WebAssembly.Module {
  const cacheKey = `${address}:${sortedNumbers.join(",")}`;
  const cached = hookFilterModules.get(cacheKey);
  if (cached) return cached;

  const is64 = address === "i64";
  const valType = is64 ? 0x7e : 0x7f;
  const constOp = is64 ? 0x42 : 0x41;
  const subOp = is64 ? 0x7d : 0x6b;
  const leUOp = is64 ? 0x58 : 0x4d;
  const eqOp = is64 ? 0x51 : 0x46;
  const shrUOp = is64 ? 0x88 : 0x76;
  const andOp = is64 ? 0x83 : 0x71;
  const imm = (n: number) => [constOp, ...(is64 ? i64Const(n) : i32Const(n))];

  const name = (s: string) => [s.length, ...new TextEncoder().encode(s)];
  const sec = (id: number, bytes: number[]) => [id, ...leb(bytes.length), ...bytes];

  const registers = [0, 1, 2, 3, 4, 5, 6];
  const sig7 = [0x60, 7, ...registers.map(() => valType), 1, valType];
  const imports = [2, ...name("e"), ...name("fast"), 0, 0, ...name("e"), ...name("hook"), 0, 0];
  const exports = [1, ...name("call"), 0, 2];

  const callHookReturn = [...registers.flatMap((i) => [0x20, i]), 0x10, 1, 0x0f];

  // Partition sorted syscall numbers into clusters with span <= 30 so each
  // cluster's bitmask fits in a positive 31-bit integer (bits 0..30).
  const clusters: number[][] = [];
  for (const nr of sortedNumbers) {
    const last = clusters[clusters.length - 1];
    if (!last || nr - last[0]! > 30) {
      clusters.push([nr]);
    } else {
      last.push(nr);
    }
  }

  const clusterChecks: number[] = [];
  for (const cluster of clusters) {
    if (cluster.length === 1) {
      clusterChecks.push(0x20, 0, ...imm(cluster[0]!), eqOp, 0x04, 0x40, ...callHookReturn, 0x0b);
      continue;
    }
    const cMin = cluster[0]!;
    const cSpan = cluster[cluster.length - 1]! - cMin;
    let mask = 0;
    for (const nr of cluster) {
      mask |= 1 << (nr - cMin);
    }
    clusterChecks.push(
      0x20, 0, ...imm(cMin), subOp, ...imm(cSpan), leUOp,
      0x04, 0x40,
      ...imm(mask), 0x20, 0, ...imm(cMin), subOp, shrUOp, ...imm(1), andOp,
      ...(is64 ? [0xa7] : []),
      0x04, 0x40,
      ...callHookReturn,
      0x0b,
      0x0b,
    );
  }

  const filterBody =
    clusters.length > 1
      ? [
          0x20, 0, ...imm(sortedNumbers[0]!), subOp, ...imm(sortedNumbers[sortedNumbers.length - 1]! - sortedNumbers[0]!), leUOp,
          0x04, 0x40,
          ...clusterChecks,
          0x0b,
        ]
      : clusterChecks;

  const body = [
    0, // 0 locals
    ...filterBody,
    ...registers.flatMap((i) => [0x20, i]),
    0x10, 0, // call $fast
    0x0b,
  ];

  const module = new WebAssembly.Module(
    new Uint8Array([
      0, 97, 115, 109, 1, 0, 0, 0,
      ...sec(1, [1, ...sig7]),
      ...sec(2, imports),
      ...sec(3, [1, 0]),
      ...sec(7, exports),
      ...sec(10, [1, ...leb(body.length), ...body]),
    ]),
  );
  hookFilterModules.set(cacheKey, module);
  return module;
}

/**
 * Wraps `fast` with a cached Wasm->Wasm syscall-number filter so unhooked
 * syscalls stay pure Wasm->Wasm without entering JS, while syscalls in
 * `syscallNumbers` route to `hook`.
 */
export function bind_syscall_hook_filter(
  address: "i32" | "i64",
  fast: Syscall,
  hook: Syscall,
  syscallNumbers: readonly number[] = HOOKED_MEMORY_SYSCALLS,
): Syscall {
  const normalized = normalizeSyscallFilterNumbers(syscallNumbers);
  if (normalized === null) return hook;
  if (normalized.length === 0) return fast;
  const instance = new WebAssembly.Instance(compile_syscall_hook_filter(address, normalized), {
    e: { fast, hook },
  });
  return instance.exports.call as Syscall;
}

export function should_use_direct_syscall_flags(
  layout: "callback" | "flags",
  importsSyscallV2: boolean,
  hasDirectV2: boolean,
): boolean {
  if (!hasDirectV2) return false;
  return layout === "flags" ? importsSyscallV2 : !importsSyscallV2;
}
