// SPDX-License-Identifier: MIT

import { platform } from "./platform.ts";
import { HALT_KERNEL } from "./kernel-halt.ts";
import type { ForkSnapshot } from "./fork-continuation.ts";
import type {
  DylinkWorkerChannelBuffers,
  DylinkWorkerParticipant,
} from "./dylink-worker-channel.ts";
import type { DylinkWorkerSnapshot } from "./dylink-process-worker.ts";
import type { WasmTableType } from "./wasm-binary.ts";

export interface Instance extends WebAssembly.Instance {
  exports: {
    /** New kernels expose their C stack for non-local callback unwinding. */
    __stack_pointer?: WebAssembly.Global;
    callback_irq_save?(): number;
    callback_irq_restore?(flags: number): void;
    /** Strict policy requires kernel entry before host-side syscall adapters. */
    seccomp_strict?(): number;
    /** Private execution phase: 0 kernel, 1 user, 2 query; returns old phase. */
    user_context?(mode: number): number;
    /** Private interrupt-return checkpoint; fixed i32 result for both widths. */
    user_poll?(): number;
    /** Optional leaf fast-check returning non-zero only when user_poll has pending work. */
    user_poll_needed?(): number;
    /** Optional monotonic VFS write-generation sequence for shared/regular file mutations. */
    vfs_write_seq?(): bigint;
    /** Optional per-inode VFS write-generation sequence bucket lookup. */
    vfs_ino_write_seq?(ino: bigint): bigint;
    /** Optional wait-free per-inode dirty 4 KiB page-span summary since a prior VFS seq. */
    vfs_ino_dirty_span?(ino: bigint, since_seq: bigint): bigint;
    /** Private maintenance selector: bit 0 permits schedule(). */
    user_maintenance?(flags: number): number;
    /** Reviewed pending-return work from a handler without live allocator callbacks. */
    user_poll_nested?(): number;
    __indirect_function_table: WebAssembly.Table;
    boot(): void;
    trigger_irq(irq: number): void;
    /** Wake idle Workers so their execution checkpoints can observe shared work. */
    worker_execution_notify?(): void;
    /** Optional hint tracking active dynamic Worker checkpoint membership. */
    worker_checkpoint_hint?(delta: number): void;
    syscall_fast0?(nr: WasmAddress): WasmAddress;
    syscall_try_leaf0?(nr: WasmAddress): WasmAddress;
    syscall_fast3?(
      nr: WasmAddress,
      arg0: WasmAddress,
      arg1: WasmAddress,
      arg2: WasmAddress,
    ): WasmAddress;
    syscall_direct?(
      nr: WasmAddress,
      arg0: WasmAddress,
      arg1: WasmAddress,
      arg2: WasmAddress,
      arg3: WasmAddress,
      arg4: WasmAddress,
      arg5: WasmAddress,
    ): WasmAddress;
    direct_syscall_set_flag_bit?(mask: number, set: number): void;
    direct_syscall_get_flags?(): number;
    direct_syscall_set_refresh_gettid?(val: number): void;
    direct_syscall_recover?(): number;
    vdso_clock_mono_ns?(): bigint;
    syscall(
      nr: WasmAddress,
      arg0: WasmAddress,
      arg1: WasmAddress,
      arg2: WasmAddress,
      arg3: WasmAddress,
      arg4: WasmAddress,
      arg5: WasmAddress,
    ): WasmAddress;
    get_thread_area(): WasmAddress;
    copy_siginfo(to: WasmAddress): number;
    clear_siginfo(): void;
    copy_signal_frame?(stack: WasmAddress, mask: WasmAddress): number;
    finish_signal_frame?(stack: WasmAddress, mask: WasmAddress): number;
    copy_signal_syscall?(frame: WasmAddress): number;
    finish_signal_syscall?(frame: WasmAddress): number;
    /** Private kernel scheduling point during copy_thread; absent on older kernels. */
    copy_worker_wait?(): void;
    /** Capability 1 joins unpublished Workers after a post-copy fork failure. */
    fork_worker_abort_abi?(): number;
    native_clone3_fork_abi?(): number;
    current_remote_memory_id?(): number;
    remote_memory_ready?(id: number): number;
    dynamic_file_pin_abi?(): number;
    dynamic_file_copy_abi?(): number;
    dynamic_file_pin?(fd: number, device: bigint, inode: bigint): number;
    dynamic_file_unpin?(id: number): number;
    /** Release the quiescent file copy before rethrowing a user callback exception. */
    abort_file_mmap?(): void;
    populate_file_mmap?(destination: WasmAddress, length: WasmAddress): number;
  };
}

export interface UserContext {
  module: WebAssembly.Module;
  memory: WebAssembly.Memory;
  address: WasmAddressType;
  // The JS API cannot recover a memory's maximum after construction.
  maximum_pages: number;
  /** Present only while a suspended fork is creating its private-memory child. */
  fork_continuation?: ForkSnapshot;
  /** Optional WIPEONFORK ranges read in parent so child fork copy skips them zero-RSS. */
  fork_wipe_ranges?: readonly { address: number; length: number }[];
  /** Optional per-provider metadata produced by WorkerImportProvider.transformModule(). */
  transformMeta?: ReadonlyMap<string, unknown>;
  /** Optional SharedArrayBuffer coordinating cross-Worker executable arena state. */
  execSab?: SharedArrayBuffer;
  /** Worker-local preinstantiated exec slot, consumed once by create_instance(). */
  preinstantiated?: unknown;
  dynamic?: {
    table: WasmTableType;
    signatures: Map<string, string>;
    tagSignatures: ReadonlyMap<string, string>;
    functionMetadata: ReadonlyMap<string, { signature: string; imported: boolean }>;
    privateExports: ReadonlySet<string>;
    /** Shared loader/thread arbitration word, created afresh for every dynamic exec. */
    process_state?: SharedArrayBuffer;
    /** Shared count of live child Workers sharing this dynamic process, created afresh for every dynamic exec. */
    active_workers?: SharedArrayBuffer;
    /** Immutable loaded graph, copied into callback Workers before their entry runs. */
    worker_snapshot?: DylinkWorkerSnapshot;
    /** Publication identity and generation belonging to worker_snapshot. */
    worker_publication?: { processIdentity: string; generation: number };
    /** Shared membership channel and this Worker’s participant token. */
    worker_membership?: {
      shared: DylinkWorkerChannelBuffers;
      participant: DylinkWorkerParticipant;
    };
    /** Private marker copied only to a callback-vfork child Worker. */
    vfork_child?: boolean;
  };
}

export type WasmAddressType = "i32" | "i64";
export type WasmAddress = number | bigint;

export interface WasmMemoryDescriptor extends Omit<
  WebAssembly.MemoryDescriptor,
  "initial" | "maximum"
> {
  initial: number | bigint;
  maximum?: number | bigint;
  address?: WasmAddressType;
}

/** Converts a Wasm scalar to JavaScript without silently losing integer bits. */
export function wasm_value_to_number(value: WasmAddress, name = "Wasm value"): number {
  const number = typeof value === "bigint" ? Number(value) : value;
  // Every integer in the safe range is exact. A larger BigInt cannot round
  // back into that range since both ±2^53 are exactly representable.
  if (!Number.isSafeInteger(number)) {
    throw new RangeError(`${name} is outside JavaScript's safe integer range`);
  }
  return number;
}

/** Converts a Wasm address or size to the range accepted by JavaScript buffers. */
export function wasm_address_to_number(value: WasmAddress, name = "Wasm address"): number {
  const number = wasm_value_to_number(value, name);
  if (number < 0) throw new RangeError(`${name} is negative`);
  return number;
}

/** Decode a raw pointer register, not a JavaScript offset or metadata field.
 * Wasm i32 imports carry signed Numbers even for pointers above 2 GiB.
 * Do not narrow non-i32 Numbers or memory64 BigInts to make them fit. */
export function wasm_pointer_to_number(value: WasmAddress): number {
  return wasm_unsigned_word_to_number(value);
}

/** Decode an unsigned size_t register, not a host length or signed syscall result. */
export function wasm_size_to_number(value: WasmAddress): number {
  return wasm_unsigned_word_to_number(value);
}

function wasm_unsigned_word_to_number(value: WasmAddress): number {
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < -0x80000000 || value > 0xffffffff)
      throw new RangeError("invalid unsigned Wasm32 register");
    return value >>> 0;
  }
  return wasm_address_to_number(value);
}

/** Converts a JavaScript buffer offset back to the module's pointer width. */
export function wasm_address_from_number(value: number, address: WasmAddressType): WasmAddress {
  const number = wasm_address_to_number(value);
  return address === "i64" ? BigInt(number) : number;
}

/** Looks up an entry without narrowing a table64 index to a JavaScript number. */
export function wasm_table_get(
  table: WebAssembly.Table,
  index: WasmAddress,
): CallableFunction | null {
  const get = table.get as unknown as (index: WasmAddress) => CallableFunction | null;
  return get.call(table, index);
}

export function refresh_memory(memory: WebAssembly.Memory, address: WasmAddressType): void {
  const grow = memory.grow as unknown as (delta: number | bigint) => number | bigint;
  grow.call(memory, address === "i64" ? 0n : 0);
}

function refresh_memory_any_width(memory: WebAssembly.Memory): void {
  const grow = memory.grow as unknown as (delta: number | bigint) => number | bigint;
  try {
    grow.call(memory, 0);
  } catch (error) {
    if (!(error instanceof TypeError)) return;
    try {
      grow.call(memory, 0n);
    } catch {
      // An unavailable refresh is not permission to grow or to trap.
    }
  }
}

/** Refreshes a stale shared memory wrapper when `end` exceeds the cached buffer. */
export function ensure_memory_buffer(memory: WebAssembly.Memory, end: number): ArrayBufferLike {
  let buffer = memory.buffer as ArrayBufferLike;
  if (
    typeof SharedArrayBuffer !== "undefined" &&
    buffer instanceof SharedArrayBuffer &&
    end > buffer.byteLength
  ) {
    refresh_memory_any_width(memory);
    buffer = memory.buffer as ArrayBufferLike;
  }
  return buffer;
}

/** Refresh an insufficient fixed-length shared wrapper, never its actual size.
 * Keep the raw pointer's width: memory64 grow takes a BigInt zero. Callers
 * still validate bounds and retain their existing error/partial-copy policy. */
export function refresh_memory_range(
  memory: WebAssembly.Memory,
  pointer: WasmAddress,
  count: number,
): void {
  const offset = wasm_pointer_to_number(pointer);
  const buffer = memory.buffer as ArrayBufferLike;
  if (
    typeof SharedArrayBuffer !== "undefined" &&
    buffer instanceof SharedArrayBuffer &&
    count > buffer.byteLength - offset
  ) {
    try {
      refresh_memory(memory, typeof pointer === "bigint" ? "i64" : "i32");
    } catch {
      // An unavailable refresh is not permission to grow or to trap in uaccess.
    }
  }
}

const supported_user_module_imports = new Set([
  "env\0memory\0memory",
  "linux\0syscall\0function",
  "linux\0syscall_flags\0function",
  "linux_user_poll\0checkpoint\0function",
  "linux_user_poll\0poll_needed\0function",
  "linux_user_poll\0thread_pointer\0global",
  "linux_vfs_seq\0read\0function",
  "linux_vfs_seq\0ino_seq\0function",
  "linux_vfs_seq\0ino_dirty\0function",
  "linux\0get_thread_area\0function",
  "linux\0copy_siginfo\0function",
  "linux_signal\0frame\0function",
  "linux_signal\0finish\0function",
  "linux_signal_syscall\0abi\0function",
  "linux_signal_syscall\0frame\0function",
  "linux_signal_syscall\0finish\0function",
  "linux_signal_cancel\0abi\0function",
  "linux_mmap_init\0copy\0function",
  "linux_fork\0checkpoint\0function",
  "linux_dlopen\0abi\0function",
  "linux_dlopen\0link_map_abi\0function",
  "linux_dlopen\0open\0function",
  "linux_dlopen\0symbol\0function",
  "linux_dlopen\0address\0function",
  "linux_dlopen\0valid\0function",
  "linux_dlopen\0error\0function",
]);

/** Whether every import can be supplied when a userspace module is instantiated. */
export function user_module_imports_supported(
  module: WebAssembly.Module,
  workerFunctionImports: ReadonlySet<string> = new Set(),
): boolean {
  const imports = WebAssembly.Module.imports(module);
  const hasPoll = imports.some((entry) => entry.module === "linux_user_poll");
  const hasPollTp = imports.some(
    (entry) => entry.module === "linux_user_poll" && entry.name === "thread_pointer",
  );
  if (
    hasPollTp &&
    !imports.some((entry) => entry.module === "linux_user_poll" && entry.name === "checkpoint")
  )
    return false;
  if (hasPoll) {
    const exports = WebAssembly.Module.exports(module);
    if (
      exports.some((entry) => entry.name === "__wasm_fork_abi") ||
      imports.some((entry) => entry.module === "linux_fork")
    ) {
      if (
        !exports.some(
          (entry) => entry.name === "__wasm_fork_user_poll_abi" && entry.kind === "function",
        )
      )
        return false;
    }
    if (
      ![
        ["__wasm_user_poll_abi", "function"],
        ["__tls_base", "global"],
        ["__stack_pointer", "global"],
      ].every(([name, kind]) => exports.some((entry) => entry.name === name && entry.kind === kind))
    )
      return false;
  }
  if (imports.some((entry) => entry.module === "linux_dlopen")) {
    const exports = WebAssembly.Module.exports(module);
    if (
      ![
        "io",
        "read",
        "read_release",
        "origin",
        "fd",
        "allocate",
        "deallocate",
        "library_path",
      ].every((name) =>
        exports.some(
          (entry) => entry.name === `__wasm_dlopen_${name}` && entry.kind === "function",
        ),
      )
    )
      return false;
  }
  if (
    imports.some((entry) => entry.module === "linux_signal_cancel") &&
    !WebAssembly.Module.exports(module).some(
      (entry) => entry.name === "__wasm_signal_handler" && entry.kind === "function",
    )
  )
    return false;
  return imports.every(({ module, name, kind }) => {
    if (supported_user_module_imports.has(`${module}\0${name}\0${kind}`)) return true;
    return kind === "function" && workerFunctionImports.has(`${module}\0${name}`);
  });
}

/**
 * Allocates a shared memory, halving the maximum whenever the engine refuses
 * to reserve that much address space, degrading as far as the initial size.
 */
export function allocate_shared_memory(
  initial_pages: number,
  preferred_maximum_pages: number,
  allocate: (descriptor: WasmMemoryDescriptor) => WebAssembly.Memory = (descriptor) =>
    new WebAssembly.Memory(descriptor as unknown as WebAssembly.MemoryDescriptor),
  address: WasmAddressType = "i32",
): { memory: WebAssembly.Memory; address: WasmAddressType; maximum_pages: number } {
  let maximum_pages = preferred_maximum_pages;
  for (;;) {
    try {
      const initial = wasm_address_from_number(initial_pages, address);
      const maximum = wasm_address_from_number(maximum_pages, address);
      return {
        memory: allocate({
          initial,
          maximum,
          shared: true,
          address,
        }),
        address,
        maximum_pages,
      };
    } catch (error) {
      const smaller_maximum = Math.max(initial_pages, Math.floor(maximum_pages / 2));
      if (!(error instanceof RangeError) || smaller_maximum >= maximum_pages) {
        throw error;
      }
      maximum_pages = smaller_maximum;
    }
  }
}

// A timer check can run on every syscall. Only the relative clock crosses
// from JS as f64. Round it exactly as before, then add the epoch in i64 to
// avoid allocating a BigInt on every read or rounding the Unix timestamp.
function kernel_clock() {
  const header = [0, 97, 115, 109, 1, 0, 0, 0];
  const types = [1, 9, 2, 0x60, 0, 1, 0x7c, 0x60, 0, 1, 0x7e]; // () -> f64, () -> i64
  const now = [1, 101, 1, 110, 0, 0]; // e.n, function type 0
  const origin = [1, 101, 1, 111, 3, 0x7e, 0]; // e.o, immutable i64
  const f64 = (n: number) => [...new Uint8Array(new Float64Array([n]).buffer)];
  const leb = (n: number): number[] => (n < 128 ? [n] : [(n & 0x7f) | 0x80, ...leb(n >>> 7)]);
  const body = [
    0,
    0x23,
    0, // global.get 0 (epoch_ns)
    0x10,
    0, // call 0 (performance.now())
    0x44,
    ...f64(200),
    0xa2, // f64.mul
    0x44,
    ...f64(0.5),
    0xa0, // f64.add
    0x9c, // f64.floor
    0x44,
    ...f64(5000),
    0xa2, // f64.mul
    0xb0, // i64.trunc_f64_s
    0x7c, // i64.add
    0x0b,
  ];
  const codeSec = [1, ...leb(body.length), ...body];
  const module = new WebAssembly.Module(
    new Uint8Array([
      ...header,
      ...types,
      2,
      14,
      2,
      ...now,
      ...origin,
      3,
      2,
      1,
      1, // function 1 has type 1
      7,
      5,
      1,
      1,
      110,
      0,
      1, // export n
      10,
      ...leb(codeSec.length),
      ...codeSec,
    ]),
  );
  return new WebAssembly.Instance(module, {
    e: {
      o: new WebAssembly.Global(
        { value: "i64" },
        BigInt(Math.round(performance.timeOrigin * 200)) * 5000n,
      ),
      n: () => performance.now(),
    },
  }).exports.n as () => bigint;
}
const get_now_nsec = kernel_clock();

/*
 * Read memory.buffer immediately before constructing a view so growth in
 * another worker is visible. Turn invalid bounds and host exceptions into an
 * ordinary failure result for kernel copy helpers.
 *
 * Omitting length returns the remainder of the current memory. Fork uses this
 * to derive the child's initial page count and bytes from the same view.
 */
export function memory_bytes(
  memory: WebAssembly.Memory,
  address_value: WasmAddress,
  length_value?: WasmAddress,
): Uint8Array<ArrayBufferLike> | null {
  const address = typeof address_value === "bigint" ? Number(address_value) : address_value;
  if (typeof address !== "number" || !Number.isSafeInteger(address) || address < 0) {
    return null;
  }
  const buffer = memory.buffer;
  const byte_length = buffer.byteLength;
  const view_length =
    length_value === undefined
      ? byte_length - address
      : typeof length_value === "bigint"
        ? Number(length_value)
        : length_value;
  if (
    typeof view_length !== "number" ||
    !Number.isSafeInteger(view_length) ||
    view_length < 0 ||
    view_length > byte_length ||
    address > byte_length - view_length
  ) {
    return null;
  }
  return new Uint8Array(buffer, address, view_length);
}

const WASM_USER_MEMORY_NONE = 0;
const WASM_USER_MEMORY_SHARE = 1;
const WASM_USER_MEMORY_COPY = 2;

/** Values for the kernel.terminate_machine guest/host ABI. */
export const MachineTerminationReason = {
  Clean: 0,
  Panic: 1,
} as const;

/** Values for the kernel.terminate_machine guest/host ABI. */
export type MachineTerminationReason =
  (typeof MachineTerminationReason)[keyof typeof MachineTerminationReason];

/** Result from the kernel-only, single-step Worker publication checkpoint. */
export type WorkerCheckpointStatus = 0 | 1 | 2;

export interface Imports {
  env: { memory: WebAssembly.Memory };
  remote_memory: {
    copy(id: number, user: WasmAddress, kernel: WasmAddress, length: number, write: number): number;
    release(id: number): void;
  };
  boot: {
    get_devicetree(buf: WasmAddress, size: WasmAddress): WasmAddress;
    get_initramfs(buf: WasmAddress, size: WasmAddress): number;
  };
  kernel: {
    breakpoint(): void;
    halt_worker(): void;
    /** Reports that the whole machine ended, rather than only this worker. */
    terminate_machine(reason: MachineTerminationReason): void;
    boot_console_write(msg: WasmAddress, len: WasmAddress): void;
    boot_console_close(): void;
    return_address(_level: number): WasmAddress;
    /** Unix time in nanoseconds, monotonically advancing during this session. */
    get_now_nsec(): bigint;
    /** Kernel-only receiver step: no runtime, recheck/resume, or blocked barrier. */
    worker_checkpoint(): number;
    /** Writes a bounded C string, including a terminator when size is nonzero. */
    get_stacktrace(buf: WasmAddress, size: WasmAddress): void;
    spawn_worker(
      fn: WasmAddress,
      arg: WasmAddress,
      comm: WasmAddress,
      comm_len: WasmAddress,
      user_memory: number,
    ): number;
    run_on_main(fn: WasmAddress, arg: WasmAddress): void;
  };
  user: {
    compile_cache_lookup(
      dev: bigint,
      ino: bigint,
      size: bigint,
      mtime_sec: bigint,
      mtime_nsec: number,
      ctime_sec: bigint,
      ctime_nsec: number,
      image_offset: bigint,
      maximum_memory_pages: number,
    ): number;
    compile_begin(size: number): number;
    compile_write(buf: WasmAddress, offset: number, size: number): number;
    compile_end(maximum_memory_pages: number): number;
    compile_abort(): void;
    instantiate(fresh_memory: number): void;
    call(): void;
    switch_entry(fn: WasmAddress, arg: WasmAddress): void;
    call_signal_handler(fn: WasmAddress, sig: number): void;
    call_siginfo_handler(trampoline: WasmAddress, fn: WasmAddress, sig: number): number;
    read(to: WasmAddress, from: WasmAddress, n: WasmAddress): number;
    write(to: WasmAddress, from: WasmAddress, n: WasmAddress): number;
    write_zeroes(to: WasmAddress, n: WasmAddress): number;
    futex_atomic_op(oldval: WasmAddress, uaddr: WasmAddress, op: number, oparg: number): number;
    futex_atomic_cmpxchg(
      oldval: WasmAddress,
      uaddr: WasmAddress,
      expected: number,
      replacement: number,
    ): number;
    munmap(addr: WasmAddress, len: WasmAddress): WasmAddress;
    mremap_fixed(
      addr: WasmAddress,
      oldLen: WasmAddress,
      newLen: WasmAddress,
      newAddr: WasmAddress,
    ): WasmAddress;
    mmap_fixed(addr: WasmAddress, len: WasmAddress): WasmAddress;
    madvise(addr: WasmAddress, len: WasmAddress, advice: number): WasmAddress;
    msync(addr: WasmAddress, len: WasmAddress, flags: number): WasmAddress;
    mremap(
      addr: WasmAddress,
      oldLen: WasmAddress,
      newLen: WasmAddress,
      flags: WasmAddress,
    ): WasmAddress;
    mremap_dontunmap(
      addr: WasmAddress,
      oldLen: WasmAddress,
      newLen: WasmAddress,
      flags: WasmAddress,
      newAddr: WasmAddress,
    ): WasmAddress;
    mmap(
      addr: WasmAddress,
      len: WasmAddress,
      prot: number,
      flags: number,
      fd: number,
      pgoff: WasmAddress,
    ): WasmAddress;
  };
  user_context: {
    abi(): number;
  };
  user_fork: {
    entry(): WasmAddress;
  };
  user_syscall?: {
    slow(
      nr: WasmAddress,
      arg0: WasmAddress,
      arg1: WasmAddress,
      arg2: WasmAddress,
      arg3: WasmAddress,
      arg4: WasmAddress,
      arg5: WasmAddress,
    ): WasmAddress;
  };
  user_brk: {
    layout(destination: WasmAddress): number;
    update(requested: WasmAddress): WasmAddress;
  };
  user_mmap_query: {
    span(address: WasmAddress, pages: WasmAddress): WasmAddress;
  };
  user_signal: {
    stack_pointer(to: WasmAddress): number;
    call_handler(
      trampoline: WasmAddress,
      fn: WasmAddress,
      sig: number,
      sp: WasmAddress,
      base: WasmAddress,
      size: WasmAddress,
      flags: number,
    ): number;
  };
  /** Experimental initialized-copy primitive, not file syscall admission. */
  user_mmap_init: {
    capabilities(): number;
    map(rounded: WasmAddress, source: WasmAddress, length: WasmAddress): WasmAddress;
  };
  user_mmap_stream: {
    capabilities(): number;
    map(rounded: WasmAddress): WasmAddress;
  };
  virtio: {
    set_features(dev: number, features: bigint): void;

    setup(dev: number, config_irq: number, config_addr: WasmAddress, config_len: number): void;
    set_config(dev: number, offset: number, len: number): void;
    reset(dev: number): void;

    enable_vring(dev: number, vq: number, size: number, desc_addr: WasmAddress, irq: number): void;
    disable_vring(dev: number, vq: number): void;

    notify(dev: number, vq: number): void;
  };
  fb: {
    register(
      fb_addr: WasmAddress,
      width: number,
      height: number,
      stride: number,
      bpp: number,
    ): void;
    flush(x: number, y: number, width: number, height: number): void;
  };
}

export { HALT_KERNEL };

/** Kernel/host-only version. Applications do not import this namespace. */
export function user_context_imports(): Imports["user_context"] {
  return { abi: () => 1 };
}

export function kernel_imports({
  address,
  is_worker,
  memory,
  spawn_worker,
  boot_console_write,
  boot_console_close,
  terminate_machine,
  run_on_main,
  get_user_context,
  worker_exit,
  worker_checkpoint,
}: {
  address: WasmAddressType;
  is_worker: boolean;
  memory: WebAssembly.Memory;
  spawn_worker: (
    fn: WasmAddress,
    arg: WasmAddress,
    name: string,
    user: UserContext | null,
    copy_user_memory: boolean,
    shared_user_prepare: boolean,
  ) => number;
  boot_console_write: (message: ArrayBuffer) => void;
  boot_console_close: () => void;
  terminate_machine: (reason: MachineTerminationReason) => void;
  run_on_main: (fn: WasmAddress, arg: WasmAddress) => void;
  get_user_context: () => UserContext | null;
  /** Reports that this worker's kernel thread halted and the worker is closing. */
  worker_exit: () => void;
  /** Runs one receiver step at a kernel-safe boundary without pausing. */
  worker_checkpoint?: () => WorkerCheckpointStatus;
}): Imports["kernel"] {
  // These are trusted kernel pointers, not application virtual addresses.
  // A malformed range remains a kernel/host failure, never a fake errno.
  const kernel_bytes = (pointer: WasmAddress, length: WasmAddress) => {
    const offset = wasm_pointer_to_number(pointer);
    const count = wasm_size_to_number(length);
    refresh_memory_range(memory, pointer, count);
    const bytes = memory_bytes(memory, offset, count);
    if (!bytes) throw new RangeError("Kernel import memory range is unavailable");
    return bytes;
  };
  return {
    worker_checkpoint: () => {
      const status = worker_checkpoint?.() ?? 0;
      if (status !== 0 && status !== 1 && status !== 2)
        throw new Error("invalid Worker checkpoint execution ABI result");
      return status;
    },
    breakpoint: () => {
      debugger;
    },
    halt_worker: () => {
      if (!is_worker) throw new Error("Halt called in main thread");
      // Messages posted after platform.quit() are not guaranteed to arrive.
      worker_exit();
      platform.quit();
      throw HALT_KERNEL;
    },
    terminate_machine: (reason) => {
      if (!is_worker) {
        throw new Error("Machine termination called in main thread");
      }
      terminate_machine(reason);
      throw HALT_KERNEL;
    },

    boot_console_write: (msg, len) => {
      boot_console_write(kernel_bytes(msg, len).slice().buffer);
    },
    boot_console_close,

    return_address: (_level) => {
      return wasm_address_from_number(0, address);
    },

    get_now_nsec,

    get_stacktrace: (buf, size) => {
      const capacity = wasm_size_to_number(size);
      if (!capacity) return;
      const output = kernel_bytes(buf, size);
      // 5 lines: strip Error, strip 4 common lines of stack
      const trace = new TextEncoder().encode(new Error().stack?.split("\n").slice(5).join("\n"));
      const length = Math.min(trace.byteLength, capacity - 1);
      output.set(trace.subarray(0, length));
      if (trace.byteLength > length && length >= 3) output.fill(46, length - 3, length);
      output[length] = 0;
    },

    spawn_worker: (fn, arg, comm, comm_len, user_memory) => {
      const name = new TextDecoder().decode(
        kernel_bytes(comm, comm_len).slice(), // copy before the C caller can reuse its name buffer
      );
      let user: UserContext | null = null;
      let copy_user_memory = false;
      let shared_user_prepare = false;
      if (user_memory !== WASM_USER_MEMORY_NONE) {
        const context = get_user_context();
        if (!context) return -22; // invalid argument

        switch (user_memory) {
          case WASM_USER_MEMORY_SHARE:
            user = context;
            shared_user_prepare = context.dynamic?.worker_snapshot !== undefined;
            break;
          case WASM_USER_MEMORY_COPY:
            user = context;
            copy_user_memory = true;
            break;
          default:
            return -22; // invalid argument
        }
      }
      return spawn_worker(fn, arg, name, user, copy_user_memory, shared_user_prepare);
    },

    run_on_main,
  };
}
