// SPDX-License-Identifier: MIT

import { listen_endpoint, post_endpoint } from "./endpoint.ts";
import {
  ExecFileCache,
  formatExecFileCacheKey,
  resolveExecMemoryMaximum,
} from "./exec-cache-key.ts";
import {
  ActiveUserBindingHolder,
  StandbyPreinstantiatedExec,
  canPreinstantiateImports,
  wasmModuleHasStartSection,
} from "./exec-preinstance.ts";
import { create_wasm_halt } from "./kernel-halt.ts";

export interface SharedExecModuleEntry {
  byteLength: number;
  module: WebAssembly.Module;
  minimum: number;
  rawMaximum: number;
  hasStartSection?: boolean;
  dynamicTemplate?: {
    table: ReturnType<typeof read_wasm_main_table>;
    signatures: Map<string, string>;
    tagSignatures: ReadonlyMap<string, string>;
    functionMetadata: ReadonlyMap<string, { signature: string; imported: boolean }>;
    privateExports: ReadonlySet<string>;
  };
}

type ExecModuleCacheEntry = SharedExecModuleEntry;

const MAX_EXEC_MODULE_BYTES = 256 * 1024 * 1024;
const EXEC_MODULE_CACHE_MAX = 8;
const EXEC_MODULE_CACHE_MAX_BYTES = 128 * 1024 * 1024;
interface PreinstantiatedExecSlot {
  memory: WebAssembly.Memory;
  maximumPages: number;
  instance: WebAssembly.Instance;
  holder: ActiveUserBindingHolder<WebAssembly.Imports>;
  adapters: WorkerImportInstance[];
  retire?: () => void;
  resolvers: Array<(index: number) => CallableFunction | null>;
}

const execModuleCache = new Map<string, ExecModuleCacheEntry>();
const execFileCache = new ExecFileCache<{ digestKey: string; entry: ExecModuleCacheEntry }>(256);
const standbyExecSlot = new StandbyPreinstantiatedExec<PreinstantiatedExecSlot>();
let execModuleCacheBytes = 0;

function seedExecModuleCache(entries?: readonly [string, SharedExecModuleEntry][]): void {
  if (!entries?.length) return;
  for (const [key, entry] of entries) {
    if (!entry || entry.byteLength > EXEC_MODULE_CACHE_MAX_BYTES) continue;
    const existing = execModuleCache.get(key);
    if (existing) {
      execModuleCache.delete(key);
      execModuleCacheBytes -= existing.byteLength;
    } else {
      evictExecModuleCache(entry.byteLength);
    }
    execModuleCache.set(key, entry);
    execModuleCacheBytes += entry.byteLength;
  }
}

const forkAdviceExportCache = new WeakMap<WebAssembly.Module, boolean>();
const moduleImportNamesCache = new WeakMap<WebAssembly.Module, Set<string>>();

function module_has_import_namespace(module: WebAssembly.Module, name: string): boolean {
  let cached = moduleImportNamesCache.get(module);
  if (!cached) {
    cached = new Set<string>();
    for (const entry of WebAssembly.Module.imports(module)) {
      cached.add(entry.module);
    }
    moduleImportNamesCache.set(module, cached);
  }
  return cached.has(name);
}

function module_has_fork_advice(module: WebAssembly.Module): boolean {
  let cached = forkAdviceExportCache.get(module);
  if (cached === undefined) {
    cached = WebAssembly.Module.exports(module).some(
      (entry) => entry.name === "__wasm_fork_memory_advice",
    );
    forkAdviceExportCache.set(module, cached);
  }
  return cached;
}

function digestBytes(bytes: Uint8Array): string {
  // Fast 128-bit full-buffer digest (4 independent lanes + byte length) so we
  // never retain multi-megabyte raw Wasm buffers inside every Worker cache.
  let h1 = 0x811c9dc5 >>> 0;
  let h2 = 0x9e3779b9 >>> 0;
  let h3 = 0x85ebca6b >>> 0;
  let h4 = 0xc2b2ae35 >>> 0;
  const n = bytes.byteLength;
  const words = new Uint32Array(bytes.buffer, bytes.byteOffset, n >>> 2);
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    h1 = Math.imul(h1 ^ w, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ ((w >>> 16) | (w << 16)), 0x85ebca6b) >>> 0;
    h3 = Math.imul(h3 ^ (w + i), 0xc2b2ae35) >>> 0;
    h4 = Math.imul(h4 ^ ((w << 7) | (w >>> 25)), 0x27d4eb2f) >>> 0;
  }
  for (let i = words.length << 2; i < n; i++) {
    const b = bytes[i]!;
    h1 = Math.imul(h1 ^ b, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (b + i), 0x85ebca6b) >>> 0;
    h3 = Math.imul(h3 ^ (b * 17), 0xc2b2ae35) >>> 0;
    h4 = Math.imul(h4 ^ (b ^ (i & 0xff)), 0x27d4eb2f) >>> 0;
  }
  return `${n.toString(16)}:${h1.toString(16)}:${h2.toString(16)}:${h3.toString(16)}:${h4.toString(16)}`;
}

function cloneDynamicTemplate(
  template: NonNullable<ExecModuleCacheEntry["dynamicTemplate"]>,
): NonNullable<ExecModuleCacheEntry["dynamicTemplate"]> {
  return {
    table: { ...template.table },
    signatures: new Map(template.signatures),
    tagSignatures: new Map(template.tagSignatures),
    functionMetadata: new Map(template.functionMetadata),
    privateExports: new Set(template.privateExports),
  };
}

function evictExecModuleCache(neededBytes: number): void {
  while (
    execModuleCache.size > 0 &&
    (execModuleCache.size >= EXEC_MODULE_CACHE_MAX ||
      execModuleCacheBytes + neededBytes > EXEC_MODULE_CACHE_MAX_BYTES)
  ) {
    const oldestKey = execModuleCache.keys().next().value;
    if (oldestKey === undefined) break;
    const oldest = execModuleCache.get(oldestKey);
    execModuleCache.delete(oldestKey);
    if (oldest) execModuleCacheBytes -= oldest.byteLength;
  }
}
import { platform } from "./platform.ts";
import { request_remote_memory, type RemoteMemoryMessage } from "./remote-memory.ts";
import {
  create_fork_profile,
  new_fork_profile_request,
  type ForkProfile,
  type ForkProfileRequest,
} from "./fork-profile.ts";
import { copy_fork_memory_to_fresh_target } from "./fork-memory-copy.ts";
import {
  fork_signal_test,
  fork_resume_signal_test,
  fork_child_signal_test,
  inject_saved_fork_signal,
  inject_resume_fork_signal,
  inject_child_fork_signal,
} from "./fork-signal-test.ts";
import {
  inject_copy_fault,
  type CopyFault,
  copy_status_words,
  pause_copy_publication,
  acknowledge_copy_timeout,
  join_copy_timeout,
  copy_fault_test,
  require_copy_wait_progress,
} from "./copy-fault.ts";
import {
  user_mmap,
  user_mmap_fixed,
  user_mmap_query,
  user_mremap,
  user_mremap_dontunmap,
  user_mremap_fixed,
  user_msync,
  user_madvise,
} from "./user-mmap.ts";
import { FileMmapCopy } from "./file-mmap-copy.ts";
import {
  apply_fork_memory_advice,
  read_fork_wipe_ranges,
  type ForkWipeRange,
} from "./fork-memory-advice.ts";
import { user_brk_layout, user_brk_update } from "./user-brk.ts";
import {
  call_user_poll,
  call_user_maintenance,
  create_cached_thread_area,
  user_poll_thread,
  call_fork_child_return,
  fork_child_return_supported,
} from "./user-poll.ts";
import {
  create_signal_stack_writer,
  call_on_signal_stack,
  call_signal_callback,
  bind_kernel_entry,
  bind_kernel_syscall64,
  direct_kernel_frame64,
  recover_unwound_kernel_frame,
  call_kernel_entry,
  call_plain_signal_handler,
  call_user_callback,
} from "./signal-stack.ts";
import { write_exec_image } from "./exec-image.ts";
import {
  ForkContinuation,
  dispatch_fork_syscall,
  dispatch_fork_checkpoint,
  type CloneSyscallLayout,
  fork_continuation_exports_supported,
  uses_fork_continuation,
  resume_fork_parent,
  resume_fork_child,
} from "./fork-continuation.ts";
import {
  settle_user_copy,
  USER_COPY_COMPLETE,
  USER_COPY_NO_MEMORY,
  user_copy_failed,
  type UserCopyStatus,
  wait_user_copy,
} from "./user-copy.ts";
import { assert } from "./util.ts";
import { create_user_access } from "./user-access.ts";
import {
  bind_direct_syscall64,
  bind_syscall64,
  bind_syscall_hook_filter,
  module_imports_syscall_flags,
  normalize_syscall_hook_arg,
  normalize_syscall_hook_result,
  should_use_direct_syscall_flags,
} from "./syscall-entry.ts";
import { WorkerCheckpoint } from "./worker-checkpoint.ts";
import {
  read_user_memory,
  write_user_memory,
  clear_user_memory,
} from "./user-memory.ts";
import {
  read_wasm_memories,
  user_memory_import,
  read_wasm_main_table,
  user_poll_globals_supported,
  type WasmGlobalImport,
} from "./wasm-binary.ts";
import { ProcessDylink } from "./dylink-process.ts";
import { create_dylink_memory_resolver, type DylinkMemoryGrant } from "./dylink-memory-grants.ts";
import { DylinkWorkerRuntime } from "./dylink-worker-runtime.ts";
import {
  DylinkWorkerChannel,
  DylinkWorkerChannelError,
  type DylinkWorkerAdmissionToken,
  type DylinkWorkerChannelResult,
} from "./dylink-worker-channel.ts";
import {
  DylinkWorkerSnapshotError,
  pack_dylink_worker_snapshot,
  unpack_dylink_worker_snapshot,
  type DylinkWorkerSnapshot,
} from "./dylink-process-worker.ts";
import type { WorkerHandoff } from "./dylink-worker-handoff.ts";
import { prepare_dylink_call_metadata } from "./dylink-call-metadata.ts";
import {
  DynamicVforkState,
  dynamic_vfork_allowed,
  dynamic_vfork_replay_allowed,
} from "./dynamic-vfork.ts";
import {
  create_dynamic_process_copy_context,
  dynamic_process_copy_allowed,
} from "./dynamic-copy.ts";
import {
  DYNAMIC_LOADER_CLAIMED,
  claim_dynamic_loader,
  create_dynamic_active_workers,
  create_dynamic_process_state,
  decrement_dynamic_active_workers,
  dynamic_process_has_replay,
  dynamic_process_value,
  dynamic_thread_clone_allowed,
  increment_dynamic_active_workers,
  publish_dynamic_replay_ready,
  release_dynamic_loader_claim,
  restore_dynamic_table,
  run_dynamic_thread_clone,
  snapshot_dynamic_table,
} from "./dynamic-thread.ts";
import { encode_linux_string } from "./linux-string.ts";
import { user_function_imports_supported } from "./user-functions.ts";
import {
  loadWorkerImportProviders,
  type LoadedWorkerImportProvider,
  type WorkerImportFunctionSignature,
  type WorkerImportProviderDescriptor,
  type WorkerImportInstance,
} from "./worker-imports.ts";
import {
  allocate_shared_memory,
  HALT_KERNEL,
  type Imports,
  type Instance,
  kernel_imports,
  user_context_imports,
  MachineTerminationReason,
  memory_bytes,
  refresh_memory,
  refresh_memory_range,
  user_module_imports_supported,
  type WasmAddress,
  type WasmAddressType,
  type WorkerCheckpointStatus,
  wasm_pointer_to_number,
  wasm_address_from_number,
  wasm_size_to_number,
  wasm_table_get,
  type UserContext,
} from "./wasm.ts";

export interface InitMessage {
  type: "init";
  fn: WasmAddress;
  arg: WasmAddress;
  vmlinux: WebAssembly.Module;
  memory: WebAssembly.Memory;
  kernel_address: WasmAddressType;
  user: UserContext | null;
  /** One-shot COPY or shared-Worker preparation result: 0 pending, 1 complete, negative errno. */
  user_copy_status: UserCopyStatus | null;
  /** Wait until a shared-memory callback Worker has reconstructed dynamic state. */
  shared_user_prepare?: boolean;
  /** True when this Worker is a dynamic-process thread counted in active_workers. */
  dynamic_thread_worker?: boolean;
  /** Compact replay instead of user.dynamic.worker_snapshot on the direct port. */
  worker_handoff?: WorkerHandoff;
  copy_fault?: CopyFault;
  fork_profile?: ForkProfileRequest;
  dylink_memory_grants?: readonly DylinkMemoryGrant[];
  worker_import_providers?: readonly WorkerImportProviderDescriptor[];
  exec_module_cache?: readonly [string, SharedExecModuleEntry][];
}
export interface PrewarmMessage {
  type: "prewarm";
  worker_import_providers?: readonly WorkerImportProviderDescriptor[];
  exec_module_cache?: readonly [string, SharedExecModuleEntry][];
}
export interface ExecModuleCachePutMessage {
  type: "exec_module_cache_put";
  key: string;
  entry: SharedExecModuleEntry;
  fileKey?: string;
}
export interface ForwardedInitMessage {
  type: "forwarded_init";
  port: MessagePort;
  user_copy_status: UserCopyStatus | null;
  shared_user_prepare?: boolean;
  copy_fault?: CopyFault;
  fork_profile?: ForkProfileRequest;
  dylink_memory_grants?: readonly DylinkMemoryGrant[];
  worker_import_providers?: readonly WorkerImportProviderDescriptor[];
  exec_module_cache?: readonly [string, SharedExecModuleEntry][];
}
interface AbortWorkerInitMessage {
  type: "abort_init";
}
export type WorkerMessage =
  | RemoteMemoryMessage
  | {
      type: "spawn_worker";
      name: string;
      port: MessagePort;
      user_copy_status: UserCopyStatus | null;
      shared_user_prepare?: boolean;
      fork_profile?: ForkProfileRequest;
    }
  | { type: "boot_console_write"; message: ArrayBuffer }
  | { type: "fork_profile_started" }
  | { type: "fork_profile_online" | "fork_profile_main_turn" }
  | { type: "fork_profile_module_ready"; module_ns: number }
  | { type: "fork_profile_init_posted"; queued_ns: number; post_ns: number }
  | { type: "fork_profile_record"; line: string }
  | { type: "worker_extension"; provider: string; message: unknown }
  | ExecModuleCachePutMessage
  | { type: "boot_console_close" }
  | { type: "terminate_machine"; reason: MachineTerminationReason }
  | { type: "run_on_main"; fn: WasmAddress; arg: WasmAddress }
  | { type: "worker_exit" };

const unavailable = () => {
  throw new Error("not available on worker thread");
};

const endpoint = platform.worker_endpoint();
const postMessage = (message: WorkerMessage, transfer?: Transferable[]) =>
  post_endpoint(endpoint, message, transfer);
const profile_output = (line: string) => postMessage({ type: "fork_profile_record", line });

type WorkerMembership = NonNullable<NonNullable<UserContext["dynamic"]>["worker_membership"]>;

const WORKER_CHANNEL_CAPACITY = 64 * 1024 * 1024;
const WORKER_CHANNEL_MAX_PARTICIPANTS = 4096;
const MEMBERSHIP_RETIRE_TIMEOUT_MS = 30_000;
const ESTALE = -116;
const EBUSY = -16;
let membership_retirement_wait: Int32Array<SharedArrayBuffer> | null = null;
// A future receiver/coordinator service can finish a publication while this
// Worker is leaving. It must only run protocol work and must never call guest code.
let service_worker_membership: (() => void) | undefined;
let service_worker_checkpoint: (() => number) | undefined;
let service_worker_kernel_checkpoint: (() => WorkerCheckpointStatus) | undefined;

function retry_busy_channel_operation<T>(
  operation: () => DylinkWorkerChannelResult<T>,
  waitStatus: UserCopyStatus,
): DylinkWorkerChannelResult<T> {
  let result = operation();
  for (let attempt = 0; !result.ok && result.errno === EBUSY && attempt < 100; attempt++) {
    // Membership operations hold the shared spin lock only for a few atomic
    // stores. Yield briefly so another Worker can finish its operation.
    try {
      Atomics.wait(waitStatus, 0, Atomics.load(waitStatus, 0), 1);
    } catch {
      // The retry remains bounded in runtimes which disallow Atomics.wait.
    }
    result = operation();
  }
  return result;
}

const worker_checkpoint = new WorkerCheckpoint<WorkerMembership>();

const workerImportTableResolvers = new WeakMap<
  WebAssembly.Instance,
  readonly ((fn: bigint | number) => CallableFunction | null)[]
>();

function resolve_user_table_fn(
  inst: WebAssembly.Instance | null,
  table: WebAssembly.Table,
  fn: WasmAddress,
): CallableFunction | null {
  const fnNum = typeof fn === "bigint" ? Number(fn) : fn;
  const len = Number(table.length);
  if (fnNum >= 0 && fnNum < len) {
    const direct = wasm_table_get(table, fn);
    if (direct) return direct;
  }
  const resolvers = inst ? workerImportTableResolvers.get(inst) : undefined;
  if (resolvers) {
    for (const resolve of resolvers) {
      const resolved = resolve(fn);
      if (resolved) return resolved;
    }
  }
  return null;
}

function retire_worker_membership(membership: WorkerMembership): number {
  try {
    const channel = DylinkWorkerChannel.attach(membership.shared);
    const deadline = performance.now() + MEMBERSHIP_RETIRE_TIMEOUT_MS;
    for (;;) {
      const cancelled = channel.cancelAdmission(membership.participant);
      if (cancelled.ok) return 0;
      if (cancelled.errno !== ESTALE && cancelled.errno !== EBUSY) return cancelled.errno;

      // A stale admission token may already be live. unregister() also permits
      // non-cohort peers to exit during the owner's resumable cleanup lease.
      if (cancelled.errno === ESTALE) {
        const removed = channel.unregister(membership.participant);
        if (removed.ok || removed.errno === ESTALE) return 0;
        if (removed.errno !== EBUSY) return removed.errno;
      }
      if (performance.now() >= deadline) return EBUSY;

      // The service drives receiver/protocol phases without resuming user code.
      // Once the publication finishes, a later iteration can unregister safely.
      service_worker_membership?.();
      try {
        membership_retirement_wait ??= new Int32Array(new SharedArrayBuffer(4));
        Atomics.wait(membership_retirement_wait, 0, 0, 1);
      } catch {
        // Keep the retirement deadline bounded if synchronous waiting is absent.
      }
    }
  } catch (error) {
    console.error("could not retire dynamic Worker membership:", error);
    return -5;
  }
}

function cleanup_active_worker_membership(): number {
  const membership = worker_checkpoint.membership;
  if (!membership) {
    service_worker_membership = undefined;
    service_worker_checkpoint = undefined;
    service_worker_kernel_checkpoint = undefined;
    return 0;
  }
  const error = retire_worker_membership(membership);
  if (error) {
    console.error(
      `dynamic Worker membership could not be retired while its channel is busy (${error})`,
    );
    return error;
  }
  if (worker_checkpoint.membership === membership) worker_checkpoint.membership = null;
  service_worker_membership = undefined;
  service_worker_checkpoint = undefined;
  service_worker_kernel_checkpoint = undefined;
  return 0;
}

function terminate_for_membership_retirement(error: number): void {
  if (!error) return;
  console.error("terminating the machine to avoid a stale dynamic Worker cohort");
  try {
    postMessage({ type: "terminate_machine", reason: MachineTerminationReason.Panic });
  } catch (postError) {
    console.error("could not report dynamic Worker retirement failure:", postError);
  } finally {
    // The process is terminating; do not retry this token from a later halt or
    // HALT_KERNEL unwind after reporting the same fatal condition.
    worker_checkpoint.membership = null;
    service_worker_membership = undefined;
    service_worker_checkpoint = undefined;
    service_worker_kernel_checkpoint = undefined;
  }
}

function without_worker_membership(user: UserContext | null): UserContext | null {
  if (!user?.dynamic?.worker_membership) return user;
  const { worker_membership: _membership, ...dynamic } = user.dynamic;
  return { ...user, dynamic };
}

let active_dynamic_worker_state: SharedArrayBuffer | null = null;
let active_worker_import_providers: LoadedWorkerImportProvider[] = [];
const active_worker_import_retirements = new Set<() => void>();

function retire_worker_import_instances(): void {
  for (const retire of [...active_worker_import_retirements]) {
    try {
      retire();
    } catch (error) {
      console.error("could not retire Worker import provider instance:", error);
    }
  }
  active_worker_import_retirements.clear();
}

function close_worker_import_providers(): void {
  standbyExecSlot.clear();
  retire_worker_import_instances();
  const providers = active_worker_import_providers;
  active_worker_import_providers = [];
  for (const { provider } of providers) {
    try {
      provider.close?.();
    } catch (error) {
      console.error("could not close Worker import provider:", error);
    }
  }
}

function retire_active_dynamic_worker(): void {
  const state = active_dynamic_worker_state;
  if (!state) return;
  active_dynamic_worker_state = null;
  decrement_dynamic_active_workers(state);
}

const stop_worker = () => {
  try {
    retire_active_dynamic_worker();
    terminate_for_membership_retirement(cleanup_active_worker_membership());
    service_worker_membership = undefined;
    close_worker_import_providers();
    postMessage({ type: "worker_exit" });
  } finally {
    platform.quit();
  }
};

function user_imports({
  kernel_memory,
  kernel_address,
  get_kernel_instance,
  parent_user: parent,
  profile,
  hostMemoriesForModule,
  workerImportProviders,
}: {
  kernel_memory: WebAssembly.Memory;
  kernel_address: WasmAddressType;
  get_kernel_instance: () => Instance;
  parent_user: UserContext | null;
  profile?: ForkProfile;
  hostMemoriesForModule?: ReturnType<typeof create_dylink_memory_resolver>;
  workerImportProviders: readonly LoadedWorkerImportProvider[];
}): {
  context: UserContext | null;
  workerCheckpoint(): WorkerCheckpointStatus;
  prepare(): void;
  applyForkAdvice(alreadyWipedRanges?: readonly ForkWipeRange[]): void;
  imports: Imports["user"];
  imports_signal: Imports["user_signal"];
  imports_mmap_init: Imports["user_mmap_init"];
  imports_mmap_stream: Imports["user_mmap_stream"];
  imports_fork: Imports["user_fork"];
  imports_syscall: NonNullable<Imports["user_syscall"]>;
  imports_brk: Imports["user_brk"];
  imports_mmap_query: Imports["user_mmap_query"];
} {
  const HALT_USER = create_wasm_halt();
  let current_direct_slow: Instance["exports"]["syscall"] | undefined;
  const workerImportFunctions: WorkerImportFunctionSignature[] = workerImportProviders.flatMap(
    ({ functionImports }) => functionImports,
  );
  const workerFunctionImportKeys = new Set(
    workerImportFunctions.map(({ module, name }) => `${module}\0${name}`),
  );
  const workerImportRetirements = new WeakMap<WebAssembly.Instance, () => void>();

  let context: UserContext | null = parent;
  let instance: WebAssembly.Instance | null = null;
  const write_stack_pointer = create_signal_stack_writer(kernel_memory, kernel_address);
  const access = create_user_access(kernel_memory, kernel_address, {
    read(to, from, n) {
      return context
        ? read_user_memory(kernel_memory, to, context.memory, from, n)
        : wasm_size_to_number(n);
    },
    write(to, from, n) {
      return context
        ? write_user_memory(context.memory, to, kernel_memory, from, n)
        : wasm_size_to_number(n);
    },
    write_zeroes(to, n) {
      return context ? clear_user_memory(context.memory, to, n) : wasm_size_to_number(n);
    },
    stack_pointer(to) {
      if (!instance || !context) return -95;
      return write_stack_pointer(instance.exports, context.memory, context.address, to);
    },
  });
  const poll_threads = new WeakMap<WebAssembly.Instance, ReturnType<typeof user_poll_thread>>();
  let pending_module_bytes: Uint8Array<ArrayBuffer> | null = null;
  let pending_file_key: string | null = null;
  let pending: UserContext | null = null;
  let fork: ForkContinuation | null = null;
  let signal_depth = 0;
  const dynamic_vfork = new DynamicVforkState();
  let process_copy_context: UserContext | null = null;
  // One slot per nested SA_SIGINFO callback; null means its trampoline has
  // not requested the active signal payload yet.
  const siginfo_copy_results: (number | null)[] = [];
  const mmap_copy = new FileMmapCopy(
    kernel_memory,
    kernel_address,
    () => get_kernel_instance().exports,
  );

  function write_kernel_u32(addr: WasmAddress, value: number): boolean {
    let bytes;
    try {
      refresh_memory_range(kernel_memory, addr, Uint32Array.BYTES_PER_ELEMENT);
      bytes = memory_bytes(
        kernel_memory,
        wasm_pointer_to_number(addr),
        Uint32Array.BYTES_PER_ELEMENT,
      );
    } catch {
      return false;
    }
    if (!bytes) return false;

    bytes[0] = value & 0xff;
    bytes[1] = (value >>> 8) & 0xff;
    bytes[2] = (value >>> 16) & 0xff;
    bytes[3] = (value >>> 24) & 0xff;
    return true;
  }

  let futex_i32_view_cache: Int32Array | null = null;
  function resolve_futex_word(
    uaddr: WasmAddress,
  ): { view: Int32Array; index: number } | null {
    const memory = context?.memory;
    if (!memory) return null;
    try {
      const address = wasm_pointer_to_number(uaddr);
      if (!address || address % 4 !== 0) return null;
      refresh_memory_range(memory, uaddr, 4);
      const buf = memory.buffer;
      if (address + 4 > buf.byteLength) return null;
      let view = futex_i32_view_cache;
      if (!view || view.buffer !== buf || view.byteLength !== buf.byteLength) {
        view = new Int32Array(buf);
        futex_i32_view_cache = view;
      }
      return { view, index: address / 4 };
    } catch {
      return null;
    }
  }

  function call_start(): void {
    assert(instance);
    const { _start } = instance.exports;
    assert(typeof _start === "function", "_start not found");
    _start();
    if (fork?.unwinding()) return;
    throw new Error("_start reached the end without exiting");
  }
  let call_entry = call_start;
  let thread_entry: typeof call_start | undefined;

  function kernel_leaf<T>(invoke: () => T): T {
    return call_kernel_entry(get_kernel_instance().exports, kernel_address, invoke, true);
  }

  let registered_memory: WebAssembly.Memory | undefined;
  let registered_id = 0;
  function register_remote_memory(): void {
    if (!context) return;
    const exports = get_kernel_instance().exports;
    if (!exports.current_remote_memory_id || !exports.remote_memory_ready) return;
    // During exec, task->mm may precede the JS context swap. The kernel's
    // context_mm check must succeed before associating this Memory with it.
    const id = kernel_leaf(() => exports.current_remote_memory_id!());
    if (!id || (registered_id === id && registered_memory === context.memory)) return;
    if (request_remote_memory(postMessage, { kind: "register", id, memory: context.memory }) !== 1)
      return; // Retain the cooperative kernel route if registration failed.
    if (kernel_leaf(() => exports.remote_memory_ready!(id)) !== 0) return;
    registered_id = id;
    registered_memory = context.memory;
  }

  function user_callback<T>(invoke: () => T): T {
    register_remote_memory();
    const run = () => call_user_callback(get_kernel_instance().exports, kernel_address, invoke);
    const thread = instance ? poll_threads.get(instance) : undefined;
    return thread ? thread.suspend(run) : run();
  }

  function create_instance(context: UserContext): WebAssembly.Instance {
    const kernel_instance = get_kernel_instance();
    const enter_kernel = bind_kernel_entry(kernel_instance.exports, kernel_address);
    const read_thread_area = () => enter_kernel(kernel_instance.exports.get_thread_area, true);
    const poll2 = module_has_import_namespace(context.module, "linux_user_poll");
    const poll_thread = poll2 ? user_poll_thread(context.address, read_thread_area) : undefined;
    const thread_area_cache =
      !uses_fork_continuation(context.module) && !poll_thread
        ? create_cached_thread_area(context.address, kernel_instance.exports.get_thread_area)
        : undefined;
    let created: WebAssembly.Instance;
    const workerImportImports = Object.create(null) as Record<string, Record<string, unknown>>;
    const workerImportHostFunctions = new Map<string, ReadonlyMap<string, CallableFunction>>();
    const workerImportAdapters: WorkerImportInstance[] = [];
    const reservedImportNamespaces = new Set([
      "env",
      "remote_memory",
      "linux_user_poll",
      "linux_vfs_seq",
      "linux_dlopen",
      "linux_fork",
      "linux_mmap_init",
      "linux_mmap_stream",
      "linux_brk",
      "linux_mmap_query",
      "linux",
      "linux_signal",
      "linux_signal_syscall",
      "linux_signal_cancel",
    ]);
    const mergeProviderImports = (adapter: WorkerImportInstance) => {
      for (const [namespace, values] of Object.entries(adapter.imports ?? {})) {
        if (reservedImportNamespaces.has(namespace))
          throw new TypeError(
            `Worker import provider cannot override kernel namespace ${namespace}`,
          );
        if (!values || typeof values !== "object")
          throw new TypeError(`Worker import provider has invalid namespace ${namespace}`);
        const target =
          workerImportImports[namespace] ?? (workerImportImports[namespace] = Object.create(null));
        for (const [name, value] of Object.entries(values)) {
          if (Object.hasOwn(target, name))
            throw new TypeError(`duplicate Worker import provider function ${namespace}.${name}`);
          target[name] = value;
        }
      }
      for (const [namespace, functions] of adapter.hostFunctions ?? []) {
        const target = workerImportHostFunctions.get(namespace);
        if (!target) {
          workerImportHostFunctions.set(namespace, functions);
          continue;
        }
        const merged = new Map(target);
        for (const [name, fn] of functions) {
          if (merged.has(name))
            throw new TypeError(`duplicate dynamic Worker host function ${namespace}.${name}`);
          merged.set(name, fn);
        }
        workerImportHostFunctions.set(namespace, merged);
      }
    };
    const pre = context.preinstantiated as PreinstantiatedExecSlot | undefined;
    context.preinstantiated = undefined;
    try {
      if (!pre) {
      for (const { id, provider } of workerImportProviders) {
        const adapter = provider.createInstance({
          module: context.module,
          memory: context.memory,
          address: context.address,
          getMainInstance: () => created,
          getTailTable: () => dynamic?.tailTable ?? null,
          transformMeta: context.transformMeta?.get(id),
          sharedExecSab: context.execSab ?? null,
          emit: (message, transfer) =>
            postMessage({ type: "worker_extension", provider: id, message }, transfer),
        });
        if (!adapter || typeof adapter !== "object")
          throw new TypeError(`Worker import provider ${id} returned an invalid instance`);
        workerImportAdapters.push(adapter);
        mergeProviderImports(adapter);
      }
      }
    } catch (error) {
      for (const adapter of workerImportAdapters) {
        try {
          adapter.retire?.();
        } catch {}
      }
      throw error;
    }
    let retireWorkerImports: (() => void) | undefined;
    if (workerImportAdapters.some((adapter) => typeof adapter.retire === "function")) {
      retireWorkerImports = () => {
        active_worker_import_retirements.delete(retireWorkerImports!);
        for (const adapter of workerImportAdapters) {
          try {
            adapter.retire?.();
          } catch (error) {
            console.error("could not retire Worker import provider instance:", error);
          }
        }
      };
    }
    const workerImportBeforeSyscallHooks = workerImportAdapters.flatMap((adapter) =>
      typeof adapter.beforeSyscall === "function" ? [adapter.beforeSyscall.bind(adapter)] : [],
    );
    const workerImportSyscallHooks = workerImportAdapters.flatMap((adapter) =>
      typeof adapter.onSyscall === "function" ? [adapter.onSyscall.bind(adapter)] : [],
    );
    const hookingAdapters = workerImportAdapters.filter(
      (adapter) =>
        typeof adapter.beforeSyscall === "function" || typeof adapter.onSyscall === "function",
    );
    let workerImportSyscallFilterNumbers: readonly number[] | null = null;
    if (
      hookingAdapters.length > 0 &&
      hookingAdapters.every(
        (adapter) =>
          Array.isArray(adapter.syscallNumbers) &&
          adapter.syscallNumbers.every(
            (nr) => Number.isSafeInteger(nr) && nr >= 0 && nr <= 0x7fffffff,
          ),
      )
    ) {
      const mergedNumbers = new Set<number>();
      for (const adapter of hookingAdapters) {
        for (const nr of adapter.syscallNumbers!) mergedNumbers.add(nr);
      }
      workerImportSyscallFilterNumbers = [...mergedNumbers].sort((a, b) => a - b);
    }
    let maintenanceReady = false;
    let dynamic: ProcessDylink | undefined;
    let dynamicOperationDepth = 0;
    let workerRuntime: DylinkWorkerRuntime | null = null;
    let workerRuntimeProcess: ProcessDylink | null = null;
    let workerRuntimeMembership: WorkerMembership | null = null;
    const workerPause = () => {
      try {
        membership_retirement_wait ??= new Int32Array(new SharedArrayBuffer(4));
        const wait = membership_retirement_wait;
        Atomics.wait(wait, 0, Atomics.load(wait, 0), 1);
      } catch {
        // Some worker hosts disallow Atomics.wait; checkpoint retry remains bounded.
      }
      // A writer may spend many bounded pauses inside a loader operation, so
      // compiler polling cannot provide kernel maintenance while JS waits.
      // Do not touch `created` until construction and ABI validation finish.
      if (!maintenanceReady || !context) return;
      if (fork && !fork.userPollAllowed(signal_depth !== 0)) return;
      const before = instance;
      const invoke = () => call_user_maintenance(kernel_instance.exports, kernel_address, true);
      if (fork) fork.kernelCall(invoke);
      else invoke();
      if (instance !== before) {
        call_entry = call_start;
        throw HALT_USER;
      }
    };

    const same_worker_membership = (
      left: WorkerMembership | null,
      right: WorkerMembership,
    ): boolean =>
      left?.shared === right.shared &&
      left.participant.slot === right.participant.slot &&
      left.participant.epoch === right.participant.epoch;

    const current_worker_runtime = (
      process: ProcessDylink | undefined = dynamic,
    ): DylinkWorkerRuntime | null => {
      const dynamicContext = context.dynamic;
      const membership = dynamicContext?.worker_membership;
      const notify = kernel_instance.exports.worker_execution_notify;
      if (
        !process ||
        process !== dynamic ||
        !dynamicContext ||
        !membership ||
        !dynamic_process_has_replay(dynamicContext.process_state) ||
        typeof notify !== "function"
      ) {
        return null;
      }

      if (
        workerRuntime &&
        workerRuntimeProcess === process &&
        workerRuntimeMembership &&
        same_worker_membership(workerRuntimeMembership, membership)
      )
        return workerRuntime;

      const runtime = new DylinkWorkerRuntime({
        shared: membership.shared,
        participant: membership.participant,
        process,
        fatal(error) {
          console.error("dynamic Worker checkpoint failed:", error);
          try {
            postMessage({ type: "terminate_machine", reason: MachineTerminationReason.Panic });
          } finally {
            throw HALT_KERNEL;
          }
        },
        notify: () => notify(),
        pause: workerPause,
      });
      workerRuntime = runtime;
      workerRuntimeProcess = process;
      workerRuntimeMembership = membership;
      worker_checkpoint.membership = membership;
      return runtime;
    };

    const service_worker_checkpoint_at_boundary = (): number => {
      const runtime = current_worker_runtime();
      if (!runtime) return 0;
      if (signal_depth !== 0 || dynamicOperationDepth !== 0 || dynamic_vfork.blocked(context))
        return 1;
      runtime.checkpoint();
      // Advertise the source, not only observed work: a publication can race
      // this callback before the kernel enters its bounded wait.
      return 1;
    };

    const service_worker_kernel_checkpoint_at_boundary = (): WorkerCheckpointStatus => {
      const runtime = current_worker_runtime();
      if (!runtime) return 0;
      if (signal_depth !== 0 || dynamicOperationDepth !== 0 || dynamic_vfork.blocked(context))
        return runtime.kernelCheckpointDeferredStatus();
      return runtime.kernelCheckpointStep();
    };

    service_worker_checkpoint = service_worker_checkpoint_at_boundary;
    service_worker_kernel_checkpoint = service_worker_kernel_checkpoint_at_boundary;
    service_worker_membership = () => {
      service_worker_kernel_checkpoint?.();
    };

    const dynamic_operation = <T>(invoke: () => T): T => {
      if (worker_checkpoint.membership) service_worker_checkpoint_at_boundary();
      dynamicOperationDepth++;
      let result: T;
      try {
        result = invoke();
      } finally {
        dynamicOperationDepth--;
      }
      if (dynamicOperationDepth === 0 && maintenanceReady && signal_depth === 0 && created)
        checkpoint();
      return result;
    };
    const control = (error: unknown) => error === HALT_KERNEL || error === HALT_USER;
    let dynamicError = "Dynamic loader failure";
    const dynamicBlocked = (): boolean => {
      if (dynamic_vfork.blocked(context)) {
        dynamicError = "dynamic loading is disabled while a vfork child is active";
        return true;
      }
      const state = dynamic_process_value(context?.dynamic?.process_state);
      if (state === null || (state >= 0 && state !== 0)) {
        dynamicError = "dynamic loading is disabled after thread creation";
        return true;
      }
      return false;
    };
    const write_dynamic_error = (pointer: WasmAddress, sizeValue: WasmAddress): number => {
      try {
        const size = wasm_size_to_number(sizeValue);
        refresh_memory_range(context!.memory, pointer, size);
        const bytes = memory_bytes(context!.memory, pointer, size);
        if (!bytes) return -14;
        if (size) {
          const message = encode_linux_string(dynamicError);
          const count = Math.min(message.length, size - 1);
          bytes.set(message.subarray(0, count));
          bytes[count] = 0;
        }
        return 0;
      } catch {
        return -14;
      }
    };
    const file_kernel = (invoke: () => number): number => {
      try {
        return kernel_leaf(invoke);
      } catch (error) {
        if (control(error)) throw error;
        console.error("kernel dynamic file-reference failure:", error);
        postMessage({ type: "terminate_machine", reason: MachineTerminationReason.Panic });
        throw HALT_KERNEL;
      }
    };
    const fatal = (error: unknown): never => {
      console.error("unrecoverable dynamic initialization:", error);
      const word = (value: number) => wasm_address_from_number(value, kernel_address);
      kernel_leaf(() =>
        kernel_instance.exports.syscall(
          word(93),
          word(127),
          word(0),
          word(0),
          word(0),
          word(0),
          word(0),
        ),
      );
      throw new Error("dynamic process exit returned");
    };
    const create_dynamic_process = (replay?: DylinkWorkerSnapshot) => {
      if (!context?.dynamic || !created) throw new Error("dynamic main is not ready");
      const blocked = () => {
        const state = dynamic_process_value(context?.dynamic?.process_state);
        return dynamic_vfork.blocked(context) || (state !== null && state >= 0 && state !== 0);
      };
      let process!: ProcessDylink;
      process = new ProcessDylink({
        main: created,
        memory: context.memory,
        address: context.address,
        maximumPages: context.maximum_pages,
        ...(hostMemoriesForModule ? { hostMemoriesForModule } : {}),
        tableType: context.dynamic.table,
        signatures: context.dynamic.signatures,
        functionMetadata: context.dynamic.functionMetadata,
        tagSignatures: context.dynamic.tagSignatures,
        privateExports: context.dynamic.privateExports,
        userPoll:
          poll2 && poll_thread ? { checkpoint, threadPointer: poll_thread.global } : undefined,
        ...(workerImportHostFunctions.size > 0 ? { workerImportHostFunctions } : {}),
        ...(replay !== undefined ? { replay } : {}),
        ...(replay && context.dynamic.worker_publication
          ? { workerPublicationState: { ...context.dynamic.worker_publication, snapshot: replay } }
          : {}),
        blocked,
        queryBlocked: () => dynamic_vfork.blocked(context),
        beforeInitializeActive: () => current_worker_runtime(process) !== null,
        beforeInitialize: (snapshot, ownerRollback) => {
          current_worker_runtime(process)?.beforeInitialize(snapshot, ownerRollback);
        },
        postThread: () => {
          const state = dynamic_process_value(context?.dynamic?.process_state);
          return state !== null && state >= 0 && state !== 0;
        },
        isControlFlow: control,
        pinFile: (fd, device, inode) =>
          file_kernel(() => kernel_instance.exports.dynamic_file_pin!(fd, device, inode)),
        unpinFile: (id) => file_kernel(() => kernel_instance.exports.dynamic_file_unpin!(id)),
        fatal,
      });
      return process;
    };
    const loader = () => {
      try {
        if (!context.dynamic || !created) throw new Error("dynamic main is not ready");
        if (dynamic) {
          // A replay-unsupported first-thread attempt can retain this valid
          // ProcessDylink while releasing its temporary claim so the legacy
          // clone path remains available. Reclaim before a later dlopen so a
          // clone cannot race a graph mutation.
          if (
            dynamic_process_value(context.dynamic.process_state) === 0 &&
            !claim_dynamic_loader(context.dynamic.process_state)
          ) {
            dynamicError = "dynamic loader initialization is already in progress";
            return null;
          }
          return dynamic;
        }
        if (dynamicBlocked() || !claim_dynamic_loader(context.dynamic.process_state)) {
          if (dynamicError === "Dynamic loader failure")
            dynamicError = "dynamic loader initialization is already in progress";
          return null;
        }
        dynamic = create_dynamic_process();
        return dynamic;
      } catch (error) {
        if (control(error)) throw error;
        return fatal(error);
      }
    };
    const snapshot_error_errno = (error: unknown): number => {
      if (error instanceof DylinkWorkerSnapshotError) {
        if (error.code === "ENOMEM") return 12;
        if (error.code === "EINVAL") return 22;
        return 95;
      }
      if (error instanceof DylinkWorkerChannelError) return Math.abs(error.errno);
      console.error("dynamic Worker graph snapshot failed:", error);
      return 5; // EIO: preserve an actionable diagnostic without admitting a child.
    };
    const prepare_dynamic_thread_snapshot = (): number => {
      let state = dynamic_process_value(context?.dynamic?.process_state);
      if (!context?.dynamic || state === null) return 95;

      let ownsInitialLoaderClaim = false;
      if (state === 0 && typeof kernel_instance.exports.worker_execution_notify === "function") {
        if (claim_dynamic_loader(context.dynamic.process_state)) {
          ownsInitialLoaderClaim = true;
          if (!dynamic) {
            const table = created.exports.__indirect_function_table;
            if (!(table instanceof WebAssembly.Table)) {
              if (!release_dynamic_loader_claim(context.dynamic.process_state)) return 95;
              return 0;
            }

            // ProcessDylink's constructor settles wrappers into the main
            // function table but does not grow a table or write guest memory.
            // Keep the original slots so a constructor failure can restore
            // the pristine no-loader thread path.
            let originalTableSnapshot: ReturnType<typeof snapshot_dynamic_table>;
            try {
              originalTableSnapshot = snapshot_dynamic_table(table, context.dynamic.table.address);
            } catch (error) {
              const released = release_dynamic_loader_claim(context.dynamic.process_state);
              if (control(error)) throw error;
              return released ? 0 : 95;
            }

            const restoreInitialTable = () =>
              restore_dynamic_table(table, context.dynamic!.table.address, originalTableSnapshot);

            dynamicOperationDepth++;
            try {
              dynamic = create_dynamic_process();
            } catch (error) {
              try {
                restoreInitialTable();
              } catch (restoreError) {
                return fatal(
                  new Error("could not restore the main table after loader initialization", {
                    cause: restoreError,
                  }),
                );
              } finally {
                dynamicOperationDepth--;
              }
              const released = release_dynamic_loader_claim(context.dynamic.process_state);
              if (control(error)) throw error;
              return released ? 0 : 95;
            }
            dynamicOperationDepth--;
          }
          state = DYNAMIC_LOADER_CLAIMED;
        } else {
          // If another operation completed or rolled back while this request
          // was reaching the claim, preserve the normal no-replay clone path.
          state = dynamic_process_value(context.dynamic.process_state);
          if (state === null) return 95;
          if (state >= 0) return 0;
          return 95;
        }
      }

      if (state === DYNAMIC_LOADER_CLAIMED) {
        // A claimed loader with no ProcessDylink object is still initializing.
        // The clone gate must not publish a partially constructed graph.
        if (!dynamic) return 95;
        dynamicOperationDepth++;
        try {
          dynamic.discardWorkerPublicationBeforeThreads();
          const publication = dynamic.initializeWorkerPublication(crypto.randomUUID());

          const previousMembership = context.dynamic.worker_membership;
          if (previousMembership) {
            const retireError = retire_worker_membership(previousMembership);
            if (retireError) return -retireError;
            if (worker_checkpoint.membership === previousMembership)
              worker_checkpoint.membership = null;
          }

          const channel = new DylinkWorkerChannel(
            WORKER_CHANNEL_CAPACITY,
            WORKER_CHANNEL_MAX_PARTICIPANTS,
          );
          const registered = channel.register();
          if (!registered.ok) return -registered.errno;
          const membership: WorkerMembership = {
            shared: channel.shared,
            participant: registered.value,
          };

          context.dynamic.worker_snapshot = publication.snapshot;
          context.dynamic.worker_publication = {
            processIdentity: publication.processIdentity,
            generation: publication.generation,
          };
          context.dynamic.worker_membership = membership;
          worker_checkpoint.membership = membership;
        } catch (error) {
          if (
            ownsInitialLoaderClaim &&
            error instanceof DylinkWorkerSnapshotError &&
            error.code === "EOPNOTSUPP"
          ) {
            try {
              dynamic.discardWorkerPublicationBeforeThreads();
            } catch (discardError) {
              return snapshot_error_errno(discardError);
            }
            return release_dynamic_loader_claim(context.dynamic.process_state) ? 0 : 95;
          }
          return snapshot_error_errno(error);
        } finally {
          dynamicOperationDepth--;
        }
        return publish_dynamic_replay_ready(context.dynamic.process_state) ? 0 : 95;
      }

      if (dynamic_process_has_replay(context.dynamic.process_state)) {
        if (!dynamic || context.dynamic.worker_membership === undefined) return 95;
        try {
          const publication = dynamic.getWorkerPublicationState();
          if (!publication) return 95;
          const { snapshot, processIdentity, generation } = publication;
          context.dynamic = {
            ...context.dynamic,
            worker_snapshot: snapshot,
            worker_publication: { processIdentity, generation },
          };
        } catch (error) {
          if (control(error)) throw error;
          return snapshot_error_errno(error);
        }
        return 0;
      }

      // Any nonnegative state without REPLAY_READY means the loader never
      // claimed a graph. This includes a sibling's in-flight first clone, so
      // nested callback creation does not race its success-bit publication.
      if (state >= 0) return 0;
      return 95;
    };
    const finish_syscall = (original: WebAssembly.Instance | null, nr: WasmAddress) => {
      if (instance !== original) {
        call_entry = call_start;
        throw HALT_USER;
      }
      // Publish after TLS installation or clone's pre-callback gettid return.
      // Other startup syscalls may still see the old exec image's TP.
      // Always read the kernel value, never a possibly rejected argument.
      if (nr === 244 || nr === 244n || nr === 178 || nr === 178n) {
        thread_area_cache?.invalidate();
        poll_thread?.refresh();
      }
      if (worker_checkpoint.membership) service_worker_checkpoint_at_boundary();
    };
    const ordinary_syscall = <T>(nr: WasmAddress, invoke: () => T): T => {
      const original = instance;
      const result = fork ? fork.kernelCall(invoke) : invoke();
      finish_syscall(original, nr);
      return result;
    };
    const clone_syscall =
      (layout: CloneSyscallLayout) =>
      (nr: WasmAddress, args: WasmAddress[], kernelInvoke: () => WasmAddress) => {
        const strict = kernel_instance.exports.seccomp_strict?.() === 1;
        const clone = nr === 220 || nr === 220n;
        const dynamicVfork =
          Boolean(context.dynamic) &&
          !strict &&
          clone &&
          dynamic_vfork_allowed({
            context,
            loaderCreated: dynamic !== undefined,
            layout,
            number: nr,
            args,
            signalDepth: signal_depth,
            callEntryIsStart: call_entry === call_start || call_entry === thread_entry,
            dynamicOperationDepth,
            pending: dynamic_vfork.pending,
          });
        const dynamicThread =
          Boolean(context.dynamic) &&
          !strict &&
          !dynamicVfork &&
          dynamic_thread_clone_allowed({
            context,
            layout,
            number: nr,
            args,
            signalDepth: signal_depth,
            callEntryIsNormal: call_entry === call_start || call_entry === thread_entry,
            dynamicOperationDepth,
            vforkPending: dynamic_vfork.pending,
            sharedMemory:
              typeof SharedArrayBuffer !== "undefined" &&
              context.memory.buffer instanceof SharedArrayBuffer,
          });
        const dynamicCopy =
          !strict &&
          !dynamicVfork &&
          !dynamicThread &&
          dynamic_process_copy_allowed({
            context,
            layout,
            number: nr,
            args,
            signalDepth: signal_depth,
            callEntryIsNormal: call_entry === call_start || call_entry === thread_entry,
            dynamicOperationDepth,
            vforkPending: dynamic_vfork.pending,
          });
        let vforkSnapshot: DylinkWorkerSnapshot | undefined;
        if (dynamicVfork) {
          if (dynamic) {
            const publication = dynamic.getWorkerPublicationState();
            const reusableSnapshot = publication?.snapshot ?? context.dynamic?.worker_snapshot;
            if (reusableSnapshot) {
              vforkSnapshot = reusableSnapshot;
            } else {
              try {
                // The suspended parent retains its shared memory and file pins.
                // Export before marking vfork pending, while the loader is idle.
                vforkSnapshot = dynamic.runAtWorkerCheckpoint(() =>
                  dynamic!.exportWorkerSnapshot(),
                );
              } catch (error) {
                if (control(error)) throw error;
                const errno = snapshot_error_errno(error);
                return kernel_address === "i64" ? -BigInt(errno) : -errno;
              }
            }
          } else {
            vforkSnapshot = context.dynamic?.worker_snapshot;
          }
        }
        let copyContext: UserContext | null = null;
        if (dynamicCopy) {
          try {
            let snapshot: DylinkWorkerSnapshot | undefined;
            if (dynamic) {
              snapshot = dynamic.runAtWorkerCheckpoint(() => {
                const publication = dynamic!.getWorkerPublicationState();
                return publication?.snapshot ?? dynamic!.exportWorkerSnapshot();
              });
              // A copied loader retains the same opaque pin IDs in a distinct
              // mm. Older kernels reset that reference table on private clone.
              if (
                snapshot.files.length !== 0 &&
                kernel_instance.exports.dynamic_file_copy_abi?.() !== 1
              )
                return kernel_address === "i64" ? -95n : -95;
            } else if (dynamic_process_value(context.dynamic?.process_state) !== 0) {
              return kernel_address === "i64" ? -95n : -95;
            }
            copyContext = create_dynamic_process_copy_context(context, snapshot);
          } catch (error) {
            if (control(error)) throw error;
            const errno = snapshot_error_errno(error);
            return kernel_address === "i64" ? -BigInt(errno) : -errno;
          }
        }
        if (dynamicThread) {
          const error = prepare_dynamic_thread_snapshot();
          if (error) return kernel_address === "i64" ? -BigInt(error) : -error;
        }
        // Strict seccomp always reaches the actual kernel entry first. Outside
        // strict mode, dynamic images select callback vfork, shared pthread,
        // or a private process copy. Linux validates the remaining clone ABI.
        if (context.dynamic && !strict && !dynamicVfork && !dynamicThread && !dynamicCopy)
          return kernel_address === "i64" ? -95n : -95;
        const original_instance = instance;
        const invoke = () => {
          if (copyContext) {
            process_copy_context = copyContext;
            try {
              return kernelInvoke();
            } finally {
              process_copy_context = null;
            }
          }
          if (dynamicVfork) return dynamic_vfork.run(kernelInvoke, vforkSnapshot);
          if (dynamicThread)
            return run_dynamic_thread_clone(
              context?.dynamic?.process_state,
              kernel_address,
              kernelInvoke,
            );
          return kernelInvoke();
        };
        const ret = dispatch_fork_syscall(
          fork,
          nr,
          args,
          signal_depth === 0 && call_entry === call_start,
          invoke,
          layout,
          strict,
        );
        finish_syscall(original_instance, nr);
        return ret;
      };
    const imports_syscall_flags = module_imports_syscall_flags(context.module);
    const syscall = (layout: CloneSyscallLayout) => {
      const clone = clone_syscall(layout);
      const slow = (
        nr: WasmAddress,
        arg0: WasmAddress,
        arg1: WasmAddress,
        arg2: WasmAddress,
        arg3: WasmAddress,
        arg4: WasmAddress,
        arg5: WasmAddress,
      ) => {
        if (worker_checkpoint.membership) service_worker_checkpoint_at_boundary();
        const invoke = () =>
          enter_kernel(() =>
            kernel_instance.exports.syscall(nr, arg0, arg1, arg2, arg3, arg4, arg5),
          );
        // Only clone and clone3 can be handled by a host adapter. All other
        // calls go straight to Linux, including its ptrace and seccomp checks.
        if (nr === 220 || nr === 220n || nr === 435 || nr === 435n) {
          return clone(nr, [arg0, arg1, arg2, arg3, arg4, arg5], invoke);
        }
        return ordinary_syscall(nr, invoke);
      };
      const rawSyscall = (() => {
        if (kernel_address !== "i64") return slow;
        if (!uses_fork_continuation(context.module)) {
          const directFrame = direct_kernel_frame64(kernel_instance.exports);
          if (directFrame) {
            const directV2 = kernel_instance.exports.syscall_direct;
            const setRefresh = kernel_instance.exports.direct_syscall_set_refresh_gettid;
            if (
              typeof directV2 === "function" &&
              should_use_direct_syscall_flags(layout, imports_syscall_flags, true)
            ) {
              current_direct_slow = slow;
              if (typeof setRefresh === "function") setRefresh(poll_thread !== undefined ? 1 : 0);
              return directV2;
            }
            const kernelFast0 =
              typeof kernel_instance.exports.syscall_fast0 === "function"
                ? (kernel_instance.exports.syscall_fast0 as (nr: bigint) => bigint)
                : undefined;
            const kernelTryLeaf0 =
              typeof kernel_instance.exports.syscall_try_leaf0 === "function"
                ? (kernel_instance.exports.syscall_try_leaf0 as (nr: bigint) => bigint)
                : undefined;
            const kernelFast3 =
              typeof kernel_instance.exports.syscall_fast3 === "function"
                ? (kernel_instance.exports.syscall_fast3 as (
                    nr: bigint,
                    arg0: bigint,
                    arg1: bigint,
                    arg2: bigint,
                  ) => bigint)
                : undefined;
            const vdsoClockMonoNs =
              typeof kernel_instance.exports.vdso_clock_mono_ns === "function"
                ? (kernel_instance.exports.vdso_clock_mono_ns as () => bigint)
                : undefined;
            const direct = bind_direct_syscall64({
              kernel: kernel_instance.exports.syscall,
              kernelFast0,
              kernelTryLeaf0,
              kernelFast3,
              vdsoClockMonoNs,
              userMemory: context.memory,
              slow,
              ...directFrame,
              joined: worker_checkpoint.joinedGlobal,
              refreshGettid: poll_thread !== undefined,
            });
            if (direct) return direct;
          }
        }
        return bind_syscall64(
          kernel_instance.exports.syscall,
          slow,
          (nr, invoke) => {
            if (worker_checkpoint.membership) service_worker_checkpoint_at_boundary();
            ordinary_syscall(nr, invoke);
          },
          (invoke) => bind_kernel_syscall64(kernel_instance.exports, invoke),
        );
      })();
      if (workerImportSyscallHooks.length === 0 && workerImportBeforeSyscallHooks.length === 0) {
        return rawSyscall;
      }
      const hookedSyscall = (
        nr: WasmAddress,
        a0: WasmAddress,
        a1: WasmAddress,
        a2: WasmAddress,
        a3: WasmAddress,
        a4: WasmAddress,
        a5: WasmAddress,
      ): WasmAddress => {
        const n = Number(nr);
        const origA0 = normalize_syscall_hook_arg(a0);
        const origA1 = normalize_syscall_hook_arg(a1);
        const origA2 = normalize_syscall_hook_arg(a2);
        const origA3 = normalize_syscall_hook_arg(a3);
        const origA4 = normalize_syscall_hook_arg(a4);
        const origA5 = normalize_syscall_hook_arg(a5);
        let curA0 = origA0;
        let curA1 = origA1;
        let curA2 = origA2;
        let curA3 = origA3;
        let curA4 = origA4;
        let curA5 = origA5;
        let callA0 = a0;
        let callA1 = a1;
        let callA2 = a2;
        let callA3 = a3;
        let callA4 = a4;
        let callA5 = a5;
        for (const beforeHook of workerImportBeforeSyscallHooks) {
          const before = beforeHook(n, curA0, curA1, curA2, curA3, curA4, curA5);
          if (before && before.returnValue !== undefined) {
            return kernel_address === "i64" ? before.returnValue : Number(before.returnValue);
          }
          if (before && before.args) {
            curA0 = before.args[0];
            curA1 = before.args[1];
            curA2 = before.args[2];
            curA3 = before.args[3];
            curA4 = before.args[4];
            curA5 = before.args[5];
            const toWord = (v: bigint) => (kernel_address === "i64" ? v : Number(v));
            callA0 = toWord(curA0);
            callA1 = toWord(curA1);
            callA2 = toWord(curA2);
            callA3 = toWord(curA3);
            callA4 = toWord(curA4);
            callA5 = toWord(curA5);
          }
        }
        let res = (rawSyscall as (...args: WasmAddress[]) => WasmAddress)(
          nr,
          callA0,
          callA1,
          callA2,
          callA3,
          callA4,
          callA5,
        );
        let r = normalize_syscall_hook_result(res);
        for (const hook of workerImportSyscallHooks) {
          const override = hook(n, origA0, origA1, origA2, r, origA3, origA4, origA5);
          if (typeof override === "bigint") {
            r = override;
            res = kernel_address === "i64" ? r : Number(r);
          }
        }
        return res;
      };
      return workerImportSyscallFilterNumbers !== null
        ? bind_syscall_hook_filter(
            kernel_address,
            rawSyscall,
            hookedSyscall as typeof rawSyscall,
            workerImportSyscallFilterNumbers,
          )
        : (hookedSyscall as typeof rawSyscall);
    };
    const checkpoint = () => {
      if (!created) return -95;
      if (fork && !fork.userPollAllowed(signal_depth !== 0)) return 0;
      if (worker_checkpoint.membership) service_worker_checkpoint_at_boundary();
      const before = instance;
      const invoke = () =>
        call_user_poll(
          kernel_instance.exports,
          created.exports,
          context.memory,
          kernel_address,
          dynamicOperationDepth !== 0,
          signal_depth !== 0,
        );
      const result = fork ? fork.kernelCall(invoke) : invoke();
      if (instance !== before) {
        call_entry = call_start;
        throw HALT_USER;
      }
      return result;
    };
    const poll_needed =
      typeof kernel_instance.exports.user_poll_needed === "function" &&
      kernel_instance.exports.user_poll_needed.length === 0
        ? kernel_instance.exports.user_poll_needed
        : () => 1;
    const vfs_write_seq_read =
      typeof kernel_instance.exports.vfs_write_seq === "function" &&
      kernel_instance.exports.vfs_write_seq.length === 0
        ? kernel_instance.exports.vfs_write_seq
        : () => 0n;
    const vfs_ino_seq_read =
      typeof kernel_instance.exports.vfs_ino_write_seq === "function" &&
      kernel_instance.exports.vfs_ino_write_seq.length === 1
        ? kernel_instance.exports.vfs_ino_write_seq
        : () => -1n;
    const vfs_ino_dirty_read =
      typeof kernel_instance.exports.vfs_ino_dirty_span === "function" &&
      kernel_instance.exports.vfs_ino_dirty_span.length === 2
        ? kernel_instance.exports.vfs_ino_dirty_span
        : () => -1n;
    try {
      const liveImports: WebAssembly.Imports = {
        linux_user_poll: poll_thread
          ? { checkpoint, poll_needed, thread_pointer: poll_thread.global }
          : { checkpoint, poll_needed },
        linux_vfs_seq: {
          read: vfs_write_seq_read,
          ino_seq: vfs_ino_seq_read,
          ino_dirty: vfs_ino_dirty_read,
        },
        linux_dlopen: {
          abi: () => 1,
          link_map_abi: () => 1,
          open: (path: WasmAddress, flags: number) =>
            dynamic_operation(() => {
              const runtime = current_worker_runtime();
              if (runtime && signal_depth === 0 && !dynamic_vfork.blocked(context))
                return runtime.open(path, flags);
              return loader()?.open(path, flags) ?? wasm_address_from_number(0, kernel_address);
            }),
          symbol: (handle: WasmAddress, name: WasmAddress) =>
            dynamic_operation(
              () => loader()?.symbol(handle, name) ?? wasm_address_from_number(0, kernel_address),
            ),
          address: (pointer: WasmAddress, info: WasmAddress) =>
            dynamic_operation(() => loader()?.address(pointer, info) ?? 0),
          valid: (handle: WasmAddress) =>
            dynamic_operation(() => {
              if (dynamic) return dynamic.valid(handle);
              if (!dynamicBlocked()) dynamicError = "Invalid dynamic library handle";
              return 0;
            }),
          error: (pointer: WasmAddress, size: WasmAddress) =>
            dynamic_operation(() => {
              if (dynamic) return dynamic.error(pointer, size);
              dynamicBlocked();
              return context ? write_dynamic_error(pointer, size) : -14;
            }),
        },
        env: { memory: context.memory },
        linux_fork: {
          checkpoint: (descriptor: WasmAddress) => {
            const word = (n: number): WasmAddress => (kernel_address === "i64" ? BigInt(n) : n);
            return dispatch_fork_checkpoint(
              fork,
              descriptor,
              signal_depth === 0 && call_entry === call_start,
              () =>
                enter_kernel(() =>
                  kernel_instance.exports.syscall(
                    word(220),
                    word(0),
                    word(0),
                    word(17),
                    word(0),
                    word(0),
                    word(0),
                  ),
                ),
              kernel_instance.exports.seccomp_strict?.() === 1,
            );
          },
        },
        linux_mmap_init: {
          copy: (to: WasmAddress, length: WasmAddress) =>
            mmap_copy.copy(context.memory, to, length),
        },
        linux: {
          syscall: syscall("callback"),
          syscall_flags: syscall("flags"),
          get_thread_area: !uses_fork_continuation(context.module)
            ? poll_thread
              ? poll_thread.bindGetThreadArea(kernel_instance.exports.get_thread_area)
              : thread_area_cache!.get
            : () => {
                const value = fork ? fork.kernelCall(read_thread_area) : read_thread_area();
                poll_thread?.publish(value);
                return value;
              },
          copy_siginfo: (to: WasmAddress) => {
            const invoke = () => kernel_leaf(() => kernel_instance.exports.copy_siginfo(to));
            const result = fork ? fork.kernelCall(invoke) : invoke();
            const current = siginfo_copy_results.length - 1;
            if (current >= 0) siginfo_copy_results[current] = result;
            return result;
          },
        },
        linux_signal: {
          finish(stack: WasmAddress, mask: WasmAddress) {
            const invoke = () =>
              kernel_leaf(() => kernel_instance.exports.finish_signal_frame?.(stack, mask) ?? -95);
            const result = fork ? fork.kernelCall(invoke) : invoke();
            const current = siginfo_copy_results.length - 1;
            if (current >= 0 && result < 0 && result !== -95)
              siginfo_copy_results[current] = result;
            return result;
          },
          frame(stack: WasmAddress, mask: WasmAddress) {
            const invoke = () =>
              kernel_leaf(() => kernel_instance.exports.copy_signal_frame?.(stack, mask) ?? -95);
            const result = fork ? fork.kernelCall(invoke) : invoke();
            const current = siginfo_copy_results.length - 1;
            if (current >= 0 && result < 0 && result !== -95)
              siginfo_copy_results[current] = result;
            return result;
          },
        },
        linux_signal_syscall: {
          abi: () =>
            typeof kernel_instance.exports.copy_signal_syscall === "function" &&
            typeof kernel_instance.exports.finish_signal_syscall === "function"
              ? 1
              : 0,
          frame(address: WasmAddress) {
            const invoke = () =>
              kernel_leaf(() => kernel_instance.exports.copy_signal_syscall?.(address) ?? -95);
            return fork ? fork.kernelCall(invoke) : invoke();
          },
          finish(address: WasmAddress) {
            const invoke = () =>
              kernel_leaf(() => kernel_instance.exports.finish_signal_syscall?.(address) ?? -95);
            return fork ? fork.kernelCall(invoke) : invoke();
          },
        },
        linux_signal_cancel: { abi: () => 1 },
        ...workerImportImports,
      };
      if (pre) {
        pre.holder.bind(liveImports);
        created = pre.instance;
      } else {
        created = new WebAssembly.Instance(context.module, liveImports);
      }
    } catch (error) {
      if (pre) {
        pre.holder.unbind();
        pre.retire?.();
      } else {
        retireWorkerImports?.();
      }
      throw error;
    }
    const activeRetire = pre ? pre.retire : retireWorkerImports;
    if (activeRetire) {
      active_worker_import_retirements.add(activeRetire);
      workerImportRetirements.set(created, activeRetire);
    }
    const resolvers = pre
      ? pre.resolvers
      : workerImportAdapters.flatMap((adapter) =>
          typeof adapter.resolveTableFunction === "function"
            ? [adapter.resolveTableFunction.bind(adapter)]
            : [],
        );
    if (resolvers.length > 0) {
      workerImportTableResolvers.set(created, resolvers);
    }
    if (!pre) {
      for (const adapter of workerImportAdapters) {
        adapter.onInstantiated?.(created);
      }
    }
    if (
      context.dynamic?.worker_snapshot !== undefined &&
      context.dynamic.vfork_child !== true
    ) {
      // A shared callback Worker gets a new module instance, table, and loader
      // object. Reconstruct the published graph before the kernel makes its
      // callback runnable; the snapshot is clone-safe and contains no shared
      // data writes, constructors, or relocations to replay.
      // A callback-vfork child has dynamic loading blocked until execve/_exit,
      // so skip eager snapshot replay (~26-41 ms) on the vfork critical path.
      dynamic = create_dynamic_process(context.dynamic.worker_snapshot);
      context.dynamic.worker_snapshot = dynamic.copyInitialWorkerReplay();
    }
    if (module_has_import_namespace(context.module, "linux_user_poll")) {
      const abi = created.exports.__wasm_user_poll_abi;
      assert(
        typeof abi === "function" && abi.length === 0 && abi() === (poll2 ? 2 : 1),
        "invalid compiler user poll execution ABI",
      );
    }
    if (poll_thread) poll_threads.set(created, poll_thread);
    maintenanceReady = true;
    return created;
  }

  function instantiate(fresh_memory: boolean): void {
    if (fresh_memory) {
      assert(pending);
      const retirementError = cleanup_active_worker_membership();
      if (retirementError) {
        terminate_for_membership_retirement(retirementError);
        throw HALT_KERNEL;
      }
      // No accessor may reach the previous memory during image startup.
      access.reset();
      context = pending;
      pending = null;
      worker_checkpoint.membership = context.dynamic?.worker_membership ?? null;
      service_worker_membership = undefined;
      service_worker_checkpoint = undefined;
      service_worker_kernel_checkpoint = undefined;
      call_entry = call_start;
      thread_entry = undefined;
    }

    assert(context);
    const previousWorkerInstance = fresh_memory ? instance : undefined;
    instance = create_instance(context);
    access.bind(context.memory, instance.exports.__stack_pointer);
    if (previousWorkerInstance) {
      const retire = workerImportRetirements.get(previousWorkerInstance);
      workerImportRetirements.delete(previousWorkerInstance);
      retire?.();
    }
    fork = uses_fork_continuation(context.module)
      ? new ForkContinuation(
          instance,
          context.memory,
          context.address,
          profile ? () => profile.childRewound() : undefined,
          get_kernel_instance().exports.fork_worker_abort_abi?.() === 1,
          get_kernel_instance().exports.native_clone3_fork_abi?.() === 1,
          () => {
            assert(instance && context && fork);
            const before = instance;
            const result = fork.kernelCall(() =>
              call_fork_child_return(
                get_kernel_instance().exports,
                before.exports,
                context!.memory,
                kernel_address,
              ),
            );
            if (instance !== before) {
              call_entry = call_start;
              throw HALT_USER;
            }
            assert(result === 0, `fork child return work failed (${result})`);
          },
        )
      : null;
  }

  const result: ReturnType<typeof user_imports> = {
    imports_brk: {
      layout(destination) {
        if (!instance || !context) return -38;
        if (context.address !== kernel_address) return -95;
        return user_callback(() =>
          user_brk_layout(
            instance!.exports,
            context!.memory,
            context!.address,
            kernel_memory,
            destination,
          ),
        );
      },
      update(requested) {
        if (!instance || !context || context.address !== kernel_address)
          return kernel_address === "i64" ? -38n : -38;
        return user_callback(() => user_brk_update(instance!.exports, context!.address, requested));
      },
    },
    imports_fork: {
      entry() {
        const entry =
          signal_depth === 0 && fork?.nativeClone3EntryAllowed()
            ? context?.fork_continuation?.entry
            : undefined;
        return entry === undefined
          ? kernel_address === "i64"
            ? 0n
            : 0
          : wasm_address_from_number(wasm_pointer_to_number(entry), kernel_address);
      },
    },
    imports_syscall: {
      slow(nr, arg0, arg1, arg2, arg3, arg4, arg5) {
        if (!current_direct_slow) return kernel_address === "i64" ? -38n : -38;
        return current_direct_slow(nr, arg0, arg1, arg2, arg3, arg4, arg5);
      },
    },
    get context() {
      const base = process_copy_context ?? dynamic_vfork.context(context);
      if (base && instance && !base.dynamic?.vfork_child) {
        try {
          const wipeRanges = read_fork_wipe_ranges(instance.exports, base.memory, base.address);
          if (wipeRanges.length > 0) {
            return { ...base, fork_wipe_ranges: wipeRanges };
          }
        } catch {
          /* Leave malformed descriptor validation to child applyForkAdvice(). */
        }
      }
      return base;
    },
    workerCheckpoint() {
      return service_worker_kernel_checkpoint?.() ?? 0;
    },
    prepare() {
      if (parent) instantiate(false);
    },
    applyForkAdvice(alreadyWipedRanges) {
      if (!instance || !context) throw new Error("fork memory advice has no child instance");
      apply_fork_memory_advice(instance.exports, context.memory, context.address, alreadyWipedRanges);
    },
    imports: {
      // program management:
      compile_cache_lookup(
        dev,
        ino,
        size,
        mtime_sec,
        mtime_nsec,
        ctime_sec,
        ctime_nsec,
        image_offset,
        maximum_memory_pages,
      ) {
        pending_module_bytes = null;
        const stalePreinst = pending?.preinstantiated as PreinstantiatedExecSlot | undefined;
        if (stalePreinst) {
          stalePreinst.holder.unbind();
          stalePreinst.retire?.();
        }
        pending = null;
        pending_file_key = null;
        const canUseExecCache = !workerImportProviders.some(
          (p) => typeof p.provider.transformModule === "function",
        );
        if (!canUseExecCache) return 0;
        const fileKey = formatExecFileCacheKey({
          addressWidth: kernel_address,
          dev: BigInt(dev),
          ino: BigInt(ino),
          size: BigInt(size),
          mtimeSec: BigInt(mtime_sec),
          mtimeNsec: mtime_nsec >>> 0,
          ctimeSec: BigInt(ctime_sec),
          ctimeNsec: ctime_nsec >>> 0,
          imageOffset: BigInt(image_offset),
        });
        const cachedRecord = execFileCache.get(fileKey);
        if (!cachedRecord) {
          pending_file_key = fileKey;
          return 0;
        }
        const { digestKey, entry: cached } = cachedRecord;
        const maximum = resolveExecMemoryMaximum(
          cached.minimum,
          cached.rawMaximum,
          maximum_memory_pages,
        );
        if (maximum < 0) return maximum; // -ENOMEM
        const claimed = standbyExecSlot.claim(digestKey, maximum);
        const claimedPreinst = claimed?.value;
        let allocated: ReturnType<typeof allocate_shared_memory>;
        if (claimedPreinst) {
          allocated = {
            memory: claimedPreinst.memory,
            maximum_pages: claimedPreinst.maximumPages,
            address: kernel_address,
          };
        } else {
          try {
            allocated = allocate_shared_memory(cached.minimum, maximum, undefined, kernel_address);
          } catch {
            return -12; // out of memory
          }
        }
        const dynamic = cached.dynamicTemplate
          ? {
              ...cloneDynamicTemplate(cached.dynamicTemplate),
              process_state: create_dynamic_process_state(),
              active_workers: create_dynamic_active_workers(),
            }
          : undefined;
        pending = {
          module: cached.module,
          ...allocated,
          ...(claimedPreinst ? { preinstantiated: claimedPreinst } : {}),
          ...(dynamic ? { dynamic } : {}),
        };
        return 1;
      },
      compile_begin(size) {
        pending_module_bytes = null;
        const stalePreinst = pending?.preinstantiated as PreinstantiatedExecSlot | undefined;
        if (stalePreinst) {
          stalePreinst.holder.unbind();
          stalePreinst.retire?.();
        }
        pending = null;
        const requested = size >>> 0;
        if (requested > MAX_EXEC_MODULE_BYTES) return -12; // out of memory
        try {
          pending_module_bytes = new Uint8Array(requested);
          return 0;
        } catch {
          return -12; // out of memory
        }
      },
      compile_write(buf, offset, size) {
        return write_exec_image(pending_module_bytes, kernel_memory, buf, offset, size);
      },
      compile_end(maximum_memory_pages) {
        const bytes = pending_module_bytes;
        const fileKey = pending_file_key;
        pending_module_bytes = null;
        pending_file_key = null;
        if (!bytes) return -22; // invalid argument

        const rlimit_pages = maximum_memory_pages >>> 0;
        let module!: WebAssembly.Module;
        let minimum = 0;
        let maximum = 0;
        let dynamic: UserContext["dynamic"];
        let contextTransformMeta: Map<string, unknown> | undefined;
        let contextExecSab: SharedArrayBuffer | undefined;
        const canUseExecCache = !workerImportProviders.some(
          (p) => typeof p.provider.transformModule === "function",
        );
        const cacheKey = canUseExecCache ? `${kernel_address}:${digestBytes(bytes)}` : "";
        const cached = canUseExecCache ? execModuleCache.get(cacheKey) : undefined;
        let claimedPreinst: PreinstantiatedExecSlot | undefined;
        if (cached && cached.byteLength === bytes.byteLength) {
          execModuleCache.delete(cacheKey);
          execModuleCache.set(cacheKey, cached);
          if (fileKey) {
            execFileCache.set(fileKey, { digestKey: cacheKey, entry: cached });
            try {
              postMessage({
                type: "exec_module_cache_put",
                key: cacheKey,
                entry: cached,
                fileKey,
              });
            } catch {
              // Cross-worker cache sharing is strictly best-effort.
            }
          }
          module = cached.module;
          minimum = cached.minimum;
          maximum = Math.min(cached.rawMaximum, rlimit_pages);
          const claimed = standbyExecSlot.claim(cacheKey, maximum);
          if (claimed) claimedPreinst = claimed.value;
          if (cached.dynamicTemplate) {
            dynamic = {
              ...cloneDynamicTemplate(cached.dynamicTemplate),
              process_state: create_dynamic_process_state(),
              active_workers: create_dynamic_active_workers(),
            };
          }
        } else {
        try {
          const globals: WasmGlobalImport[] = [];
          const memories = read_wasm_memories(bytes, globals);
          const memory_import = user_memory_import(memories, kernel_address);
          if (!memory_import || !user_poll_globals_supported(globals, kernel_address)) return -8; // exec format error

          module = new WebAssembly.Module(bytes);
          const dynamic_profile = module_has_import_namespace(module, "linux_dlopen");
          if (dynamic_profile) {
            if (uses_fork_continuation(module)) return -8;
            if (get_kernel_instance().exports.dynamic_file_pin_abi?.() !== 1) return -8;
          }
          if (
            !user_module_imports_supported(module, workerFunctionImportKeys) ||
            !user_function_imports_supported(bytes, kernel_address, true, workerImportFunctions) ||
            !fork_continuation_exports_supported(module)
          ) {
            return -8; // exec format error
          }
          if (
            uses_fork_continuation(module) &&
            !fork_child_return_supported(get_kernel_instance().exports)
          )
            return -8;
          if (module_has_import_namespace(module, "linux_user_poll")) {
            const exports = get_kernel_instance().exports;
            if (
              typeof exports.user_poll !== "function" ||
              exports.user_poll.length !== 0 ||
              typeof exports.user_context !== "function"
            )
              return -8;
          }

          minimum = Number(memory_import.type.minimum);
          const rawMaximum = Number(memory_import.type.maximum);
          maximum = Math.min(rawMaximum, rlimit_pages);
          let finalBytes: Uint8Array<ArrayBuffer> = bytes as Uint8Array<ArrayBuffer>;
          let dynamicTemplate: ExecModuleCacheEntry["dynamicTemplate"] | undefined;
          if (dynamic_profile) {
            const table = read_wasm_main_table(bytes);
            const metadata = prepare_dylink_call_metadata(bytes, true);
            finalBytes = metadata.bytes as Uint8Array<ArrayBuffer>;
            dynamicTemplate = {
              table,
              signatures: metadata.signatures.exports,
              tagSignatures: metadata.signatures.tagExports,
              functionMetadata: metadata.functions,
              privateExports: metadata.privateExports,
            };
            dynamic = {
              ...dynamicTemplate,
              process_state: create_dynamic_process_state(),
              active_workers: create_dynamic_active_workers(),
            };
          }
          let transformMeta: Map<string, unknown> | undefined;
          let transformed = false;
          for (const { id, provider } of workerImportProviders) {
            if (typeof provider.transformModule !== "function") continue;
            const out = provider.transformModule(finalBytes, {
              dynamic: Boolean(dynamic_profile),
              address: kernel_address,
            });
            if (out instanceof Uint8Array) {
              finalBytes = out.slice();
              transformed = true;
            } else if (out && out.wasmBytes instanceof Uint8Array) {
              finalBytes = out.wasmBytes.slice();
              transformed = true;
              if (out.execSab instanceof SharedArrayBuffer) {
                contextExecSab = out.execSab;
              }
              if (out.meta !== undefined) {
                transformMeta ??= new Map();
                transformMeta.set(id, out.meta);
              }
            }
          }
          if (dynamic_profile || transformed) {
            module = new WebAssembly.Module(finalBytes);
          }
          if (transformMeta) {
            contextTransformMeta = transformMeta;
          }
          if (canUseExecCache && bytes.byteLength <= EXEC_MODULE_CACHE_MAX_BYTES) {
            const existing = execModuleCache.get(cacheKey);
            if (existing) {
              execModuleCache.delete(cacheKey);
              execModuleCacheBytes -= existing.byteLength;
            }
            evictExecModuleCache(bytes.byteLength);
            const cacheEntry: SharedExecModuleEntry = {
              byteLength: bytes.byteLength,
              module,
              minimum,
              rawMaximum,
              hasStartSection: wasmModuleHasStartSection(bytes),
              dynamicTemplate,
            };
            execModuleCache.set(cacheKey, cacheEntry);
            execModuleCacheBytes += bytes.byteLength;
            if (fileKey) execFileCache.set(fileKey, { digestKey: cacheKey, entry: cacheEntry });
            try {
              postMessage({
                type: "exec_module_cache_put",
                key: cacheKey,
                entry: cacheEntry,
                ...(fileKey ? { fileKey } : {}),
              });
            } catch {
              // Cross-worker cache sharing is strictly best-effort.
            }
          }
        } catch {
          return -8; // exec format error
        }
        }

        if (maximum < minimum) {
          claimedPreinst?.holder.unbind();
          claimedPreinst?.retire?.();
          return -12; // out of memory
        }

        let allocated: ReturnType<typeof allocate_shared_memory>;
        if (claimedPreinst) {
          allocated = {
            memory: claimedPreinst.memory,
            maximum_pages: claimedPreinst.maximumPages,
            address: kernel_address,
          };
        } else {
          try {
            allocated = allocate_shared_memory(minimum, maximum, undefined, kernel_address);
          } catch {
            return -12; // out of memory
          }
        }

        const next_context = {
          module,
          ...allocated,
          ...(claimedPreinst ? { preinstantiated: claimedPreinst } : {}),
          ...(dynamic ? { dynamic } : {}),
          ...(contextTransformMeta ? { transformMeta: contextTransformMeta } : {}),
          ...(contextExecSab ? { execSab: contextExecSab } : {}),
        };
        pending = next_context;
        return 0;
      },
      compile_abort() {
        pending_module_bytes = null;
        pending_file_key = null;
        standbyExecSlot.clear();
        const abortedPreinst = pending?.preinstantiated as PreinstantiatedExecSlot | undefined;
        if (abortedPreinst) {
          abortedPreinst.holder.unbind();
          abortedPreinst.retire?.();
        }
        pending = null;
      },
      instantiate(fresh_memory) {
        user_callback(() => instantiate(Boolean(fresh_memory)));
      },
      call() {
        for (;;) {
          try {
            register_remote_memory();
            call_entry();
            if (fork?.unwinding()) {
              assert(context);
              const continuation = fork;
              resume_fork_parent(
                context,
                continuation,
                fork_signal_test
                  ? () =>
                      continuation.kernelCall(() =>
                        inject_saved_fork_signal(
                          get_kernel_instance().exports.syscall,
                          kernel_address,
                        ),
                      )
                  : undefined,
                fork_resume_signal_test
                  ? () =>
                      continuation.kernelCall(() =>
                        inject_resume_fork_signal(
                          get_kernel_instance().exports.syscall,
                          kernel_address,
                        ),
                      )
                  : undefined,
              );
            }
          } catch (error) {
            recover_unwound_kernel_frame(get_kernel_instance().exports, error);
            if (error === HALT_USER) continue;
            if (error === HALT_KERNEL) throw error;
            console.error("error running user module:", error);
            return;
          }
        }
      },
      switch_entry(fn, arg) {
        return user_callback(() => {
          // This is called if this thread was created by a clone call,
          // so its entrypoint is a user-specified function.
          // The worker prepares an instance sharing the parent's user context
          // before the kernel enters this callback.

          assert(parent);

          if (context?.fork_continuation) {
            const snapshot = context.fork_continuation;
            assert(
              fork && snapshot.entry === fn && (arg === 0 || arg === 0n),
              "invalid fork child entry",
            );
            if (fork_child_signal_test) {
              const continuation = fork;
              // switch_entry is still a kernel startup callback. Defer all test
              // syscalls until the regular user.call boundary, before rewinding.
              call_entry = () => {
                assert(context && context.fork_continuation === snapshot);
                resume_fork_child(context, continuation, () =>
                  continuation.kernelCall(() =>
                    inject_child_fork_signal(get_kernel_instance().exports.syscall, kernel_address),
                  ),
                );
                call_entry = call_start;
                call_start();
              };
              return;
            }
            if (profile) profile.prepareChild(() => fork!.resumeChild(snapshot));
            else fork.resumeChild(snapshot);
            delete context.fork_continuation;
            call_entry = call_start;
            return;
          }

          const callback_entry = () => {
            assert(instance);

            const { __indirect_function_table } = instance.exports;
            assert(
              __indirect_function_table instanceof WebAssembly.Table,
              "Invalid function table",
            );

            const f = resolve_user_table_fn(instance, __indirect_function_table, fn);
            assert(typeof f === "function" && f.length === 1, "Invalid function signature");

            f(arg);

            // throw new Error("thread entrypoint reached the end without exiting");
            console.warn("thread entrypoint reached the end without exiting");
          };
          thread_entry = callback_entry;
          call_entry = callback_entry;
        });
      },

      // signal handling:
      call_signal_handler(fn, sig) {
        assert(instance);
        register_remote_memory();

        const { __indirect_function_table } = instance.exports;
        assert(__indirect_function_table instanceof WebAssembly.Table, "Invalid function table");

        const f = resolve_user_table_fn(instance, __indirect_function_table, fn);
        assert(typeof f === "function" && f.length === 1, "Invalid function signature");

        signal_depth++;
        try {
          call_signal_callback(
            () => call_plain_signal_handler(instance!.exports, fn, sig, () => f(sig)),
            () => kernel_leaf(() => get_kernel_instance().exports.clear_siginfo()),
            HALT_KERNEL,
          );
        } catch (error) {
          if (signal_depth === 1) recover_unwound_kernel_frame(get_kernel_instance().exports, error);
          throw error;
        } finally {
          signal_depth--;
        }
      },
      call_siginfo_handler(trampoline, fn, sig) {
        assert(instance);
        register_remote_memory();

        const { __indirect_function_table } = instance.exports;
        assert(__indirect_function_table instanceof WebAssembly.Table, "Invalid function table");

        const f = resolve_user_table_fn(instance, __indirect_function_table, trampoline);
        assert(typeof f === "function" && f.length === 2, "Invalid siginfo trampoline");

        siginfo_copy_results.push(null);
        signal_depth++;
        try {
          return call_signal_callback(
            () => {
              f(fn, sig);
              return siginfo_copy_results.at(-1) ?? -22;
            },
            () => kernel_leaf(() => get_kernel_instance().exports.clear_siginfo()),
            HALT_KERNEL,
          );
        } catch (error) {
          if (signal_depth === 1) recover_unwound_kernel_frame(get_kernel_instance().exports, error);
          throw error;
        } finally {
          signal_depth--;
          siginfo_copy_results.pop();
        }
      },

      // memory:
      read: access.imports.read,
      write: access.imports.write,
      write_zeroes: access.imports.write_zeroes,
      futex_atomic_op(oldval, uaddr, op, oparg) {
        const word = resolve_futex_word(uaddr);
        if (!word) return -14; // bad address

        let old: number;
        switch (op) {
          case 0: // FUTEX_OP_SET
            old = Atomics.exchange(word.view, word.index, oparg);
            break;
          case 1: // FUTEX_OP_ADD
            old = Atomics.add(word.view, word.index, oparg);
            break;
          case 2: // FUTEX_OP_OR
            old = Atomics.or(word.view, word.index, oparg);
            break;
          case 3: // FUTEX_OP_ANDN
            old = Atomics.and(word.view, word.index, ~oparg);
            break;
          case 4: // FUTEX_OP_XOR
            old = Atomics.xor(word.view, word.index, oparg);
            break;
          default:
            return -38; // function not implemented
        }

        return write_kernel_u32(oldval, old) ? 0 : -14; // bad address
      },
      futex_atomic_cmpxchg(oldval, uaddr, expected, replacement) {
        const word = resolve_futex_word(uaddr);
        if (!word) return -14; // bad address

        const old = Atomics.compareExchange(word.view, word.index, expected, replacement);
        return write_kernel_u32(oldval, old) ? 0 : -14; // bad address
      },
      munmap(addr, len) {
        assert(instance);
        const callback = instance.exports.__wasm_munmap;
        if (typeof callback !== "function") return kernel_address === "i64" ? -38n : -38;
        return user_callback(() => callback(addr, len) as WasmAddress);
      },
      mremap_fixed(addr, oldLen, newLen, newAddr) {
        assert(instance);
        return user_callback(() =>
          user_mremap_fixed(instance!.exports, kernel_address, addr, oldLen, newLen, newAddr),
        );
      },
      mmap_fixed(addr, len) {
        assert(instance);
        return user_callback(() => user_mmap_fixed(instance!.exports, kernel_address, addr, len));
      },
      madvise(addr, len, advice) {
        assert(instance);
        return user_callback(() =>
          user_madvise(instance!.exports, kernel_address, addr, len, advice),
        );
      },
      msync(addr, len, flags) {
        assert(instance);
        return user_callback(() => user_msync(instance!.exports, kernel_address, addr, len, flags));
      },
      mremap(addr, oldLen, newLen, flags) {
        assert(instance);
        return user_callback(() =>
          user_mremap(instance!.exports, kernel_address, addr, oldLen, newLen, flags),
        );
      },
      mremap_dontunmap(addr, oldLen, newLen, flags, newAddr) {
        assert(instance);
        return user_callback(() =>
          user_mremap_dontunmap(
            instance!.exports,
            kernel_address,
            addr,
            oldLen,
            newLen,
            flags,
            newAddr,
          ),
        );
      },
      mmap(addr, len, prot, flags, fd, pgoff) {
        assert(instance);
        return user_callback(() =>
          user_mmap(instance!.exports, kernel_address, addr, len, prot, flags, fd, pgoff),
        );
      },
    },
    imports_signal: {
      stack_pointer: access.imports.stack_pointer,
      call_handler(trampoline, fn, sig, sp, base, size, flags) {
        if (!instance || !context) return -95;
        return call_on_signal_stack(
          instance.exports,
          context.memory,
          context.address,
          sp,
          base,
          size,
          flags,
          () => {
            if (flags & 1) return result.imports.call_siginfo_handler(trampoline, fn, sig);
            result.imports.call_signal_handler(fn, sig);
            return 0;
          },
        );
      },
    },
    imports_mmap_query: {
      span(address, pages) {
        assert(instance);
        return user_callback(() =>
          user_mmap_query(instance!.exports, kernel_address, address, pages),
        );
      },
    },
    imports_mmap_stream: {
      capabilities() {
        assert(instance);
        return mmap_copy.stream_capabilities(instance.exports);
      },
      map(rounded) {
        assert(instance);
        return user_callback(() =>
          mmap_copy.map_stream(
            instance!.exports,
            rounded,
            (destination, length) => {
              try {
                return kernel_leaf(() =>
                  get_kernel_instance().exports.populate_file_mmap!(destination, length),
                );
              } catch (error) {
                // This private export executes only kernel/VFS code. A trap
                // may strand a producer; do not resume user code or free its
                // storage through the ordinary callback-abort path.
                if (error !== HALT_KERNEL) console.error("kernel file-map producer failed:", error);
                postMessage({ type: "terminate_machine", reason: MachineTerminationReason.Panic });
                throw HALT_KERNEL;
              }
            },
            (error) => {
              if (error !== HALT_KERNEL)
                kernel_leaf(() => get_kernel_instance().exports.abort_file_mmap?.());
            },
          ),
        );
      },
    },
    imports_mmap_init: {
      capabilities() {
        assert(instance);
        return mmap_copy.capabilities(instance.exports);
      },
      map(rounded, source, length) {
        assert(instance);
        // Refuse pre-cleanup kernels before transitioning into user callback
        // context. Their original normal return path can release staging.
        if (!mmap_copy.kernel_supported()) return kernel_address === "i64" ? -95n : -95;
        return user_callback(() =>
          mmap_copy.map(instance!.exports, rounded, source, length, (error) => {
            // exit_thread already released callback resources before handing
            // its CPU away. Never re-enter a dead task's kernel instance.
            if (error !== HALT_KERNEL)
              kernel_leaf(() => get_kernel_instance().exports.abort_file_mmap?.());
          }),
        );
      },
    },
  };
  return result;
}

function start(
  init: InitMessage,
  workerImportProviders: readonly LoadedWorkerImportProvider[] = [],
) {
  const {
    fn,
    arg,
    vmlinux,
    memory,
    kernel_address,
    user: initial_user_context,
    user_copy_status,
    shared_user_prepare = false,
    copy_fault,
    fork_profile,
    dylink_memory_grants,
  } = init;
  const profile = create_fork_profile(fork_profile, profile_output);
  if (profile) postMessage({ type: "fork_profile_started" });
  let user_context = shared_user_prepare
    ? initial_user_context
    : without_worker_membership(initial_user_context);
  worker_checkpoint.membership = shared_user_prepare
    ? (user_context?.dynamic?.worker_membership ?? null)
    : null;
  const cancelled = () => {
    if (!user_copy_failed(user_copy_status)) return false;
    stop_worker();
    return true;
  };
  if (cancelled()) return;
  if (init.worker_handoff !== undefined) {
    if (
      !shared_user_prepare ||
      !init.dynamic_thread_worker ||
      !user_copy_status ||
      !user_context?.dynamic ||
      user_context.dynamic.worker_snapshot !== undefined
    )
      throw new Error("unexpected dynamic Worker handoff");
    try {
      user_context.dynamic.worker_snapshot = unpack_dylink_worker_snapshot(init.worker_handoff);
      init.worker_handoff = undefined;
    } catch (error) {
      settle_user_copy(user_copy_status, error instanceof RangeError ? -12 : -22);
      stop_worker();
      return;
    }
  }
  if (
    shared_user_prepare &&
    (!user_copy_status ||
      !user_context?.dynamic?.worker_snapshot ||
      (user_context.dynamic.vfork_child
        ? !dynamic_vfork_replay_allowed(user_context)
        : !user_context.dynamic.worker_membership))
  )
    throw new Error(
      "shared dynamic Worker preparation has no replay snapshot, membership, or acknowledgement",
    );
  if (user_copy_status && !shared_user_prepare) inject_copy_fault(copy_fault, "initialize");
  // Refresh every WebAssembly.Memory received across a worker boundary
  // immediately, including any future additions to InitMessage. Chromium can
  // retain the fixed-length buffer wrapper captured before another isolate
  // grows it; grow(0) refreshes the wrapper before constructing any views.
  refresh_memory(memory, kernel_address);
  if (initial_user_context) {
    refresh_memory(initial_user_context.memory, initial_user_context.address);
  }
  let hostMemoriesForModule: ReturnType<typeof create_dylink_memory_resolver> | undefined;
  if (dylink_memory_grants?.length) {
    const refreshedGrantMemories = new Set<WebAssembly.Memory>();
    for (const grant of dylink_memory_grants) {
      for (const imports of grant.memories.values()) {
        for (const resource of imports.values()) {
          if (refreshedGrantMemories.has(resource.memory)) continue;
          refresh_memory(resource.memory, resource.type.address);
          refreshedGrantMemories.add(resource.memory);
        }
      }
    }
    hostMemoriesForModule = create_dylink_memory_resolver(dylink_memory_grants);
  }

  let skippedWipeRanges: readonly ForkWipeRange[] | undefined;
  let early_copy_settled = false;
  if (user_copy_status && !shared_user_prepare) {
    assert(user_context);
    // fork.c permits COPY only for a single-user mm. The caller blocks until
    // publication or timeout; a timed-out copy must never be published. Allocate here so the
    // private backing store is owned by the destination isolate, not the
    // long-lived parent.
    try {
      inject_copy_fault(copy_fault, "allocate");
      const sourceMemory = user_context.memory;
      const source = memory_bytes(sourceMemory, 0);
      if (!source) throw new RangeError("invalid source memory");
      const { maximum_pages, address, fork_wipe_ranges } = user_context;
      skippedWipeRanges = fork_wipe_ranges;
      const allocate = () =>
        allocate_shared_memory(source.byteLength / 0x10000, maximum_pages, undefined, address);
      const copied = profile ? profile.measure("allocate_ns", allocate) : allocate();
      const destination = memory_bytes(copied.memory, 0, source.byteLength);
      if (!destination) throw new RangeError("invalid destination memory");
      const copy = () =>
        copy_fork_memory_to_fresh_target(
          source,
          destination,
          skippedWipeRanges,
          sourceMemory,
          address,
        );
      if (profile) profile.measure("copy_ns", copy);
      else copy();
      const { fork_wipe_ranges: _dropWipeRanges, execSab: _dropExecSab, ...restUserContext } = user_context;
      user_context = { ...restUserContext, ...copied };
    } catch {
      settle_user_copy(user_copy_status, USER_COPY_NO_MEMORY);
      stop_worker();
      return;
    }
    // Once the private copy is complete, the child never touches parent memory
    // again. When no fault injection and no __wasm_fork_memory_advice export
    // require post-instantiation validation, wake the parent immediately so
    // child vmlinux/user WebAssembly instantiation overlaps parent execution.
    if (!copy_fault && !module_has_fork_advice(user_context.module)) {
      if (!settle_user_copy(user_copy_status, USER_COPY_COMPLETE)) {
        acknowledge_copy_timeout(copy_fault, user_copy_status);
        stop_worker();
        return;
      }
      early_copy_settled = true;
    }
  }

  if (cancelled()) return;
  const user = user_imports({
    kernel_memory: memory,
    kernel_address,
    get_kernel_instance: () => instance,
    parent_user: user_context,
    profile,
    hostMemoriesForModule,
    workerImportProviders,
  });

  const imports = {
    env: { memory },
    remote_memory: {
      copy(id, user, kernel, length, write): number {
        return request_remote_memory(
          postMessage,
          { kind: write ? "write" : "read", id, user, kernel, length },
          { yieldKernel: instance.exports.copy_worker_wait },
        );
      },
      release(id) {
        // No kernel buffer is retained. Shutdown must not block the main
        // agent or wait for a reply while tearing down this mm.
        try {
          postMessage({
            type: "remote_memory",
            operation: { kind: "release", id },
            reply: new SharedArrayBuffer(8),
          });
        } catch {
          /* Machine teardown also drops all retained references. */
        }
      },
    },
    boot: {
      get_devicetree: unavailable,
      get_initramfs: unavailable,
    },
    user: user.imports,
    user_context: user_context_imports(),
    user_fork: user.imports_fork,
    user_syscall: user.imports_syscall,
    user_brk: user.imports_brk,
    user_mmap_query: user.imports_mmap_query,
    user_signal: user.imports_signal,
    user_mmap_init: user.imports_mmap_init,
    user_mmap_stream: user.imports_mmap_stream,
    kernel: kernel_imports({
      address: kernel_address,
      is_worker: true,
      memory,
      worker_checkpoint: user.workerCheckpoint,
      spawn_worker(fn, arg, name, user, copy_user_memory, shared_user_prepare): number {
        let channel: MessageChannel | undefined;
        let user_copy_status: UserCopyStatus | null;
        try {
          channel = new MessageChannel();
          user_copy_status =
            copy_user_memory || shared_user_prepare
              ? new Int32Array(new SharedArrayBuffer(4 * copy_status_words()))
              : null;
        } catch (error) {
          console.error("could not allocate callback Worker handoff:", error);
          channel?.port1.close();
          channel?.port2.close();
          return -12;
        }
        if (!channel) return -12;
        const direct = channel;
        let admissionChannel: DylinkWorkerChannel | null = null;
        let admissionToken: DylinkWorkerAdmissionToken | null = null;
        let admissionPending = false;
        let childUser = shared_user_prepare ? user : without_worker_membership(user);
        const cancelAdmission = (error: number) => {
          // Publish failure before withdrawing the token so a late child cannot
          // enter its guest callback after timeout or handoff failure.
          if (user_copy_status) settle_user_copy(user_copy_status, error);
          if (!admissionPending || !admissionChannel || !admissionToken) return;
          const cancelled = retry_busy_channel_operation(
            () => admissionChannel!.cancelAdmission(admissionToken!),
            user_copy_status!,
          );
          if (!cancelled.ok && cancelled.errno !== ESTALE) {
            console.error("could not cancel dynamic Worker admission:", cancelled.errno);
          }
          admissionPending = false;
        };

        if (shared_user_prepare) {
          const dynamic = user?.dynamic;
          const membership = dynamic?.worker_membership;
          const publication = dynamic?.worker_publication;
          const vforkReplay = dynamic?.vfork_child === true;
          if (
            !user ||
            !dynamic?.worker_snapshot ||
            !user_copy_status ||
            (vforkReplay ? !dynamic_vfork_replay_allowed(user) : !membership || !publication)
          ) {
            cancelAdmission(-95);
            direct.port1.close();
            direct.port2.close();
            return -95;
          }
          if (!vforkReplay && membership && publication) {
            try {
              admissionChannel = DylinkWorkerChannel.attach(membership.shared);
              const admission = admissionChannel.beginAdmission(publication.generation);
              if (!admission.ok) {
                settle_user_copy(user_copy_status, admission.errno);
                direct.port1.close();
                direct.port2.close();
                return admission.errno;
              }
              admissionToken = admission.value;
              admissionPending = true;
              childUser = {
                ...user,
                dynamic: {
                  ...dynamic,
                  worker_membership: {
                    shared: membership.shared,
                    participant: admissionToken,
                  },
                },
              };
            } catch (error) {
              const errno = error instanceof DylinkWorkerChannelError ? -Math.abs(error.errno) : -5;
              cancelAdmission(errno);
              direct.port1.close();
              direct.port2.close();
              return errno;
            }
          }
        }

        const trackDynamicThread =
          Boolean(user?.dynamic) && !copy_user_memory && !user?.dynamic?.vfork_child;
        let dynamicThreadCounted = false;
        const releaseDynamicThreadCount = () => {
          if (!dynamicThreadCounted) return;
          dynamicThreadCounted = false;
          decrement_dynamic_active_workers(user?.dynamic?.active_workers);
        };
        if (trackDynamicThread) {
          if (!increment_dynamic_active_workers(user?.dynamic?.active_workers)) {
            cancelAdmission(-95);
            direct.port1.close();
            direct.port2.close();
            return -95;
          }
          dynamicThreadCounted = true;
        }

        const fork_profile = copy_user_memory ? new_fork_profile_request() : undefined;
        const parent_profile = create_fork_profile(fork_profile, profile_output);
        try {
          postMessage(
            {
              type: "spawn_worker",
              name,
              port: direct.port1,
              user_copy_status,
              shared_user_prepare,
              ...(fork_profile ? { fork_profile } : {}),
            },
            [direct.port1],
          );
        } catch (error) {
          console.error("could not publish callback Worker:", error);
          releaseDynamicThreadCount();
          cancelAdmission(-11);
          direct.port1.close();
          direct.port2.close();
          return -11;
        }
        try {
          let handoff: WorkerHandoff | undefined;
          if (shared_user_prepare && trackDynamicThread && childUser?.dynamic?.worker_snapshot) {
            const { worker_snapshot, ...dynamic } = childUser.dynamic;
            handoff = pack_dylink_worker_snapshot(worker_snapshot);
            if (handoff) childUser = { ...childUser, dynamic };
          }
          const message = {
            type: "init",
            fn,
            arg,
            vmlinux,
            memory,
            kernel_address,
            user: childUser,
            ...(handoff ? { worker_handoff: handoff } : {}),
            user_copy_status,
            shared_user_prepare,
            ...(trackDynamicThread ? { dynamic_thread_worker: true } : {}),
            ...(fork_profile ? { fork_profile } : {}),
          } satisfies InitMessage;
          if (handoff) {
            const { functions, table, symbols } = handoff.rows;
            direct.port2.postMessage(message, [functions.buffer, table.buffer, symbols.buffer]);
          } else {
            direct.port2.postMessage(message);
          }
        } catch (error) {
          console.error("could not send callback Worker initialization:", error);
          releaseDynamicThreadCount();
          cancelAdmission(-11);
          try {
            direct.port2.postMessage({ type: "abort_init" } satisfies AbortWorkerInitMessage);
          } catch {
            direct.port2.close();
          }
          return -11;
        }
        if (!user_copy_status) {
          if (admissionPending) {
            // A shared replay always needs an acknowledgement. Keep a malformed
            // caller from leaving a pending slot that blocks every writer.
            cancelAdmission(-5);
            return -5;
          }
          return 0;
        }
        const schedule = instance.exports.copy_worker_wait;
        let scheduling_points = 0;
        const cooperate =
          schedule && copy_fault_test
            ? () => {
                schedule();
                scheduling_points++;
              }
            : schedule && parent_profile
              ? () =>
                  parent_profile.cooperate(
                    schedule,
                    () => Atomics.load(user_copy_status, 0) === USER_COPY_COMPLETE,
                  )
              : schedule;
        let result: number;
        try {
          result = parent_profile
            ? parent_profile.wait(() => wait_user_copy(user_copy_status, 30_000, cooperate))
            : wait_user_copy(user_copy_status, 30_000, cooperate);
          require_copy_wait_progress(user_copy_status, scheduling_points);
          join_copy_timeout(user_copy_status);
        } catch (error) {
          cancelAdmission(-11);
          throw error;
        }

        if (admissionPending && admissionChannel && admissionToken) {
          if (result === USER_COPY_COMPLETE) {
            const completed = retry_busy_channel_operation(
              () => admissionChannel!.completeAdmission(admissionToken!),
              user_copy_status,
            );
            admissionPending = false;
            if (!completed.ok && completed.errno !== ESTALE) {
              // Replay already succeeded and the child may be running. Losing
              // its cohort membership now is an internal consistency failure.
              console.error("could not complete dynamic Worker admission:", completed.errno);
              postMessage({ type: "terminate_machine", reason: MachineTerminationReason.Panic });
            }
          } else {
            cancelAdmission(result < 0 ? result : -11);
          }
        }
        if (result === USER_COPY_COMPLETE) parent_profile?.parentReady();
        return result === USER_COPY_COMPLETE ? 0 : result;
      },
      boot_console_write(message) {
        postMessage({ type: "boot_console_write", message });
      },
      boot_console_close() {
        postMessage({ type: "boot_console_close" });
      },
      terminate_machine(reason) {
        postMessage({ type: "terminate_machine", reason });
      },
      run_on_main(fn, arg) {
        postMessage({ type: "run_on_main", fn, arg });
      },
      get_user_context() {
        return user.context;
      },
      worker_exit() {
        retire_active_dynamic_worker();
        terminate_for_membership_retirement(cleanup_active_worker_membership());
        service_worker_membership = undefined;
        service_worker_checkpoint = undefined;
        service_worker_kernel_checkpoint = undefined;
        close_worker_import_providers();
        postMessage({ type: "worker_exit" });
      },
    }),
    virtio: {
      set_features: unavailable,
      setup: unavailable,
      set_config: unavailable,
      reset: unavailable,
      enable_vring: unavailable,
      disable_vring: unavailable,
      notify: unavailable,
    },
    fb: {
      register: unavailable,
      flush: unavailable,
    },
  } satisfies Imports;

  // Gate the checked import, keeping its status validation and exceptions.
  imports.kernel.worker_checkpoint = worker_checkpoint.bind(imports.kernel.worker_checkpoint);
  const instantiate_kernel = () => new WebAssembly.Instance(vmlinux, imports) as Instance;
  const instance = profile
    ? profile.measure("kernel_instance_ns", instantiate_kernel)
    : instantiate_kernel();
  const checkpointHint = instance.exports.worker_checkpoint_hint;
  if (typeof checkpointHint === "function") {
    checkpointHint(0);
    worker_checkpoint.setHint(checkpointHint);
  }
  const directSetFlagBit = instance.exports.direct_syscall_set_flag_bit;
  if (typeof directSetFlagBit === "function") {
    worker_checkpoint.setDirectFlagHook((joined) => directSetFlagBit(2, joined ? 1 : 0));
  }
  try {
    if (profile) profile.measure("user_instance_ns", () => user.prepare());
    else user.prepare();
  } catch (error) {
    if (!shared_user_prepare || !user_copy_status) throw error;
    let errno = 5; // EIO for an unexpected replay implementation failure.
    if (error instanceof DylinkWorkerSnapshotError) {
      errno = error.code === "ENOMEM" ? 12 : error.code === "EINVAL" ? 22 : 95;
    } else {
      console.error("dynamic Worker graph replay failed:", error);
    }
    settle_user_copy(user_copy_status, -errno);
    stop_worker();
    return;
  }
  if (user_copy_status && !shared_user_prepare && !early_copy_settled) {
    try {
      user.applyForkAdvice(skippedWipeRanges);
    } catch {
      settle_user_copy(user_copy_status, USER_COPY_NO_MEMORY);
      stop_worker();
      return;
    }
    pause_copy_publication(copy_fault, user_copy_status);
  }
  if (user_copy_status && !early_copy_settled && !settle_user_copy(user_copy_status, USER_COPY_COMPLETE)) {
    acknowledge_copy_timeout(copy_fault, user_copy_status);
    stop_worker();
    return;
  }
  profile?.childReady();
  try {
    resolve_user_table_fn(instance, instance.exports.__indirect_function_table, fn)!(arg);
  } catch (error) {
    if (error === HALT_KERNEL) return;
    throw error;
  }
}

  let prewarmed_providers: {
    key: string;
    promise: Promise<LoadedWorkerImportProvider[]>;
  } | null = null;

  function provider_cache_key(descriptors: readonly WorkerImportProviderDescriptor[]): string {
    return JSON.stringify(descriptors);
  }

  function start_with_shared_ack(init: InitMessage): void {
  worker_started = true;
  if (init.dynamic_thread_worker && init.user?.dynamic?.active_workers) {
    active_dynamic_worker_state = init.user.dynamic.active_workers;
  }
  const handleStartError = (error: unknown, asynchronous: boolean) => {
    if (!init.shared_user_prepare || !init.user_copy_status) {
      retire_active_dynamic_worker();
      if (asynchronous) {
        console.error("Worker startup failed:", error);
        postMessage({ type: "terminate_machine", reason: MachineTerminationReason.Panic });
        stop_worker();
        return;
      }
      throw error;
    }
    const status = Atomics.load(init.user_copy_status, 0);
    if (status === USER_COPY_COMPLETE) {
      // The replay acknowledgement was already published; this is now an
      // unexpected failure in the admitted child, so retire its live token and
      // preserve the original failure for the Worker host.
      retire_active_dynamic_worker();
      terminate_for_membership_retirement(cleanup_active_worker_membership());
      service_worker_membership = undefined;
      if (asynchronous) {
        console.error("shared dynamic Worker startup failed:", error);
        postMessage({ type: "terminate_machine", reason: MachineTerminationReason.Panic });
        stop_worker();
        return;
      }
      throw error;
    }
    console.error("shared dynamic Worker preparation failed:", error);
    if (status === 0) settle_user_copy(init.user_copy_status, -5); // EIO: never publish an unprepared child.
    stop_worker();
  };
  const startLoaded = (providers: readonly LoadedWorkerImportProvider[], asynchronous: boolean) => {
    active_worker_import_providers = [...providers];
    try {
      start(init, providers);
      retire_active_dynamic_worker();
    } catch (error) {
      handleStartError(error, asynchronous);
    }
  };
  if (!init.worker_import_providers?.length) {
    startLoaded([], false);
    return;
  }
  const cached =
    prewarmed_providers &&
    prewarmed_providers.key === provider_cache_key(init.worker_import_providers)
      ? prewarmed_providers.promise
      : null;
  prewarmed_providers = null;
  void (
    cached ??
    loadWorkerImportProviders(init.worker_import_providers, (provider, message, transfer) =>
      postMessage({ type: "worker_extension", provider, message }, transfer),
    )
  )
    .then((providers) => startLoaded(providers, true))
    .catch((error) => handleStartError(error, true));
}

  let worker_started = false;
  let resolved_prewarm_providers: LoadedWorkerImportProvider[] | null = null;

  function tryPreinstantiateStandbyExec(
    key: string,
    entry: SharedExecModuleEntry,
    providers: readonly LoadedWorkerImportProvider[],
  ): void {
    if (worker_started) return;
    if (standbyExecSlot.hasSlot) {
      const currentKey = standbyExecSlot.slotKey;
      const currentEntry = currentKey ? execModuleCache.get(currentKey) : undefined;
      // Prefer a strictly larger eligible module (e.g. FEX.wasm over tiny helpers).
      // Let standbyExecSlot.store() dispose the smaller slot only after the new one succeeds.
      if (!currentEntry || entry.byteLength <= currentEntry.byteLength) return;
    }
    if (entry.hasStartSection !== false) return;
    if (!standbyExecSlot.canStore(entry.minimum, false)) return;
    if (providers.some((p) => typeof p.provider.transformModule === "function")) return;
    const address: WasmAddressType | null = key.startsWith("i64:")
      ? "i64"
      : key.startsWith("i32:")
        ? "i32"
        : null;
    if (!address) return;
    const imports = WebAssembly.Module.imports(entry.module);
    if (imports.some((imp) => imp.kind === "global" || imp.kind === "table")) return;
    const providerImports: Record<string, Record<string, unknown>> = Object.create(null);
    const adapters: WorkerImportInstance[] = [];
    let created: WebAssembly.Instance | undefined;
    let allocated: ReturnType<typeof allocate_shared_memory>;
    try {
      allocated = allocate_shared_memory(entry.minimum, entry.rawMaximum, undefined, address);
    } catch {
      return;
    }
    const retire = () => {
      for (const adapter of adapters) {
        try {
          adapter.retire?.();
        } catch {}
      }
      adapters.length = 0;
    };
    try {
      for (const { id, provider } of providers) {
        const adapter = provider.createInstance({
          module: entry.module,
          memory: allocated.memory,
          address,
          getMainInstance: () => created!,
          getTailTable: () => null,
          transformMeta: undefined,
          sharedExecSab: null,
          emit: (message, transfer) =>
            postMessage({ type: "worker_extension", provider: id, message }, transfer),
        });
        if (!adapter || typeof adapter !== "object") {
          retire();
          return;
        }
        adapters.push(adapter);
        for (const [ns, values] of Object.entries(adapter.imports ?? {})) {
          if (!values || typeof values !== "object") {
            retire();
            return;
          }
          const target = providerImports[ns] ?? (providerImports[ns] = Object.create(null));
          for (const [name, value] of Object.entries(values)) {
            target[name] = value;
          }
        }
      }
      const extraNamespaces = new Set(Object.keys(providerImports));
      if (!canPreinstantiateImports(imports, extraNamespaces)) {
        retire();
        return;
      }
      const holder = new ActiveUserBindingHolder<WebAssembly.Imports>();
      const proxyImports: Record<string, Record<string, unknown>> = Object.create(null);
      proxyImports.env = { memory: allocated.memory };
      for (const [ns, values] of Object.entries(providerImports)) {
        proxyImports[ns] = values;
      }
      for (const imp of imports) {
        if (imp.kind !== "function" || extraNamespaces.has(imp.module)) continue;
        const ns = proxyImports[imp.module] ?? (proxyImports[imp.module] = Object.create(null));
        const modName = imp.module;
        const fnName = imp.name;
        ns[fnName] = (...args: unknown[]) => {
          const live = holder.require()[modName] as Record<string, (...a: unknown[]) => unknown> | undefined;
          const fn = live?.[fnName];
          if (typeof fn !== "function") {
            throw new Error(`missing rebound import ${modName}.${fnName}`);
          }
          return fn(...args);
        };
      }
      created = new WebAssembly.Instance(entry.module, proxyImports as WebAssembly.Imports);
      for (const adapter of adapters) {
        adapter.onInstantiated?.(created);
      }
      const resolvers = adapters.flatMap((adapter) =>
        typeof adapter.resolveTableFunction === "function"
          ? [adapter.resolveTableFunction.bind(adapter)]
          : [],
      );
      standbyExecSlot.store({
        key,
        minimumPages: entry.minimum,
        maximumPages: allocated.maximum_pages,
        hasStartSection: false,
        value: {
          memory: allocated.memory,
          maximumPages: allocated.maximum_pages,
          instance: created,
          holder,
          adapters,
          retire,
          resolvers,
        },
        dispose: () => {
          holder.unbind();
          retire();
        },
      });
    } catch {
      retire();
    }
  }

  function schedulePreinstantiateStandby(providers: readonly LoadedWorkerImportProvider[]): void {
    if (worker_started || standbyExecSlot.hasSlot || execModuleCache.size === 0) return;
    // Prefer the largest eligible cached module (i.e. FEX.wasm over tiny helpers).
    let bestKey: string | null = null;
    let bestEntry: SharedExecModuleEntry | null = null;
    for (const [k, e] of execModuleCache) {
      if (e.hasStartSection !== false || !standbyExecSlot.canStore(e.minimum, false)) continue;
      if (!bestEntry || e.byteLength > bestEntry.byteLength) {
        bestKey = k;
        bestEntry = e;
      }
    }
    if (bestKey && bestEntry) {
      tryPreinstantiateStandbyExec(bestKey, bestEntry, providers);
    }
  }

listen_endpoint(endpoint, {
  message(raw) {
    const message = raw as
      | InitMessage
      | ForwardedInitMessage
      | PrewarmMessage
      | ExecModuleCachePutMessage;
    if (message.type === "exec_module_cache_put") {
      seedExecModuleCache([[message.key, message.entry]]);
      if (message.fileKey && message.entry) {
        execFileCache.set(message.fileKey, { digestKey: message.key, entry: message.entry });
      }
      if (resolved_prewarm_providers) {
        tryPreinstantiateStandbyExec(message.key, message.entry, resolved_prewarm_providers);
      }
      return;
    }
    if (message.type === "prewarm") {
      if (message.exec_module_cache?.length) {
        seedExecModuleCache(message.exec_module_cache);
      }
      if (message.worker_import_providers?.length && !prewarmed_providers) {
        const promise = loadWorkerImportProviders(
          message.worker_import_providers,
          (provider, payload, transfer) =>
            postMessage({ type: "worker_extension", provider, message: payload }, transfer),
        );
        void promise
          .then((providers) => {
            resolved_prewarm_providers = providers;
            schedulePreinstantiateStandby(providers);
          })
          .catch(() => {});
        prewarmed_providers = {
          key: provider_cache_key(message.worker_import_providers),
          promise,
        };
      } else if (resolved_prewarm_providers) {
        schedulePreinstantiateStandby(resolved_prewarm_providers);
      }
      return;
    }

    // Initial workers receive InitMessage directly from the page. Workers
    // spawned by another worker receive their InitMessage over this port, which
    // works around a WebKit bug reclaiming shared Wasm memory across JS VMs.
    if (message.type === "forwarded_init") {
      if (message.exec_module_cache?.length) {
        seedExecModuleCache(message.exec_module_cache);
      }
      message.port.onmessage = ({ data }) => {
        message.port.close();
        if (
          data !== null &&
          typeof data === "object" &&
          (data as AbortWorkerInitMessage).type === "abort_init"
        ) {
          if (message.user_copy_status) settle_user_copy(message.user_copy_status, -11);
          stop_worker();
          return;
        }
        const init = data as InitMessage;
        start_with_shared_ack({
          ...init,
          shared_user_prepare: message.shared_user_prepare ?? init.shared_user_prepare,
          copy_fault: message.copy_fault,
          worker_import_providers: message.worker_import_providers,
          // Grants come from the trusted wrapper posted by the main agent.
          // Ignore any similarly named field in the payload on the supplied port.
          dylink_memory_grants: message.dylink_memory_grants,
        });
      };
      message.port.start();
      return;
    }

    if (message.exec_module_cache?.length) {
      seedExecModuleCache(message.exec_module_cache);
    }
    start_with_shared_ack(message);
  },
});
