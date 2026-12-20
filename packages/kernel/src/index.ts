// SPDX-License-Identifier: MIT

import { type DeviceTreeNode, generate_devicetree, section_properties } from "./devicetree.ts";
import { platform, type WorkerHandle } from "./platform.ts";
import { RemoteMemoryRegistry } from "./remote-memory.ts";
import { cache_successful_load } from "./resource-cache.ts";
import { checked_cpu_count } from "./boot-options.ts";
import { create_copy_fault_plan, mark_copy_timeout } from "./copy-fault.ts";
import { discard_worker, post_worker_init, terminate_workers } from "./worker-start.ts";
import { configure_machine, run_machine_booted } from "./plugin-internal.ts";
import type { MachinePluginInput } from "./plugin.ts";
import { reject_user_copy, user_copy_failed } from "./user-copy.ts";
import { assert, unreachable } from "./util.ts";
import { read_wasm_memories, type WasmMemoryType } from "./wasm-binary.ts";
import { close_virtio_device, virtio_device_description, virtio_imports } from "./virtio/core.ts";
import { attach_framebuffer_plugins } from "./framebuffer.ts";
import { merge_snapshot_device_tree } from "./immutable-image.ts";
import {
  allocate_shared_memory,
  type Imports,
  type Instance,
  kernel_imports,
  user_context_imports,
  MachineTerminationReason,
  type WasmAddress,
  wasm_address_from_number,
  wasm_address_to_number,
  type UserContext,
  wasm_table_get,
} from "./wasm.ts";
import type {
  ExecModuleCachePutMessage,
  ForwardedInitMessage,
  InitMessage,
  PrewarmMessage,
  SharedExecModuleEntry,
  WorkerMessage,
} from "./worker.ts";
import type { WorkerImportProviderDescriptor } from "./worker-imports.ts";
import {
  dylink_memory_grants,
  snapshot_dylink_memory_grants,
  type DylinkMemoryGrant,
} from "./dylink-memory-grants.ts";
import { create_fork_profile, emit_fork_profile_record, fork_profile_test } from "./fork-profile.ts";

export type {
  WorkerImportFunctionSignature,
  WorkerImportInstance,
  WorkerImportInstanceOptions,
  WorkerImportProvider,
  WorkerImportProviderDescriptor,
  WorkerImportValueType,
} from "./worker-imports.ts";

export type { DeviceTreeNode } from "./devicetree.ts";
export {
  close_virtio_device as closeDevice,
  VirtioController,
  type VirtioDevice,
  type VirtioDeviceOptions,
  type VirtioDriver,
  type Virtqueue,
  type VirtqueueBuffer,
  type VirtqueueChain,
  type VirtqueueHandler,
} from "./virtio/core.ts";
export { blockDevice, type BlockDeviceStorage } from "./virtio/block.ts";
export { openHttpBlockStorage } from "./virtio/http-block-storage.ts";
export {
  exportIndexedDbBlockStorage,
  openIndexedDbBlockStorage,
  openIndexedDbHttpBlockStorage,
} from "./virtio/indexeddb-block-storage.ts";
export { type Endpoint, serveDevice, workerDevice } from "./virtio/remote.ts";
export { type ConsoleDevice, consoleDevice } from "./virtio/console.ts";
export { entropyDevice } from "./virtio/entropy.ts";
export {
  type FramebufferInfo,
  type FramebufferOptions,
  type FramebufferPlugin,
  type FramebufferRect,
  type FramebufferState,
  framebufferPlugin,
} from "./framebuffer.ts";
export {
  type FS,
  type FSAttributes,
  type FSCreateContext,
  type FSDirectoryEntry,
  type FSDeviceOptions,
  FSError,
  type FSErrorCode,
  type FSSetAttributes,
  type FSStat,
  type FSTimestamp,
  fileSystemDevice,
} from "./virtio/fs.ts";
export {
  type SoundDevice,
  type SoundDeviceOptions,
  soundDevice,
  VIRTIO_ID_SOUND,
  VirtioSndRequest,
  VirtioSndStatus,
} from "./virtio/sound.ts";
export {
  GPU_CMD,
  GPU_FMT,
  GPU_RESP,
  type GpuBackend,
  type GpuDevice,
  type GpuDeviceOptions,
  type GpuFlushEvent,
  type GpuRect,
  type GpuStats,
  gpuDevice,
  VIRTIO_GPU_F_EDID,
  VIRTIO_GPU_F_VIRGL,
  VIRTIO_ID_GPU,
} from "./virtio/gpu.ts";
export {
  CAP_BLEND,
  CAP_COLOR,
  CAP_DEPTH,
  CAP_FILTER,
  CAP_SAMPLED,
  CAP_STORAGE,
  CAP_VERTEX,
  formatCaps,
  formatTable,
  hasDepth,
  hasStencil,
  texFormatInfo,
  vkFormat,
  type VkFormatInfo,
} from "./virtio/vk-formats.ts";
export {
  createSoundRing,
  SOUND_FORMAT_S16_LE,
  SOUND_FORMAT_U8,
  type SoundEvent,
  type SoundFormat,
  type SoundRingRecord,
  SoundRingReader,
  SoundRingWriter,
} from "./virtio/sound-ring.ts";
export {
  type EthernetDevice,
  ethernetDevice,
  type EthernetDeviceOptions,
  type EthernetNetwork,
  ethernetNetwork,
  type EthernetPort,
  type MacAddress,
} from "./virtio/net.ts";
export {
  type InputDevice,
  inputDevice,
  type VirtioInputAbsInfo,
  type VirtioInputConfigSelectValue,
  type VirtioInputDevids,
  type VirtioInputEvent,
  type VirtioInputOptions,
  VIRTIO_ID_INPUT,
  VirtioInputConfigSelect,
} from "./virtio/input.ts";
export {
  type VsockConnection,
  type VsockDevice,
  type VsockListener,
  vsockDevice,
} from "./virtio/vsock.ts";
export { decode_linux_bytes, encode_linux_string } from "./linux-string.ts";

type MaybePromise<T> = T | PromiseLike<T>;

/** The resources and boot configuration of a Linux machine. */
export interface BootMachineOptions {
  /** An explicitly loaded kernel. Its bytes supply memory limits omitted by WebAssembly.Module.imports(). */
  kernelImage?: { bytes: Uint8Array; module: WebAssembly.Module };
  /** Positive uint32 CPU request; the kernel caps it at its configured maximum. */
  cpus: number;
  /** Kernel command-line arguments, appended after `console=hvc0`. */
  args?: readonly string[];
  /** Plugins to configure in array order before the machine boots. */
  plugins?: readonly MachinePluginInput[];
  /** Explicit Worker import providers. Omitted providers are never loaded. */
  workerImportProviders?: readonly WorkerImportProviderDescriptor[];
  /** Receives messages emitted by a configured Worker import provider. */
  onWorkerMessage?(provider: string, message: unknown): void;
  /** Initial ramdisk loaded into memory and passed to the kernel. */
  initcpio?: MaybePromise<ArrayBufferView>;
  /** Optional guest physical memory cap in MiB (clamped to the kernel's declared limits). */
  memoryMiB?: number;
}

/**
 * A booted Linux machine: one shared WebAssembly memory, one Web Worker per
 * virtual CPU, and its virtio devices.
 */
export interface Machine extends Disposable, AsyncDisposable {
  /** The machine's physical memory. */
  readonly memory: WebAssembly.Memory;
  /** Kernel output from before the console device is available. */
  readonly bootConsole: ReadableStream<Uint8Array>;
  /** Settles when closed, rejecting if the machine failed unexpectedly. */
  readonly closed: Promise<void>;
  /** The instantiated kernel module's exports (for Profiler / kw_prof inspection). */
  readonly exports?: WebAssembly.Exports;
  /** Whether the kernel's physical memory is backed by a SharedArrayBuffer. */
  readonly sharedMemory?: boolean;
  /** Address of the host IRQ word when exported by the kernel. */
  readonly irqAddr?: number;
  /** Idempotently shuts down the workers and owned devices. */
  close(): void;
}

export class MachinePanicError extends Error {
  constructor() {
    super("kernel panic");
    this.name = "MachinePanicError";
  }
}

async function read_resources(image?: BootMachineOptions["kernelImage"]) {
  const { bytes, module: vmlinux } =
    image ?? (await platform.load_wasm(new URL("../vmlinux.wasm", import.meta.url)));

  const memories = read_wasm_memories(bytes);
  assert(
    memories.imports.length === 1 && memories.definitions.length === 0,
    "Kernel must define exactly one imported memory",
  );
  const memory = memories.imports[0]!;
  assert(
    memory.module === "env" && memory.name === "memory",
    "Kernel memory must be imported as env.memory",
  );
  assert(memory.type.shared, "Kernel memory must be shared");

  const custom_section = (name: string) => {
    const sections = WebAssembly.Module.customSections(vmlinux, name);
    const section = sections[0];
    assert(section && sections.length === 1, `Missing custom section: ${name}`);
    return section;
  };

  const sections = JSON.parse(new TextDecoder().decode(custom_section(".linux.sections")));
  const initramfs = new Uint8Array(custom_section(".linux.initramfs"));

  return {
    vmlinux,
    memory: memory.type,
    sections,
    initramfs,
  };
}

const load_resources = cache_successful_load(read_resources);

const PAGE_SIZE = 0x10000;
// Leave the final wasm32 page out so the physical-memory size fits in u32.
const KERNEL_MEMORY32_MAXIMUM_PAGES = 0xffff;
const KERNEL_MEMORY64_MAXIMUM_PAGES = 0x40000;

function kernel_maximum_pages(memory: WasmMemoryType, memoryMiB?: number): number {
  const defaultPreferred =
    memory.address === "i64" ? KERNEL_MEMORY64_MAXIMUM_PAGES : KERNEL_MEMORY32_MAXIMUM_PAGES;
  const envMiB =
    memoryMiB === undefined
      ? Number((globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.WASYS_KERNEL_MEMORY_MIB || 0)
      : 0;
  const requestedMiB = memoryMiB ?? (envMiB >= 128 && Number.isFinite(envMiB) ? envMiB : undefined);
  const preferred =
    requestedMiB !== undefined && Number.isFinite(requestedMiB) && requestedMiB > 0
      ? Math.min(defaultPreferred, Math.max(1, Math.floor((requestedMiB * 1024 * 1024) / PAGE_SIZE)))
      : defaultPreferred;
  const declared = memory.maximum === undefined ? defaultPreferred : Number(memory.maximum);
  assert(Number.isSafeInteger(declared), "Kernel memory maximum is outside the host range");
  return Math.min(preferred, declared);
}

function kernel_initial_pages(memory: WasmMemoryType, initcpio_size: number, memoryMiB?: number): number {
  const maximum_pages = kernel_maximum_pages(memory, memoryMiB);
  const maximum = BigInt(maximum_pages);
  assert(
    memory.minimum <= maximum && memory.maximum !== undefined && memory.maximum >= maximum,
    "Kernel memory limits are incompatible with the runtime profile",
  );
  const initcpio_pages = Math.ceil(initcpio_size / PAGE_SIZE);
  const initial = Number(memory.minimum) + initcpio_pages;
  assert(initial <= maximum_pages, "Initramfs does not fit in kernel memory");
  return initial;
}

/**
 * Boots the packaged kernel and resolves once it is running: the devices
 * are live and the kernel is executing from then on. What runs next is up
 * to the initramfs and kernel command line.
 *
 * In a browser the page must be cross-origin isolated, because the
 * machine's memory is shared between workers.
 *
 * @example
 * ```ts
 * const machine = await bootMachine({
 *   cpus: navigator.hardwareConcurrency,
 *   initcpio: initramfs,
 *   plugins: [
 *     consoleDevice(input, output),
 *     entropyDevice(),
 *     blockDevice(disk),
 *   ],
 * });
 * ```
 */
export async function bootMachine(options: BootMachineOptions): Promise<Machine> {
  const cpus = checked_cpu_count(options.cpus);
  const requestedGrants = (
    options as BootMachineOptions & {
      [dylink_memory_grants]?: readonly DylinkMemoryGrant[];
    }
  )[dylink_memory_grants];
  const memoryGrants = requestedGrants?.length
    ? snapshot_dylink_memory_grants(requestedGrants)
    : undefined;
  const configured = await configure_machine(options.args ?? [], options.plugins ?? []);
  const { devices, plugins } = configured;
  const workers = new Set<WorkerHandle>();
  const STANDBY_POOL_SIZE = 8;
  const HOST_EXEC_MODULE_CACHE_MAX = 8;
  const HOST_EXEC_MODULE_CACHE_MAX_BYTES = 128 * 1024 * 1024;
  const hostExecModuleCache = new Map<string, SharedExecModuleEntry>();
  let hostExecModuleCacheBytes = 0;
  const hostExecModuleCacheSnapshot = (): [string, SharedExecModuleEntry][] | undefined =>
    hostExecModuleCache.size > 0 ? [...hostExecModuleCache.entries()] : undefined;
  const recordHostExecModule = (
    key: string,
    entry: SharedExecModuleEntry,
    fileKey?: string,
  ): void => {
    if (!entry || entry.byteLength > HOST_EXEC_MODULE_CACHE_MAX_BYTES) return;
    const existing = hostExecModuleCache.get(key);
    if (existing) {
      hostExecModuleCache.delete(key);
      hostExecModuleCacheBytes -= existing.byteLength;
    } else {
      while (
        hostExecModuleCache.size > 0 &&
        (hostExecModuleCache.size >= HOST_EXEC_MODULE_CACHE_MAX ||
          hostExecModuleCacheBytes + entry.byteLength > HOST_EXEC_MODULE_CACHE_MAX_BYTES)
      ) {
        const oldestKey = hostExecModuleCache.keys().next().value;
        if (oldestKey === undefined) break;
        const oldest = hostExecModuleCache.get(oldestKey);
        hostExecModuleCache.delete(oldestKey);
        if (oldest) hostExecModuleCacheBytes -= oldest.byteLength;
      }
    }
    hostExecModuleCache.set(key, entry);
    hostExecModuleCacheBytes += entry.byteLength;
    const msg: ExecModuleCachePutMessage = {
      type: "exec_module_cache_put",
      key,
      entry,
      ...(fileKey ? { fileKey } : {}),
    };
    for (const s of standby) {
      try {
        s.worker.post(msg);
      } catch {
        // Best-effort cache warm.
      }
    }
  };
  interface StandbyWorker {
    worker: WorkerHandle;
    claim(handlers: { on_message(raw: unknown): void; on_error(error: Error): void }): void;
  }
  const standby: StandbyWorker[] = [];
  let fork_pool_active = true;
  let refill_timer: ReturnType<typeof setTimeout> | undefined;
  const next_copy_fault = create_copy_fault_plan();
  let closed = false;
  let failed = false;
  let finish_error: unknown;
  let finish_promise: Promise<void> | undefined;
  let remote_memory: RemoteMemoryRegistry | undefined;

  const closed_promise = Promise.withResolvers<void>();
  // Lifecycle promises on platform objects do not cause unhandled rejections
  // merely because a consumer chooses not to observe them.
  void closed_promise.promise.catch(() => {});

  const boot_console = new TransformStream<Uint8Array, Uint8Array>();
  const boot_console_writer = boot_console.writable.getWriter();
  const boot_console_write = (message: ArrayBuffer) => {
    void boot_console_writer.write(new Uint8Array(message)).catch(() => {});
  };
  const boot_console_close = () => {
    void boot_console_writer.close().catch(() => {});
  };

  const finish = () => {
    if (finish_promise) return finish_promise;
    closed = true;
    if (refill_timer !== undefined) {
      clearTimeout(refill_timer);
      refill_timer = undefined;
    }
    for (const entry of standby) {
      workers.add(entry.worker);
    }
    standby.length = 0;
    hostExecModuleCache.clear();
    hostExecModuleCacheBytes = 0;
    finish_promise = (async () => {
      const device_closes = devices.map((device) => close_virtio_device(device));
      for (const result of await Promise.allSettled(device_closes)) {
        if (result.status === "rejected" && !failed) {
          failed = true;
          finish_error = result.reason;
        }
      }
      try {
        await terminate_workers(workers);
        remote_memory?.close();
      } catch (termination_error) {
        if (!failed) {
          failed = true;
          finish_error = termination_error;
        }
      }
      boot_console_close();
      if (failed) closed_promise.reject(finish_error);
      else closed_promise.resolve();
    })();
    return finish_promise;
  };
  const fail = (error: unknown) => {
    if (!failed) {
      failed = true;
      finish_error = error;
    }
    return finish();
  };
  const close = () => void finish();

  try {
    // Never use a cached default kernel for a caller's explicitly verified image.
    const { sections, vmlinux, initramfs, memory: memory_type } = options.kernelImage
      ? await read_resources(options.kernelImage)
      : await load_resources();
    const initcpio = options.initcpio ? await options.initcpio : undefined;
    const module_pages = Number(memory_type.minimum);
    const initcpio_addr = module_pages * PAGE_SIZE;
    const pages = kernel_initial_pages(memory_type, initcpio?.byteLength ?? 0, options.memoryMiB);
    const preferred_maximum_pages = Math.max(pages, kernel_maximum_pages(memory_type, options.memoryMiB));
    const { memory: wasm_memory, maximum_pages } = allocate_shared_memory(
      pages,
      preferred_maximum_pages,
      undefined,
      memory_type.address,
    );
    assert(wasm_memory.buffer.byteLength === pages * PAGE_SIZE);
    remote_memory = new RemoteMemoryRegistry(wasm_memory);
    const memory_registry = remote_memory;

    const bootArgList = [...configured.args];
    if (cpus === 1) {
      const fastBootDefaults = [
        ["rcupdate.rcu_expedited=", "rcupdate.rcu_expedited=1"],
        ["dhash_entries=", "dhash_entries=4096"],
        ["ihash_entries=", "ihash_entries=4096"],
        ["thash_entries=", "thash_entries=1024"],
        ["uhash_entries=", "uhash_entries=256"],
      ] as const;
      for (const [prefix, arg] of fastBootDefaults) {
        if (!bootArgList.some((a) => a.startsWith(prefix))) {
          bootArgList.push(arg);
        }
      }
    }
    const devicetree: DeviceTreeNode = {
      "#address-cells": memory_type.address === "i64" ? 2 : 1,
      "#size-cells": memory_type.address === "i64" ? 2 : 1,
      chosen: {
        "rng-seed": crypto.getRandomValues(new Uint8Array(64)),
        bootargs: bootArgList.length > 0 ? `console=hvc0 ${bootArgList.join(" ")}` : "console=hvc0",
        ncpus: cpus,
      },
      aliases: {},
      memory: {
        device_type: "memory",
        reg:
          memory_type.address === "i64"
            ? [0n, BigInt(maximum_pages) * BigInt(PAGE_SIZE)]
            : [0, maximum_pages * PAGE_SIZE],
      },
      "reserved-memory": {
        "#address-cells": memory_type.address === "i64" ? 2 : 1,
        "#size-cells": memory_type.address === "i64" ? 2 : 1,
        ranges: undefined,
      },
    };

    for (const [i, dev] of devices.entries()) {
      const device = virtio_device_description(dev);
      devicetree[`virtio${i}`] = {
        compatible: `virtio,wasm`,
        "host-id": i,
        "virtio-device-id": device.device_id,
        features: device.features,
        config: device.config,
      };
    }
    const memory_reservations: { address: number; size: number }[] = [];

    if (initcpio) {
      const chosen = devicetree.chosen as DeviceTreeNode;
      chosen["linux,initrd-start"] = initcpio_addr;
      chosen["linux,initrd-end"] = initcpio_addr + initcpio.byteLength;
      new Uint8Array(wasm_memory.buffer).set(
        new Uint8Array(initcpio.buffer, initcpio.byteOffset, initcpio.byteLength),
        initcpio_addr,
      );
      memory_reservations.push({
        address: initcpio_addr,
        size: initcpio.byteLength,
      });
    }

    (devicetree.chosen as DeviceTreeNode).sections = section_properties(
      sections,
      memory_type.address === "i64" ? 2 : 1,
    );
    merge_snapshot_device_tree(devicetree, configured.deviceTree, devices);

    const generated_devicetree = generate_devicetree(devicetree, {
      memory_reservations,
    });

    // The imports must exist before instantiation returns the instance they
    // call back into, but they only run once exports.boot() starts the kernel.
    let instance: Instance | undefined;

    const spawn_standby = () => {
      if (closed || fork_profile_test) return;
      let on_message = (raw: unknown) => {
        const message = raw as WorkerMessage;
        if (message?.type === "worker_extension") {
          try {
            options.onWorkerMessage?.(message.provider, message.message);
          } catch (error) {
            void fail(error);
          }
        }
      };
      let on_error = (_error: Error) => {
        const idx = standby.indexOf(entry);
        if (idx >= 0) standby.splice(idx, 1);
        void entry.worker.terminate().catch(() => {});
      };
      const worker = platform.spawn_worker("standby", {
        on_message: (raw) => on_message(raw),
        on_error: (error) => on_error(error),
      });
      const entry: StandbyWorker = {
        worker,
        claim(handlers) {
          on_message = handlers.on_message;
          on_error = handlers.on_error;
        },
      };
      standby.push(entry);
      try {
        const execCache = hostExecModuleCacheSnapshot();
        worker.post({
          type: "prewarm",
          ...(options.workerImportProviders?.length
            ? { worker_import_providers: options.workerImportProviders }
            : {}),
          ...(execCache ? { exec_module_cache: execCache } : {}),
        } satisfies PrewarmMessage);
      } catch {
        const idx = standby.indexOf(entry);
        if (idx >= 0) standby.splice(idx, 1);
        void worker.terminate().catch(() => {});
      }
    };

    const schedule_refill = (target: number) => {
      if (closed || fork_profile_test || standby.length >= target || refill_timer !== undefined) return;
      refill_timer = setTimeout(() => {
        refill_timer = undefined;
        while (!closed && standby.length < target) spawn_standby();
      }, 0);
    };

    const start_worker = (name: string, init: InitMessage | ForwardedInitMessage) => {
      if (closed || user_copy_failed(init.user_copy_status)) {
        reject_user_copy(init.user_copy_status);
        if (init.type === "forwarded_init") init.port.close();
        return;
      }
      const spawn_profile = create_fork_profile(init.fork_profile, emit_fork_profile_record);
      const on_message = (raw: unknown) => {
          const message = raw as WorkerMessage;
          switch (message.type) {
            case "remote_memory":
              memory_registry.handle(message);
              break;
            case "spawn_worker":
              try {
                start_worker(message.name, {
                  type: "forwarded_init",
                  port: message.port,
                  user_copy_status: message.user_copy_status,
                  shared_user_prepare: message.shared_user_prepare,
                  ...(message.fork_profile ? { fork_profile: message.fork_profile } : {}),
                  ...(options.workerImportProviders?.length
                    ? { worker_import_providers: options.workerImportProviders }
                    : {}),
                });
              } catch (error) {
                message.port.close();
                if (!reject_user_copy(message.user_copy_status)) {
                  void fail(error);
                }
              }
              break;
            case "fork_profile_started":
              spawn_profile?.workerStarted();
              break;
            case "fork_profile_online":
              spawn_profile?.workerOnline();
              break;
            case "fork_profile_main_turn":
              spawn_profile?.mainTurn();
              break;
            case "fork_profile_module_ready":
              spawn_profile?.moduleReady(message.module_ns);
              break;
            case "fork_profile_init_posted":
              spawn_profile?.initPosted(message.queued_ns, message.post_ns);
              break;
            case "fork_profile_record":
              emit_fork_profile_record(message.line);
              break;
            case "worker_extension":
              try {
                options.onWorkerMessage?.(message.provider, message.message);
              } catch (error) {
                void fail(error);
              }
              break;
            case "exec_module_cache_put":
              recordHostExecModule(message.key, message.entry, message.fileKey);
              break;
            case "boot_console_write":
              boot_console_write(message.message);
              break;
            case "boot_console_close":
              boot_console_close();
              break;
            case "terminate_machine":
              switch (message.reason) {
                case MachineTerminationReason.Clean:
                  void finish();
                  break;
                case MachineTerminationReason.Panic:
                  void fail(new MachinePanicError());
                  break;
                default:
                  void fail(new Error(`unknown machine termination reason: ${message.reason}`));
              }
              break;
            case "run_on_main":
              assert(instance);
              wasm_table_get(instance.exports.__indirect_function_table, message.fn)!(message.arg);
              break;
            case "worker_exit": {
              // The worker closes itself after posting this message. Calling
              // terminate() here races that orderly shutdown and leaks the
              // worker's address-space reservations in WebKit.
              workers.delete(worker);
              break;
            }
            default:
              unreachable(message);
          }
      };
      const on_error = (error: Error) => {
        if (reject_user_copy(init.user_copy_status)) {
          void discard_worker(workers, worker).catch(() => {});
          return;
        }
        void fail(error);
      };
      let worker: WorkerHandle;
      if (!spawn_profile && standby.length > 0) {
        const entry = standby.shift()!;
        entry.claim({ on_message, on_error });
        worker = entry.worker;
      } else {
        worker = platform.spawn_worker(name, {
          profileStartup: Boolean(spawn_profile),
          on_message,
          on_error,
        });
      }
      spawn_profile?.workerConstructed();
      try {
        const copy_fault =
          init.user_copy_status && !init.shared_user_prepare ? next_copy_fault() : null;
        if (init.user_copy_status && !init.shared_user_prepare)
          mark_copy_timeout(init.user_copy_status, copy_fault);
        const execCache = hostExecModuleCacheSnapshot();
        post_worker_init(
          workers,
          worker,
          copy_fault || memoryGrants || execCache
            ? {
                ...init,
                ...(copy_fault ? { copy_fault } : {}),
                ...(memoryGrants ? { dylink_memory_grants: memoryGrants } : {}),
                ...(execCache ? { exec_module_cache: execCache } : {}),
              }
            : init,
          init.type === "forwarded_init" ? [init.port] : undefined,
        );
        if (init.user_copy_status !== null) {
          fork_pool_active = true;
        }
        if (fork_pool_active && !spawn_profile) {
          schedule_refill(STANDBY_POOL_SIZE);
        }
      } catch (error) {
        if (init.type === "forwarded_init") init.port.close();
        throw error;
      }
    };

    const spawn_worker = (
      fn: WasmAddress,
      arg: WasmAddress,
      name: string,
      user: UserContext | null,
      copy_user_memory: boolean,
      shared_user_prepare: boolean,
    ) => {
      // COPY originates only from userspace clone in a worker; never block the
      // browser's main agent waiting for a memory snapshot.
      assert(!copy_user_memory);
      assert(!shared_user_prepare, "main-thread kernel cannot prepare a shared dynamic Worker");
      start_worker(name, {
        type: "init",
        fn,
        arg,
        vmlinux,
        memory: wasm_memory,
        kernel_address: memory_type.address,
        user,
        user_copy_status: null,
        shared_user_prepare: false,
        ...(options.workerImportProviders?.length
          ? { worker_import_providers: options.workerImportProviders }
          : {}),
      });
      return 0;
    };

    const unavailable = () => {
      throw new Error("not available on main thread");
    };

    const imports = {
      env: { memory: wasm_memory },
      boot: {
        get_devicetree: (buf, size) => {
          const address = wasm_address_to_number(buf);
          const capacity = wasm_address_to_number(size, "device tree capacity");
          if (address === 0 && capacity === 0) {
            return wasm_address_from_number(generated_devicetree.byteLength, memory_type.address);
          }
          assert(capacity >= generated_devicetree.byteLength, "Device tree truncated");
          new Uint8Array(wasm_memory.buffer).set(generated_devicetree, address);
          return wasm_address_from_number(generated_devicetree.byteLength, memory_type.address);
        },
        get_initramfs: (buf, size) => {
          const address = wasm_address_to_number(buf);
          const capacity = wasm_address_to_number(size, "initramfs capacity");
          assert(capacity >= initramfs.byteLength, "Initramfs truncated");
          new Uint8Array(wasm_memory.buffer).set(initramfs, address);
          return initramfs.byteLength;
        },
      },
      kernel: kernel_imports({
        address: memory_type.address,
        is_worker: false,
        memory: wasm_memory,
        spawn_worker,
        boot_console_write,
        boot_console_close,
        terminate_machine: unavailable,
        run_on_main: unavailable,
        get_user_context: unavailable,
        worker_exit: unavailable,
      }),
      remote_memory: {
        copy(id, user, kernel, length, write) {
          return memory_registry.request({
            kind: write ? "write" : "read",
            id,
            user,
            kernel,
            length,
          });
        },
        release(id) {
          memory_registry.request({ kind: "release", id });
        },
      },
      user: {
        compile_cache_lookup: unavailable,
        compile_begin: unavailable,
        compile_write: unavailable,
        compile_end: unavailable,
        compile_abort: unavailable,
        instantiate: unavailable,
        call: unavailable,
        switch_entry: unavailable,
        call_signal_handler: unavailable,
        call_siginfo_handler: unavailable,
        read: unavailable,
        write: unavailable,
        write_zeroes: unavailable,
        futex_atomic_op: unavailable,
        futex_atomic_cmpxchg: unavailable,
        munmap: unavailable,
        mremap_fixed: unavailable,
        mmap_fixed: unavailable,
        madvise: unavailable,
        msync: unavailable,
        mmap: unavailable,
        mremap: unavailable,
        mremap_dontunmap: unavailable,
      },
      user_signal: {
        stack_pointer: unavailable,
        call_handler: unavailable,
      },
      user_context: user_context_imports(),
      user_fork: { entry: () => (memory_type.address === "i64" ? 0n : 0) },
      user_syscall: { slow: unavailable },
      user_brk: { layout: unavailable, update: unavailable },
      user_mmap_query: { span: unavailable },
      user_mmap_init: {
        capabilities: unavailable,
        map: unavailable,
      },
      user_mmap_stream: { capabilities: unavailable, map: unavailable },
      virtio: virtio_imports({
        memory: wasm_memory,
        memory_address: memory_type.address,
        devices,
        on_error: fail,
        trigger_irq(irq) {
          assert(instance);
          instance.exports.trigger_irq(irq);
        },
      }),
      fb: attach_framebuffer_plugins(wasm_memory, options.plugins ?? []),
    } satisfies Imports;

    instance = (await WebAssembly.instantiate(vmlinux, imports)) as Instance;
    instance.exports.boot();
    if (!fork_profile_test) {
      spawn_standby();
      schedule_refill(STANDBY_POOL_SIZE);
    }

    const machine: Machine = {
      memory: wasm_memory,
      bootConsole: boot_console.readable,
      closed: closed_promise.promise,
      exports: instance.exports,
      sharedMemory:
        typeof SharedArrayBuffer !== "undefined" &&
        wasm_memory.buffer instanceof SharedArrayBuffer,
      irqAddr: undefined,
      close,
      [Symbol.dispose]: close,
      async [Symbol.asyncDispose]() {
        close();
        await closed_promise.promise;
      },
    };
    await run_machine_booted(plugins, machine);
    return machine;
  } catch (error) {
    await finish();
    throw error;
  }
}
