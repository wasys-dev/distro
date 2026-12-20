// SPDX-License-Identifier: MIT

export const STANDBY_PREINST_MAX_INITIAL_BYTES = 64 * 1024 * 1024;
const WASM_PAGE_BYTES = 65536;
const WASM_SECTION_START = 8;

function readUnsignedLeb128(bytes: Uint8Array, offset: number): { value: number; next: number } | null {
  let result = 0;
  let shift = 0;
  let pos = offset;
  while (pos < bytes.byteLength && shift <= 28) {
    const byte = bytes[pos++]!;
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result >>> 0, next: pos };
    }
    shift += 7;
  }
  return null;
}

/**
 * Inspect raw Wasm binary bytes for section ID 8 (start section).
 * Returns true conservatively if the header or section framing is invalid.
 */
export function wasmModuleHasStartSection(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 8) return true;
  if (
    bytes[0] !== 0x00 ||
    bytes[1] !== 0x61 ||
    bytes[2] !== 0x73 ||
    bytes[3] !== 0x6d ||
    bytes[4] !== 0x01 ||
    bytes[5] !== 0x00 ||
    bytes[6] !== 0x00 ||
    bytes[7] !== 0x00
  ) {
    return true;
  }
  let pos = 8;
  while (pos < bytes.byteLength) {
    const sectionId = bytes[pos++]!;
    const size = readUnsignedLeb128(bytes, pos);
    if (!size) return true;
    if (size.next + size.value > bytes.byteLength) return true;
    if (sectionId === WASM_SECTION_START) return true;
    // Non-custom sections are strictly ordered; once past 8 no start section exists.
    if (sectionId !== 0 && sectionId > WASM_SECTION_START) return false;
    pos = size.next + size.value;
  }
  return false;
}

export interface PreinstantiatedSlotMeta<T> {
  key: string;
  minimumPages: number;
  maximumPages: number;
  hasStartSection: boolean;
  value: T;
  dispose?: () => void;
}

/**
 * Strict 1-slot, consume-at-most-once holder for pre-instantiated exec modules.
 * Every claim, mismatch, replacement, or clear immediately empties the slot.
 */
export class StandbyPreinstantiatedExec<T> {
  readonly #maxInitialBytes: number;
  #slot: PreinstantiatedSlotMeta<T> | null = null;

  constructor(maxInitialBytes = STANDBY_PREINST_MAX_INITIAL_BYTES) {
    this.#maxInitialBytes = maxInitialBytes;
  }

  get hasSlot(): boolean {
    return this.#slot !== null;
  }

  get slotKey(): string | null {
    return this.#slot?.key ?? null;
  }

  canStore(minimumPages: number, hasStartSection: boolean): boolean {
    if (hasStartSection) return false;
    if (!Number.isSafeInteger(minimumPages) || minimumPages < 0) return false;
    return minimumPages * WASM_PAGE_BYTES <= this.#maxInitialBytes;
  }

  store(slot: PreinstantiatedSlotMeta<T>): boolean {
    if (!slot.key || !this.canStore(slot.minimumPages, slot.hasStartSection)) {
      this.clear();
      slot.dispose?.();
      return false;
    }
    this.clear();
    this.#slot = slot;
    return true;
  }

  claim(key: string, resolvedMaximumPages: number): PreinstantiatedSlotMeta<T> | null {
    const slot = this.#slot;
    this.#slot = null;
    if (!slot) return null;
    if (slot.key !== key || slot.maximumPages !== (resolvedMaximumPages >>> 0)) {
      slot.dispose?.();
      return null;
    }
    return slot;
  }

  clear(): void {
    const slot = this.#slot;
    this.#slot = null;
    slot?.dispose?.();
  }
}

/**
 * Mutable binding holder allowing a pre-instantiated WebAssembly.Instance's
 * imported host closures to be rebound safely when claimed by InitMessage.
 */
export class ActiveUserBindingHolder<T> {
  #current: T | null = null;

  bind(target: T): void {
    this.#current = target;
  }

  unbind(): void {
    this.#current = null;
  }

  get(): T | null {
    return this.#current;
  }

  require(): T {
    const current = this.#current;
    if (current === null) {
      throw new Error("preinstantiated exec module invoked without active process binding");
    }
    return current;
  }
}

const KNOWN_REBINDABLE_IMPORT_NAMESPACES = new Set([
  "env",
  "linux",
  "linux_user_poll",
  "linux_vfs_seq",
  "linux_dlopen",
  "linux_fork",
  "linux_mmap_init",
  "linux_signal",
  "linux_signal_syscall",
  "linux_signal_cancel",
]);

/**
 * Check whether every import of a module is safely rebindable at claim time.
 * Only env.memory and linux_user_poll.thread_pointer are accepted as non-function imports.
 */
export function canPreinstantiateImports(
  imports: readonly WebAssembly.ModuleImportDescriptor[],
  extraProviderNamespaces: ReadonlySet<string> = new Set(),
): boolean {
  for (const entry of imports) {
    if (
      !KNOWN_REBINDABLE_IMPORT_NAMESPACES.has(entry.module) &&
      !extraProviderNamespaces.has(entry.module)
    ) {
      return false;
    }
    if (entry.kind === "function") continue;
    if (entry.kind === "memory" && entry.module === "env" && entry.name === "memory") continue;
    if (
      entry.kind === "global" &&
      entry.module === "linux_user_poll" &&
      entry.name === "thread_pointer"
    ) {
      continue;
    }
    return false;
  }
  return true;
}
