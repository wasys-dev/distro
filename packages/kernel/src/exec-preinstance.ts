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
