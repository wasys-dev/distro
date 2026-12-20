// SPDX-License-Identifier: MIT

export interface ExecFileCacheMeta {
  addressWidth: "i32" | "i64";
  dev: bigint;
  ino: bigint;
  size: bigint;
  mtimeSec: bigint;
  mtimeNsec: number;
  ctimeSec: bigint;
  ctimeNsec: number;
  imageOffset: bigint;
}

export function formatExecFileCacheKey(meta: ExecFileCacheMeta): string {
  return `${meta.addressWidth}:${meta.dev.toString(16)}:${meta.ino.toString(16)}:${meta.size.toString(16)}:${meta.mtimeSec.toString(16)}:${(meta.mtimeNsec >>> 0).toString(16)}:${meta.ctimeSec.toString(16)}:${(meta.ctimeNsec >>> 0).toString(16)}:${meta.imageOffset.toString(16)}`;
}

/** Bounded LRU mapping inode/metadata file keys to compiled Wasm exec entries. */
export class ExecFileCache<T> {
  readonly #maxEntries: number;
  readonly #entries = new Map<string, T>();

  constructor(maxEntries = 256) {
    this.#maxEntries = maxEntries;
  }

  get size(): number {
    return this.#entries.size;
  }

  get(key: string): T | undefined {
    const entry = this.#entries.get(key);
    if (entry === undefined) return undefined;
    this.#entries.delete(key);
    this.#entries.set(key, entry);
    return entry;
  }

  set(key: string, entry: T): void {
    if (!key) return;
    if (this.#entries.has(key)) {
      this.#entries.delete(key);
    } else if (this.#entries.size >= this.#maxEntries) {
      const oldest = this.#entries.keys().next().value;
      if (oldest !== undefined) this.#entries.delete(oldest);
    }
    this.#entries.set(key, entry);
  }

  clear(): void {
    this.#entries.clear();
  }
}

export function resolveExecMemoryMaximum(
  minimum: number,
  rawMaximum: number,
  rlimitPages: number,
): number {
  const maximum = Math.min(rawMaximum, rlimitPages >>> 0);
  return maximum < minimum ? -12 : maximum;
}
