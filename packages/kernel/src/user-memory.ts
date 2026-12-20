// SPDX-License-Identifier: MIT
// Linux user-access residue: zero means success, otherwise bytes not copied.
// A C NULL user pointer is not a mapping, even though Wasm memory contains byte 0.
import {
  memory_bytes,
  wasm_size_to_number,
  wasm_pointer_to_number,
  refresh_memory_range,
  type WasmAddress,
} from "./wasm.ts";

let cached_kernel_buf: ArrayBufferLike | null = null;
let cached_kernel_view: Uint8Array | null = null;
let cached_user_buf: ArrayBufferLike | null = null;
let cached_user_view: Uint8Array | null = null;

function get_kernel_view(memory: WebAssembly.Memory): Uint8Array {
  const buf = memory.buffer;
  if (cached_kernel_view && cached_kernel_buf === buf && cached_kernel_view.byteLength === buf.byteLength) {
    return cached_kernel_view;
  }
  const view = new Uint8Array(buf);
  cached_kernel_buf = buf;
  cached_kernel_view = view;
  return view;
}

function get_user_view(memory: WebAssembly.Memory): Uint8Array {
  const buf = memory.buffer;
  if (cached_user_view && cached_user_buf === buf && cached_user_view.byteLength === buf.byteLength) {
    return cached_user_view;
  }
  const view = new Uint8Array(buf);
  cached_user_buf = buf;
  cached_user_view = view;
  return view;
}

function copy(
  user: WebAssembly.Memory,
  userPointer: WasmAddress,
  kernel: WebAssembly.Memory,
  kernelPointer: WasmAddress,
  length: WasmAddress,
  toUser: boolean,
): number {
  const count = wasm_size_to_number(length);
  if (!count) return 0;
  let kernelOff: number;
  let kernelView: Uint8Array;
  try {
    refresh_memory_range(kernel, kernelPointer, count);
    kernelOff = wasm_pointer_to_number(kernelPointer);
    kernelView = get_kernel_view(kernel);
  } catch {
    return count;
  }
  if (kernelOff < 0 || kernelOff + count > kernelView.byteLength) return count;
  if (userPointer === 0 || userPointer === 0n) return count;
  let userOff: number;
  let userView: Uint8Array;
  try {
    userOff = wasm_pointer_to_number(userPointer);
    refresh_memory_range(user, userPointer, count);
    userView = get_user_view(user);
  } catch {
    return count;
  }
  const available = userView.byteLength - userOff;
  if (userOff < 0 || available <= 0) return count;
  const n = count < available ? count : available;
  try {
    if (n <= 32) {
      if (toUser) {
        for (let i = 0; i < n; i++) userView[userOff + i] = kernelView[kernelOff + i]!;
      } else {
        for (let i = 0; i < n; i++) kernelView[kernelOff + i] = userView[userOff + i]!;
      }
    } else if (toUser) {
      userView.set(kernelView.subarray(kernelOff, kernelOff + n), userOff);
    } else {
      kernelView.set(userView.subarray(userOff, userOff + n), kernelOff);
    }
    return count - n;
  } catch {
    return count;
  }
}

export function read_user_memory(
  kernel: WebAssembly.Memory,
  to: WasmAddress,
  user: WebAssembly.Memory,
  from: WasmAddress,
  length: WasmAddress,
): number {
  return copy(user, from, kernel, to, length, false);
}

export function write_user_memory(
  user: WebAssembly.Memory,
  to: WasmAddress,
  kernel: WebAssembly.Memory,
  from: WasmAddress,
  length: WasmAddress,
): number {
  return copy(user, to, kernel, from, length, true);
}

export function clear_user_memory(
  user: WebAssembly.Memory,
  to: WasmAddress,
  length: WasmAddress,
): number {
  const count = wasm_size_to_number(length);
  if (!count) return 0;
  if (to === 0 || to === 0n) return count;
  let userOff: number;
  let userView: Uint8Array;
  try {
    userOff = wasm_pointer_to_number(to);
    refresh_memory_range(user, to, count);
    userView = get_user_view(user);
  } catch {
    return count;
  }
  const available = userView.byteLength - userOff;
  if (userOff < 0 || available <= 0) return count;
  const n = count < available ? count : available;
  try {
    userView.fill(0, userOff, userOff + n);
    return count - n;
  } catch {
    return count;
  }
}

export function user_atomic_word(
  user: WebAssembly.Memory,
  pointer: WasmAddress,
): Int32Array | null {
  try {
    const address = wasm_pointer_to_number(pointer);
    if (!address || address % 4 !== 0) return null;
    refresh_memory_range(user, pointer, 4);
    const bytes = memory_bytes(user, address, 4);
    return bytes ? new Int32Array(bytes.buffer, bytes.byteOffset, 1) : null;
  } catch {
    return null;
  }
}
