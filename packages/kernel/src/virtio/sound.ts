// SPDX-License-Identifier: MIT

import { assert } from "../util.ts";
import { VirtioController, type VirtioDevice, type Virtqueue } from "./core.ts";
import {
  createSoundRing,
  SOUND_FORMAT_S16_LE,
  SOUND_FORMAT_U8,
  SoundRingWriter,
  type SoundEvent,
  type SoundFormat,
} from "./sound-ring.ts";

/** Virtio device ID for `virtio-snd` (`VIRTIO_ID_SOUND`). */
export const VIRTIO_ID_SOUND = 25;

export const VirtioSndRequest = {
  R_PCM_INFO: 0x0100,
  R_PCM_SET_PARAMS: 0x0101,
  R_PCM_PREPARE: 0x0102,
  R_PCM_RELEASE: 0x0103,
  R_PCM_START: 0x0104,
  R_PCM_STOP: 0x0105,
} as const;

export const VirtioSndStatus = {
  S_OK: 0x8000,
  S_BAD_MSG: 0x8001,
  S_NOT_SUPP: 0x8002,
  S_IO_ERR: 0x8003,
} as const;

const VIRTIO_SND_D_OUTPUT = 0;
const VIRTIO_SND_PCM_FMT_U8 = 3;
const VIRTIO_SND_PCM_FMT_S16 = 5;

const RATE_TABLE: readonly [number, number][] = [
  [8000, 1 << 1],
  [11025, 1 << 2],
  [16000, 1 << 3],
  [22050, 1 << 4],
  [32000, 1 << 5],
  [44100, 1 << 6],
  [48000, 1 << 7],
];

const SUPPORTED_FORMATS_MASK = (1 << VIRTIO_SND_PCM_FMT_U8) | (1 << VIRTIO_SND_PCM_FMT_S16);
const SUPPORTED_RATES_MASK = RATE_TABLE.reduce((acc, [, bit]) => acc | bit, 0);

function rateFromEnum(idx: number): number | undefined {
  // Standard virtio_snd_pcm_rate enum starts at 5512=0, 8000=1, 11025=2, 16000=3, 22050=4, 32000=5, 44100=6, 48000=7
  if (idx >= 1 && idx <= RATE_TABLE.length) return RATE_TABLE[idx - 1]?.[0];
  return undefined;
}

export interface SoundDeviceOptions {
  /** SharedArrayBuffer PCM ring capacity in bytes (power of two >= 1024). */
  ringCapacityBytes?: number;
  /** Optional callback invoked when a PCM playback buffer is queued. */
  onPcm?: (format: SoundFormat, pcm: Uint8Array) => void;
  /** Optional callback invoked on stream state transitions. */
  onEvent?: (event: SoundEvent) => void;
}

export interface SoundDevice extends VirtioDevice {
  readonly ring: SharedArrayBuffer;
  readonly writer: SoundRingWriter;
  readonly activeFormat: SoundFormat | undefined;
}

function concatReadable(chain: Iterable<{ writable: boolean; array: Uint8Array }>): Uint8Array {
  const parts: Uint8Array[] = [];
  let total = 0;
  for (const desc of chain) {
    if (!desc.writable && desc.array.byteLength > 0) {
      parts.push(desc.array);
      total += desc.array.byteLength;
    }
  }
  if (parts.length === 1) return parts[0]!;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function writeResponse(
  chain: Iterable<{ writable: boolean; array: Uint8Array }>,
  payload: Uint8Array,
): number {
  let offset = 0;
  for (const desc of chain) {
    if (!desc.writable) continue;
    const take = Math.min(desc.array.byteLength, payload.byteLength - offset);
    if (take > 0) {
      desc.array.set(payload.subarray(offset, offset + take), 0);
      offset += take;
    }
    if (offset >= payload.byteLength) break;
  }
  return offset;
}

export function soundDevice(options: SoundDeviceOptions = {}): SoundDevice {
  const ring = createSoundRing(options.ringCapacityBytes);
  const writer = new SoundRingWriter(ring);
  let activeFormat: SoundFormat | undefined;

  const configBytes = new Uint8Array(12);
  const configView = new DataView(configBytes.buffer);
  configView.setUint32(0, 0, true); // jacks
  configView.setUint32(4, 1, true); // streams
  configView.setUint32(8, 0, true); // chmaps

  function emitEvent(ev: SoundEvent) {
    writer.writeEvent(ev);
    options.onEvent?.(ev);
  }

  function handleControl(queue: Virtqueue) {
    for (const chain of queue) {
      const req = concatReadable(chain);
      if (req.byteLength < 4) {
        const resp = new Uint8Array(4);
        new DataView(resp.buffer).setUint32(0, VirtioSndStatus.S_BAD_MSG, true);
        chain.release(writeResponse(chain, resp));
        continue;
      }
      const view = new DataView(req.buffer, req.byteOffset, req.byteLength);
      const code = view.getUint32(0, true);

      if (code === VirtioSndRequest.R_PCM_INFO && req.byteLength >= 16) {
        const startId = view.getUint32(4, true);
        const count = view.getUint32(8, true);
        if (startId !== 0 || count !== 1) {
          const resp = new Uint8Array(4);
          new DataView(resp.buffer).setUint32(0, VirtioSndStatus.S_BAD_MSG, true);
          chain.release(writeResponse(chain, resp));
          continue;
        }
        // hdr (4B) + 1 * virtio_snd_pcm_info (32B)
        const resp = new Uint8Array(36);
        const rv = new DataView(resp.buffer);
        rv.setUint32(0, VirtioSndStatus.S_OK, true);
        rv.setUint32(4, 0, true); // hda_fn_nid
        rv.setUint32(8, 0, true); // features
        rv.setBigUint64(12, BigInt(SUPPORTED_FORMATS_MASK), true);
        rv.setBigUint64(20, BigInt(SUPPORTED_RATES_MASK), true);
        resp[28] = VIRTIO_SND_D_OUTPUT;
        resp[29] = 1; // channels_min
        resp[30] = 2; // channels_max
        chain.release(writeResponse(chain, resp));
        continue;
      }

      if (code === VirtioSndRequest.R_PCM_SET_PARAMS && req.byteLength >= 24) {
        const streamId = view.getUint32(4, true);
        const channels = req[20]!;
        const fmtCode = req[21]!;
        const rateIdx = req[22]!;
        const rate = rateFromEnum(rateIdx);
        const format =
          fmtCode === VIRTIO_SND_PCM_FMT_S16
            ? SOUND_FORMAT_S16_LE
            : fmtCode === VIRTIO_SND_PCM_FMT_U8
              ? SOUND_FORMAT_U8
              : 0;
        const resp = new Uint8Array(4);
        const rv = new DataView(resp.buffer);
        if (streamId !== 0 || channels < 1 || channels > 2 || !rate || format === 0) {
          rv.setUint32(0, VirtioSndStatus.S_BAD_MSG, true);
        } else {
          const sampleBytes = format === SOUND_FORMAT_U8 ? 1 : 2;
          activeFormat = { rate, channels, format, frameBytes: sampleBytes * channels };
          rv.setUint32(0, VirtioSndStatus.S_OK, true);
        }
        chain.release(writeResponse(chain, resp));
        continue;
      }

      const streamId = req.byteLength >= 8 ? view.getUint32(4, true) : 0xffffffff;
      const resp = new Uint8Array(4);
      const rv = new DataView(resp.buffer);
      if (streamId !== 0) {
        rv.setUint32(0, VirtioSndStatus.S_BAD_MSG, true);
      } else if (code === VirtioSndRequest.R_PCM_PREPARE) {
        emitEvent("prepare");
        rv.setUint32(0, VirtioSndStatus.S_OK, true);
      } else if (code === VirtioSndRequest.R_PCM_START) {
        emitEvent("start");
        rv.setUint32(0, VirtioSndStatus.S_OK, true);
      } else if (code === VirtioSndRequest.R_PCM_STOP) {
        emitEvent("stop");
        rv.setUint32(0, VirtioSndStatus.S_OK, true);
      } else if (code === VirtioSndRequest.R_PCM_RELEASE) {
        emitEvent("close");
        rv.setUint32(0, VirtioSndStatus.S_OK, true);
      } else {
        rv.setUint32(0, VirtioSndStatus.S_NOT_SUPP, true);
      }
      chain.release(writeResponse(chain, resp));
    }
  }

  function handleEvent(_queue: Virtqueue) {
    // Eventq is reserved for asynchronous jack/xrun notifications.
  }

  function makeStatus8(statusCode: number): Uint8Array {
    const out = new Uint8Array(8);
    new DataView(out.buffer).setUint32(0, statusCode, true);
    return out;
  }
  const TX_STATUS_OK = makeStatus8(VirtioSndStatus.S_OK);
  const TX_STATUS_BAD_MSG = makeStatus8(VirtioSndStatus.S_BAD_MSG);
  const RX_STATUS_NOT_SUPP = makeStatus8(VirtioSndStatus.S_NOT_SUPP);

  function handleTx(queue: Virtqueue) {
    for (const chain of queue) {
      const req = concatReadable(chain);
      if (req.byteLength < 4) {
        chain.release(writeResponse(chain, TX_STATUS_BAD_MSG));
        continue;
      }
      const streamId = (req[0]! | (req[1]! << 8) | (req[2]! << 16) | (req[3]! << 24)) >>> 0;
      if (streamId !== 0 || !activeFormat) {
        chain.release(writeResponse(chain, TX_STATUS_BAD_MSG));
        continue;
      }
      const pcm = req.subarray(4);
      if (pcm.byteLength > 0) {
        writer.writePcm(activeFormat, pcm);
        options.onPcm?.(activeFormat, pcm);
      }
      chain.release(writeResponse(chain, TX_STATUS_OK));
    }
  }

  function handleRx(queue: Virtqueue) {
    for (const chain of queue) {
      chain.release(writeResponse(chain, RX_STATUS_NOT_SUPP));
    }
  }

  function reset() {
    activeFormat = undefined;
  }

  const controller = new VirtioController(
    {
      deviceId: VIRTIO_ID_SOUND,
      config: configBytes,
    },
    {
      queues: [handleControl, handleEvent, handleTx, handleRx],
      reset,
    },
  );

  return controller.expose({
    get ring() {
      return ring;
    },
    get writer() {
      return writer;
    },
    get activeFormat() {
      return activeFormat;
    },
  });
}
