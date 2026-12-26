import { setTimeout as delay } from "node:timers/promises";
import { bufferSource } from "../dist/esm/index.js";

export const DEFAULT_SEED = 0x51a71a15;

/** Deterministic 32-bit PRNG (Mulberry32). */
export function createPrng(seed = DEFAULT_SEED) {
  let state = seed >>> 0;
  return () => {
    state |= 0;
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Deterministic incompressible byte buffer. */
export function makePayload(seed, sizeBytes) {
  const buf = new Uint8Array(sizeBytes);
  let s = (seed + 1) * 2654435761;
  for (let i = 0; i < sizeBytes; i += 1) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    buf[i] = s >>> 24;
  }
  return buf;
}

/** Deterministic moderately compressible structured payload. */
export function makeStructuredPayload(seed, sizeBytes) {
  const buf = new Uint8Array(sizeBytes);
  let s = (seed + 7) * 2246822519;
  const motif = new Uint8Array(32);
  for (let i = 0; i < motif.length; i += 1) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    motif[i] = (s >>> 24) & 0x3f;
  }
  for (let i = 0; i < sizeBytes; i += 1) {
    if ((i & 31) < 24) {
      buf[i] = motif[i & 31];
    } else {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      buf[i] = s >>> 24;
    }
  }
  return buf;
}

/**
 * Build a synthetic 2D grid of uint64 keys + coordinates + payloads.
 * - `sizeMode = "uniform"`: fixed payload size (`uniformBytes`) per entry.
 * - `sizeMode = "skewed"`: heavy-tailed mix (80% small 256 B, 15% medium 2 KiB, 5% large 16 KiB).
 */
export function buildSyntheticGrid(gridSide, options = {}) {
  const {
    sizeMode = "uniform",
    uniformBytes = 1024,
    seed = DEFAULT_SEED,
    keyNamespace = 0x100000000000000n,
  } = options;
  const rand = createPrng(seed);
  const cells = [];
  for (let y = 0; y < gridSide; y += 1) {
    for (let x = 0; x < gridSide; x += 1) {
      const idx = y * gridSide + x;
      const hash = BigInt((((idx * 2654435761) >>> 0) ^ (y * 2246822519)) >>> 0);
      const key = keyNamespace | (hash << 16n) | BigInt(idx & 0xffff);
      const lat = 10.0 + y * 0.002;
      const lng = 20.0 + x * 0.002;
      let sizeBytes = uniformBytes;
      if (sizeMode === "skewed") {
        const p = rand();
        if (p < 0.8) sizeBytes = 256;
        else if (p < 0.95) sizeBytes = 2048;
        else sizeBytes = 16384;
      }
      cells.push({
        x,
        y,
        idx,
        key,
        coord: [lat, lng],
        value: makePayload(seed + idx, sizeBytes),
      });
    }
  }
  return cells;
}

/** Exact byte-for-byte equality assertion for parity verification. */
export function assertBytesEqual(actual, expected, label) {
  if (!(actual instanceof Uint8Array) || !(expected instanceof Uint8Array)) {
    throw new Error(`Parity failure (${label}): expected Uint8Array pair`);
  }
  if (actual.byteLength !== expected.byteLength) {
    throw new Error(
      `Parity failure (${label}): length ${actual.byteLength} !== expected ${expected.byteLength}`,
    );
  }
  for (let i = 0; i < expected.byteLength; i += 1) {
    if (actual[i] !== expected[i]) {
      throw new Error(
        `Parity failure (${label}): byte mismatch at offset ${i} (got ${actual[i]}, expected ${expected[i]})`,
      );
    }
  }
}

export function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

/**
 * Compute sample count, central tendency, dispersion, 95% normal CI half-width,
 * and quantiles for reproducible timing and metric reporting.
 */
export function summarizeSamples(values, digits = 3) {
  const n = values.length;
  if (n === 0) {
    return { n: 0, mean: 0, sd: 0, ci95: 0, p50: 0, p95: 0, p99: 0, min: 0, max: 0 };
  }
  const sorted = [...values].sort((a, b) => a - b);
  let sum = 0;
  for (const v of sorted) sum += v;
  const mean = sum / n;
  let sq = 0;
  for (const v of sorted) {
    const d = v - mean;
    sq += d * d;
  }
  const sd = n > 1 ? Math.sqrt(sq / (n - 1)) : 0;
  const ci95 = n > 1 ? (1.96 * sd) / Math.sqrt(n) : 0;
  const round = (x) => Number(x.toFixed(digits));
  return {
    n,
    mean: round(mean),
    sd: round(sd),
    ci95: round(ci95),
    p50: round(percentile(sorted, 50)),
    p95: round(percentile(sorted, 95)),
    p99: round(percentile(sorted, 99)),
    min: round(sorted[0]),
    max: round(sorted[n - 1]),
  };
}

export function cpuUsageDeltaMs(start) {
  const d = process.cpuUsage(start);
  return Number(((d.user + d.system) / 1000).toFixed(3));
}

/**
 * Local in-memory buffer byte source with request/byte metering.
 * Preserves native `bufferSource` behavior (`fullArchive: true`).
 */
export function meteredLocalBufferSource(bytes, etag = '"local-v1"') {
  const base = bufferSource(bytes, { etag });
  const stats = { reads: 0, bytesRequested: 0, bytesReturned: 0 };
  return {
    stats,
    reset() {
      stats.reads = 0;
      stats.bytesRequested = 0;
      stats.bytesReturned = 0;
    },
    source: {
      async read(offset, length, opts) {
        stats.reads += 1;
        stats.bytesRequested += length;
        const res = await base.read(offset, length, opts);
        stats.bytesReturned += res.bytes.byteLength;
        return res;
      },
      size: base.size,
    },
  };
}

/**
 * Controlled partial-content range source (`fullArchive: false` unless `[0, size)`),
 * supporting exact read/byte metering, dynamic archive/ETag swaps, and abortable latency.
 */
export function controlledRangeSource(initialBytes, options = {}) {
  let activeBytes = initialBytes;
  let activeEtag = options.etag ?? '"range-v1"';
  const rttMs = options.rttMs ?? 0;
  const bandwidthMBps = options.bandwidthMBps ?? 0;
  const onRead = options.onRead ?? null;
  const stats = {
    reads: 0,
    bytesRequested: 0,
    bytesReturned: 0,
    abortedReads: 0,
    bypassReads: 0,
  };

  const abortError = (signal) => {
    if (signal?.reason instanceof Error) return signal.reason;
    const err = new Error("The operation was aborted");
    err.name = "AbortError";
    return err;
  };

  return {
    stats,
    reset() {
      stats.reads = 0;
      stats.bytesRequested = 0;
      stats.bytesReturned = 0;
      stats.abortedReads = 0;
      stats.bypassReads = 0;
    },
    swap(nextBytes, nextEtag) {
      activeBytes = nextBytes;
      activeEtag = nextEtag;
    },
    source: {
      async read(offset, length, opts) {
        const signal = opts?.signal;
        if (signal?.aborted) {
          stats.abortedReads += 1;
          throw abortError(signal);
        }
        if (opts?.bypassCache) stats.bypassReads += 1;
        if (onRead) {
          onRead({ offset, length, opts, readIndex: stats.reads, swap: (b, e) => { activeBytes = b; activeEtag = e; } });
        }
        const snapBytes = activeBytes;
        const snapEtag = activeEtag;
        const start = Math.min(offset, snapBytes.byteLength);
        const end = Math.min(snapBytes.byteLength, start + length);
        const transferMs =
          bandwidthMBps > 0 ? ((end - start) / (bandwidthMBps * 1024 * 1024)) * 1000 : 0;
        const totalDelayMs = rttMs + transferMs;
        if (totalDelayMs > 0) {
          try {
            await delay(totalDelayMs, undefined, signal ? { signal } : undefined);
          } catch {
            stats.abortedReads += 1;
            throw abortError(signal);
          }
        }
        if (signal?.aborted) {
          stats.abortedReads += 1;
          throw abortError(signal);
        }
        stats.reads += 1;
        stats.bytesRequested += length;
        const slice = snapBytes.slice(start, end);
        stats.bytesReturned += slice.byteLength;
        return {
          bytes: slice,
          totalLength: snapBytes.byteLength,
          etag: snapEtag,
          fullArchive: false,
        };
      },
      async size() {
        return activeBytes.byteLength;
      },
    },
  };
}
