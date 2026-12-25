import { describe, expect, it } from "vitest";

import {
  encodePack,
  findDirectoryRange,
  HexPackCache,
  HexPackError,
  HexPackReader,
  MAX_UINT64,
  NetworkError,
  r2Source,
  StalePackError,
  type ByteRangeReadOptions,
  type ByteRangeResponse,
  type ByteSource,
  type DirectoryEntry,
  type R2BucketLike,
  type R2ObjectBodyLike,
} from "../src/index.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

function makePatternBytes(size: number, seed: number): Uint8Array {
  const out = new Uint8Array(size);
  let s = (seed + 1) >>> 0;
  for (let i = 0; i < size; i += 1) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    out[i] = (s >>> 24) & 0xff;
  }
  return out;
}

interface MeteredCall {
  offset: number;
  length: number;
  ifMatch?: string | undefined;
  bypassCache?: boolean | undefined;
}

function makeMeteredBufferSource(
  getBytes: () => { bytes: Uint8Array; etag?: string },
): { source: ByteSource; calls: MeteredCall[] } {
  const calls: MeteredCall[] = [];
  const source: ByteSource = {
    async read(
      offset: number,
      length: number,
      opts?: ByteRangeReadOptions,
    ): Promise<ByteRangeResponse> {
      calls.push({
        offset,
        length,
        ifMatch: opts?.ifMatch,
        bypassCache: opts?.bypassCache,
      });
      const { bytes, etag } = getBytes();
      if (opts?.ifMatch && etag && opts.ifMatch !== etag) {
        throw new StalePackError("ETag mismatch", opts.ifMatch, etag);
      }
      const end = Math.min(bytes.byteLength, offset + length);
      return {
        bytes: bytes.subarray(offset, end),
        totalLength: bytes.byteLength,
        etag,
        fullArchive: false,
      };
    },
  };
  return { source, calls };
}

describe("v0.5.0: getSlice() and getSuffix() sub-range payload access", () => {
  it("reads exact positive, negative, suffix, clamped, and zero-length slices in Mode 0 and Mode 1", async () => {
    const bigPayload = makePatternBytes(20_000, 77);
    const smallPayload = enc.encode("0123456789abcdef");

    const mode0Archive = await encodePack(
      [
        { key: 10n, value: smallPayload },
        { key: 20n, value: bigPayload },
        { key: 30n, value: new Uint8Array(0) },
      ],
      { wholePackMaxBytes: 128 * 1024, internalCompression: "gzip", payloadCompression: "none" },
    );

    const mode1Archive = await encodePack(
      [
        { key: 10n, value: smallPayload },
        { key: 20n, value: bigPayload },
        { key: 30n, value: new Uint8Array(0) },
      ],
      { wholePackMaxBytes: 0, internalCompression: "gzip", payloadCompression: "none" },
    );

    for (const [label, archive] of [
      ["Mode 0", mode0Archive],
      ["Mode 1", mode1Archive],
    ] as const) {
      const { source, calls } = makeMeteredBufferSource(() => ({ bytes: archive, etag: '"v1"' }));
      const reader = HexPackReader.fromSource(source, { prefetchBytes: 256 });

      // Trailing suffix read on 20 KiB entry should fetch ONLY 64 bytes in Mode 1.
      const suffix = await reader.getSuffix(20n, 64);
      expect(suffix.entryLength, label).toBe(20_000);
      expect(suffix.sliceOffset, label).toBe(20_000 - 64);
      expect(suffix.value, label).toEqual(bigPayload.subarray(20_000 - 64));

      if (label === "Mode 1") {
        // Verify we did NOT download the full 20 KiB payload — only the 64-byte suffix.
        const dataCalls = calls.filter((c) => c.length === 64);
        expect(dataCalls.length).toBe(1);
        expect(suffix.stats.bytesFetched).toBeLessThan(1024);
      }

      // Positive middle slice
      const mid = await reader.getSlice(20n, 1024, 128);
      expect(mid.sliceOffset).toBe(1024);
      expect(mid.value).toEqual(bigPayload.subarray(1024, 1024 + 128));

      // Negative offset larger than entry length clamps to 0 and returns whole entry.
      const clamped = await reader.getSuffix(10n, 4096);
      expect(clamped.entryLength).toBe(16);
      expect(clamped.sliceOffset).toBe(0);
      expect(dec.decode(clamped.value!)).toBe("0123456789abcdef");

      // Offset past end & zero length & empty entry require 0 extra GETs.
      const callsBeforeZero = calls.length;
      const pastEnd = await reader.getSlice(10n, 999, 10);
      expect(pastEnd.value).toEqual(new Uint8Array(0));
      expect(pastEnd.sliceOffset).toBe(16);

      const zeroLen = await reader.getSlice(10n, 4, 0);
      expect(zeroLen.value).toEqual(new Uint8Array(0));
      expect(zeroLen.sliceOffset).toBe(4);

      const emptyEntry = await reader.getSuffix(30n, 32);
      expect(emptyEntry.entryLength).toBe(0);
      expect(emptyEntry.sliceOffset).toBe(0);
      expect(emptyEntry.value).toEqual(new Uint8Array(0));

      const absent = await reader.getSlice(999n, 0, 16);
      expect(absent.value).toBeNull();
      expect(absent.entryLength).toBeNull();
      expect(absent.sliceOffset).toBeNull();
      expect(calls.length).toBe(callsBeforeZero);
    }
  });

  it("rejects compressed Mode 1 payloads and invalid arguments cleanly", async () => {
    const compressed = await encodePack([{ key: 1n, value: enc.encode("hello world") }], {
      wholePackMaxBytes: 0,
      payloadCompression: "gzip",
    });
    const reader = HexPackReader.fromBytes(compressed);

    await expect(reader.getSlice(1n, 0, 5)).rejects.toThrow(HexPackError);
    await expect(reader.getSlice(1n, 0, -1)).rejects.toThrow(HexPackError);
    await expect(reader.getSlice(1n, 1.5, 4)).rejects.toThrow(HexPackError);
    await expect(reader.getSuffix(1n, -10)).rejects.toThrow(HexPackError);
  });
});

describe("v0.5.0: keysInRange() and getRange() ordered scans", () => {
  it("handles findDirectoryRange run-length & leaf-pointer edge cases", () => {
    const dirs: DirectoryEntry[] = [
      { key: 10n, offset: 0, length: 10, runLength: 5 }, // 10..14
      { key: 20n, offset: 10, length: 10, runLength: 0 }, // leaf 20..29
      { key: 30n, offset: 20, length: 10, runLength: 1 }, // 30
    ];
    expect(findDirectoryRange(dirs, 12n, 13n).map((d) => d.key)).toEqual([10n]);
    expect(findDirectoryRange(dirs, 14n, 20n).map((d) => d.key)).toEqual([10n, 20n]);
    expect(findDirectoryRange(dirs, 15n, 19n)).toEqual([]);
    expect(findDirectoryRange(dirs, 25n, 28n).map((d) => d.key)).toEqual([20n]);
    expect(findDirectoryRange(dirs, 30n, 100n).map((d) => d.key)).toEqual([30n]);
    expect(findDirectoryRange(dirs, 50n, 40n)).toEqual([]);
  });

  it("scans only overlapping leaf directories in 2-level Mode 1 and supports deduplicated runs, bounds, and limit", async () => {
    // 1,200 entries with tiny rootDirBudgetBytes -> guaranteed multi-leaf 2-level Mode 1.
    // Keys 100..119 share an identical payload to exercise multi-key directory runs (`runLength > 1`).
    const shared = enc.encode("shared-run-payload");
    const input = Array.from({ length: 1200 }, (_, i) => {
      const key = BigInt(i * 10);
      return {
        key: i >= 10 && i < 15 ? 100n + BigInt(i - 10) : key,
        value: i >= 10 && i < 15 ? shared : enc.encode(`val-${i}`),
        coord: [37.7 + (i % 40) * 0.001, -122.4 + Math.floor(i / 40) * 0.001] as const,
      };
    });
    // Ensure strictly unique keys
    const uniq = new Map<bigint, (typeof input)[number]>();
    for (const item of input) uniq.set(item.key, item);
    const entries = Array.from(uniq.values());

    const archive = await encodePack(entries, {
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 256,
      leafTargetEntries: 48,
      internalCompression: "gzip",
      payloadCompression: "gzip",
      deduplicate: true,
    });

    const { source, calls } = makeMeteredBufferSource(() => ({ bytes: archive, etag: '"r1"' }));
    const reader = HexPackReader.fromSource(source, { prefetchBytes: 1024 });
    const header = await reader.getHeader();
    expect(header.hasLeafDirs).toBe(true);

    // 1) Range slicing right through the middle of the deduplicated run 100..104: [101n, 103n].
    const runRes = await reader.getRange(101n, 103n);
    expect(runRes.entries.map((e) => e.key)).toEqual([101n, 102n, 103n]);
    expect(runRes.entries.every((e) => dec.decode(e.value) === "shared-run-payload")).toBe(true);

    // 2) Targeted high range: must NOT scan all ~25 leaf directories!
    const callsBefore = calls.length;
    const rangeKeys: bigint[] = [];
    for await (const k of reader.keysInRange(8000n, 8100n, { includeMin: false, includeMax: false })) {
      rangeKeys.push(k);
    }
    expect(rangeKeys).toEqual([8010n, 8020n, 8030n, 8040n, 8050n, 8060n, 8070n, 8080n, 8090n]);
    // At most 1-2 leaf dir fetches, zero Data Section fetches!
    expect(calls.length - callsBefore).toBeLessThanOrEqual(2);

    // 3) Limit stops early and returns exact ascending entries
    const limited = await reader.getRange(5000n, 9000n, { limit: 5 });
    expect(limited.entries.map((e) => e.key)).toEqual([5000n, 5010n, 5020n, 5030n, 5040n]);
    expect(dec.decode(limited.entries[0]!.value)).toBe("val-500");

    // 4) Boundary safety at 0n and MAX_UINT64 without overflow/underflow
    const emptyLow: bigint[] = [];
    for await (const k of reader.keysInRange(0n, 0n, { includeMax: false })) emptyLow.push(k);
    expect(emptyLow).toEqual([]);

    const emptyHigh: bigint[] = [];
    for await (const k of reader.keysInRange(MAX_UINT64, MAX_UINT64, { includeMin: false })) {
      emptyHigh.push(k);
    }
    expect(emptyHigh).toEqual([]);

    const zeroLimit = await reader.getRange(0n, MAX_UINT64, { limit: 0 });
    expect(zeroLimit.entries).toEqual([]);
  });

  it("supports keysInRange and getRange identically in Mode 0", async () => {
    const archive = await encodePack(
      [
        { key: 1n, value: enc.encode("a") },
        { key: 5n, value: enc.encode("b") },
        { key: 9n, value: enc.encode("c") },
      ],
      { wholePackMaxBytes: 128 * 1024 },
    );
    const reader = HexPackReader.fromBytes(archive);
    const keys: bigint[] = [];
    for await (const k of reader.keysInRange(1n, 9n, { includeMin: false, includeMax: true })) {
      keys.push(k);
    }
    expect(keys).toEqual([5n, 9n]);

    const got = await reader.getRange(1n, 9n, { limit: 2 });
    expect(got.entries.map((e) => [e.key, dec.decode(e.value)])).toEqual([
      [1n, "a"],
      [5n, "b"],
    ]);
  });
});

describe("v0.5.0: HexPackCache cross-request cachePrefix and retryOnStale self-healing", () => {
  it("reuses cached [0, prefetchBytes) prefix across isolated per-request readers with 0 redundant GETs", async () => {
    // 2-level Mode 1 archive whose metadata + leaf dirs + small early entries fit inside a 32 KiB prefix.
    const entries = Array.from({ length: 200 }, (_, i) => ({
      key: BigInt(i),
      value: makePatternBytes(120, i),
    }));
    const archive = await encodePack(entries, {
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 128,
      leafTargetEntries: 32,
      payloadCompression: "none",
      metadata: { dataset: "prefix-test", version: 1 },
    });

    const sharedCache = new HexPackCache(4 * 1024 * 1024);
    const { source: src1, calls: calls1 } = makeMeteredBufferSource(() => ({
      bytes: archive,
      etag: '"p1"',
    }));

    // Request 1: cold open fetches prefix once and populates sharedCache (open + prefix).
    const r1 = HexPackReader.fromSource(src1, {
      cache: sharedCache,
      cacheKey: "layer.hpk",
      cachePrefix: true,
      deduplicateInFlight: false,
      prefetchBytes: 32 * 1024,
    });
    const meta1 = await r1.getMetadata<{ dataset: string }>();
    expect(meta1?.dataset).toBe("prefix-test");
    expect(calls1.length).toBe(1);

    // Request 2: fresh request-scoped reader sharing only `sharedCache` — ZERO source reads!
    const { source: src2, calls: calls2 } = makeMeteredBufferSource(() => ({
      bytes: archive,
      etag: '"p1"',
    }));
    const r2 = HexPackReader.fromSource(src2, {
      cache: sharedCache,
      cacheKey: "layer.hpk",
      cachePrefix: true,
      deduplicateInFlight: false,
      prefetchBytes: 32 * 1024,
    });
    const meta2 = await r2.getMetadata<{ dataset: string }>();
    const hit2 = await r2.get(0n);
    const slice2 = await r2.getSlice(1n, -16, 16);
    expect(meta2?.dataset).toBe("prefix-test");
    expect(hit2.value).toEqual(entries[0]!.value);
    expect(slice2.value).toEqual(entries[1]!.value.subarray(104));
    expect(calls2.length).toBe(0);

    // Evicting the archive key clears open, leaf, and prefix atomically.
    sharedCache.evict("layer.hpk");
    const r3 = HexPackReader.fromSource(src2, {
      cache: sharedCache,
      cacheKey: "layer.hpk",
      cachePrefix: true,
      deduplicateInFlight: false,
      prefetchBytes: 32 * 1024,
    });
    await r3.get(0n);
    expect(calls2.length).toBe(1);
  });

  it("self-heals 1-shot on StalePackError with bypassCache: true and never infinite-loops", async () => {
    const v1 = await encodePack(
      [
        { key: 1n, value: makePatternBytes(8192, 1) },
        { key: 2n, value: makePatternBytes(8192, 2) },
      ],
      { wholePackMaxBytes: 0, payloadCompression: "none" },
    );
    const v2 = await encodePack(
      [
        { key: 1n, value: makePatternBytes(8192, 11) },
        { key: 2n, value: makePatternBytes(8192, 22) },
      ],
      { wholePackMaxBytes: 0, payloadCompression: "none" },
    );

    let current = { bytes: v1, etag: '"v1"' };
    const sharedCache = new HexPackCache(4 * 1024 * 1024);
    const { source, calls } = makeMeteredBufferSource(() => current);
    const staleEvents: unknown[] = [];

    const reader = HexPackReader.fromSource(source, {
      cache: sharedCache,
      cacheKey: "hot.hpk",
      cachePrefix: true,
      prefetchBytes: 256,
      retryOnStale: true,
      onStale: (err) => {
        staleEvents.push(err);
      },
    });

    // Warm directory under v1.
    const first = await reader.get(1n);
    expect(first.value).toEqual(makePatternBytes(8192, 1));
    expect(reader.currentEtag).toBe('"v1"');

    // Hot-swap remote archive to v2 between requests.
    current = { bytes: v2, etag: '"v2"' };

    const callsBeforeSwap = calls.length;
    const healed = await reader.getSlice(2n, -32, 32);
    expect(healed.value).toEqual(makePatternBytes(8192, 22).subarray(8192 - 32));
    expect(reader.currentEtag).toBe('"v2"');
    expect(staleEvents.length).toBe(1);
    expect(staleEvents[0]).toBeInstanceOf(StalePackError);
    // Retry calls must carry `bypassCache: true` so edge caches bypass stale slices.
    const retryCalls = calls.slice(callsBeforeSwap).filter((c) => c.bypassCache === true);
    expect(retryCalls.length).toBeGreaterThanOrEqual(2);

    // Persistent StalePackError on every read must fail after strictly 1 retry (no infinite loop).
    let etagCounter = 0;
    const constantlyChanging = makeMeteredBufferSource(() => ({
      bytes: v2,
      etag: `"changing-${++etagCounter}"`,
    }));
    const badReader = HexPackReader.fromSource(constantlyChanging.source, {
      prefetchBytes: 256,
      retryOnStale: true,
    });
    await expect(badReader.get(2n)).rejects.toThrow(StalePackError);
    expect(constantlyChanging.calls.length).toBe(4);
  });
});

describe("v0.5.0: r2Source() and HexPackReader.fromR2()", () => {
  it("reads ranged slices from an R2BucketLike binding, maps 404, and detects conditional precondition failure", async () => {
    const archive = await encodePack(
      [
        { key: 42n, value: enc.encode("r2-payload-42") },
        { key: 43n, value: enc.encode("r2-payload-43") },
      ],
      { wholePackMaxBytes: 0, payloadCompression: "none" },
    );

    let forcePreconditionFailure = false;
    const bucket: R2BucketLike = {
      async get(key, options): Promise<R2ObjectBodyLike | null> {
        if (key !== "layers/test.hpk") return null;
        if (forcePreconditionFailure && options?.onlyIf?.etagMatches) {
          // Cloudflare R2 returns an R2Object without `arrayBuffer` when `onlyIf` fails.
          return { size: archive.byteLength, httpEtag: '"v2"' };
        }
        const off = options?.range?.offset ?? 0;
        const len = options?.range?.length ?? archive.byteLength - off;
        const slice = archive.subarray(off, Math.min(archive.byteLength, off + len));
        return {
          size: archive.byteLength,
          httpEtag: '"v1"',
          etag: "v1-raw",
          async arrayBuffer() {
            return slice.slice().buffer;
          },
        };
      },
    };

    const reader = HexPackReader.fromR2(bucket, "layers/test.hpk", { prefetchBytes: 256 });
    const res = await reader.get(42n);
    expect(dec.decode(res.value!)).toBe("r2-payload-42");
    expect(reader.currentEtag).toBe('"v1"');

    const missingReader = HexPackReader.fromR2(bucket, "layers/absent.hpk");
    await expect(missingReader.get(1n)).rejects.toThrow(NetworkError);

    const condSource = r2Source(bucket, "layers/test.hpk", { conditionalRequests: true });
    forcePreconditionFailure = true;
    await expect(condSource.read(0, 96, { ifMatch: '"v1"' })).rejects.toThrow(StalePackError);
  });
});
