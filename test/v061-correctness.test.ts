import { describe, expect, it } from "vitest";
import {
  encodePack,
  HexPackCache,
  HexPackReader,
  planRanges,
  type ByteRangeResponse,
  type ByteSource,
  type RangeSpan,
} from "../src/index.js";

describe("v0.6.1 archive correctness regressions", () => {
  it("planRanges enforces maxSpanBytes across 3 GiB of contiguous touching spans", () => {
    const spanLen = 10 * 1024; // 10 KiB
    const count = 314_573; // > 3 GiB (3,072 MiB)
    const spans: RangeSpan[] = new Array(count);
    for (let i = 0; i < count; i += 1) {
      spans[i] = { offset: i * spanLen, length: spanLen };
    }
    const maxSpanBytes = 8 * 1024 * 1024;
    const planned = planRanges(spans, {
      maxGapBytes: 64 * 1024,
      maxRequests: Math.ceil(count / 64),
      maxSpanBytes,
    });

    expect(planned.length).toBeGreaterThanOrEqual(384);
    let totalCovered = 0;
    for (let i = 0; i < planned.length; i += 1) {
      const s = planned[i]!;
      expect(s.length).toBeLessThanOrEqual(maxSpanBytes);
      expect(s.length).toBeGreaterThan(0);
      if (i > 0) {
        const prev = planned[i - 1]!;
        expect(s.offset).toBe(prev.offset + prev.length);
      }
      totalCovered += s.length;
    }
    expect(totalCovered).toBe(count * spanLen);
  });

  it("verify({ deep: true }) on a > 10 MiB archive never exceeds the 8 MiB per-read bound", async () => {
    // 11 MiB of incompressible pseudo-random unique payloads across 220 entries (50 KiB each).
    const entries = [];
    for (let i = 0; i < 220; i += 1) {
      const payload = new Uint8Array(50 * 1024);
      let state = (i + 1) * 0x9e3779b1;
      for (let b = 0; b < payload.byteLength; b += 4) {
        state = (Math.imul(state ^ (state >>> 15), 0x85ebca6b) + 0xc2b2ae35) >>> 0;
        payload[b] = state & 0xff;
        payload[b + 1] = (state >>> 8) & 0xff;
        payload[b + 2] = (state >>> 16) & 0xff;
        payload[b + 3] = (state >>> 24) & 0xff;
      }
      entries.push({ key: BigInt(i + 1), value: payload });
    }
    const bytes = await encodePack(entries, {
      payloadCompression: "none",
      wholePackMaxBytes: 0,
    });
    expect(bytes.byteLength).toBeGreaterThan(10 * 1024 * 1024);

    let maxReadBytes = 0;
    const source: ByteSource = {
      async read(offset, length): Promise<ByteRangeResponse> {
        const end = Math.min(bytes.byteLength, offset + length);
        const slice = bytes.subarray(offset, end);
        if (slice.byteLength > maxReadBytes) maxReadBytes = slice.byteLength;
        return { bytes: slice, totalLength: bytes.byteLength, etag: '"v10m"' };
      },
    };
    const reader = HexPackReader.fromSource(source, { prefetchBytes: 64 * 1024 });
    const report = await reader.verify({ deep: true });
    expect(report.valid).toBe(true);
    expect(report.verifiedEntries).toBe(220);
    expect(maxReadBytes).toBeLessThanOrEqual(8 * 1024 * 1024);
  });

  it("isolates leaf and prefix caches by archive version and keeps concurrent v2 warm cache intact when v1 retries stale", async () => {
    // Build two Mode-1 2-level archives larger than prefetchBytes (512 B) with identical key sets
    // and leaf structures, differing in payload bytes and ETag.
    const makeEntries = (tag: number) =>
      Array.from({ length: 120 }, (_, i) => {
        const val = new Uint8Array(48);
        val[0] = tag;
        val[1] = i & 0xff;
        val[2] = (i >> 8) & 0xff;
        val[3] = tag ^ 0xaa;
        return { key: BigInt(i + 1), value: val };
      });
    const opts = {
      payloadCompression: "none" as const,
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 256,
      leafTargetEntries: 16,
    };
    const v1Bytes = await encodePack(makeEntries(0x11), opts);
    const v2Bytes = await encodePack(makeEntries(0x22), opts);
    expect(v1Bytes.byteLength).toBeGreaterThan(4096);
    expect(v2Bytes.byteLength).toBeGreaterThan(4096);

    let activeVersion: "v1" | "v2" = "v1";
    let v2Reads = 0;
    const makeSource = (): ByteSource => ({
      async read(offset, length): Promise<ByteRangeResponse> {
        const bytes = activeVersion === "v1" ? v1Bytes : v2Bytes;
        const etag = activeVersion === "v1" ? '"etag-v1"' : '"etag-v2"';
        if (activeVersion === "v2") v2Reads += 1;
        return {
          bytes: bytes.subarray(offset, Math.min(bytes.byteLength, offset + length)),
          totalLength: bytes.byteLength,
          etag,
        };
      },
    });

    const sharedCache = new HexPackCache(4 * 1024 * 1024);
    const readerOpts = {
      cache: sharedCache,
      cacheKey: "shared-archive",
      cachePrefix: true,
      deduplicateInFlight: false,
      prefetchBytes: 512,
      retryOnStale: true,
    } as const;

    // 1. Reader A opens v1 and caches v1 open + leaf + prefix.
    const readerA = HexPackReader.fromSource(makeSource(), readerOpts);
    const firstA = await readerA.get(100n);
    expect(firstA.value?.[0]).toBe(0x11);

    // 2. Archive flips in-place to v2. Reader B reads beyond prefetchBytes -> hits StalePackError,
    //    retries onto v2, and warms v2 open + leaf + prefix in sharedCache.
    activeVersion = "v2";
    const readerB = HexPackReader.fromSource(makeSource(), readerOpts);
    const firstB = await readerB.get(100n);
    expect(firstB.value?.[0]).toBe(0x22);
    const readsAfterBWarm = v2Reads;

    // 3. Reader A (still holding stale v1 instance etag/prefix) reads key 100n -> hits StalePackError ->
    //    resetStaleVersion() evicts ONLY v1 entries and leaves v2 warm open/leaf/prefix intact!
    const nextA = await readerA.get(100n);
    expect(nextA.value?.[0]).toBe(0x22);

    // 4. Reader C hits the warm v2 directory & leaf cache with ZERO additional v2 reads!
    const readsBeforeC = v2Reads;
    const readerC = HexPackReader.fromSource(makeSource(), readerOpts);
    const hitC = await readerC.has(100n);
    expect(hitC).toBe(true);
    expect(v2Reads).toBe(readsBeforeC);
    // And Reader A's stale retry detects v1 -> v2 immediately from shared cache (0 wasted reads)
    // and reuses Reader B's warm v2 open + leaf cache, issuing strictly 1 payload read!
    expect(readsBeforeC).toBe(readsAfterBWarm + 1);
  });
});
