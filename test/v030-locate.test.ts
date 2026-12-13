import { describe, expect, it } from "vitest";
import {
  encodePack,
  HexPackCache,
  HexPackReader,
  StalePackError,
  type ByteSource,
  type PackEntryInput,
} from "../src/index.js";

function makeCountingSource(
  initialBytes: Uint8Array,
  initialEtag = '"etag-v1"',
): {
  source: ByteSource;
  reads: Array<{ offset: number; length: number }>;
  setArchive: (bytes: Uint8Array, etag: string) => void;
} {
  let bytes = initialBytes;
  let etag = initialEtag;
  const reads: Array<{ offset: number; length: number }> = [];
  const source: ByteSource = {
    async read(offset, length) {
      reads.push({ offset, length });
      const end = Math.min(bytes.byteLength, offset + length);
      return {
        bytes: bytes.subarray(offset, end),
        totalLength: bytes.byteLength,
        etag,
      };
    },
  };
  return {
    source,
    reads,
    setArchive(nextBytes, nextEtag) {
      bytes = nextBytes;
      etag = nextEtag;
    },
  };
}

describe("v0.3.0 locate() & locateMany() physical byte-span resolution", () => {
  it("resolves exact Mode-1 offsets and supports zero-amplification nested sub-range reads with 0 Data Section fetches", async () => {
    // Construct a large sub-indexed binary payload (200 KiB) with a 16-byte footer and distinct inner slices.
    const bigPayload = new Uint8Array(200 * 1024);
    const innerOffset = 12_345;
    const innerData = new TextEncoder().encode("nested-subrange-payload-verified");
    bigPayload.set(innerData, innerOffset);
    const footerOffset = bigPayload.byteLength - 16;
    const footerDv = new DataView(bigPayload.buffer, footerOffset, 16);
    footerDv.setUint32(0, innerOffset, false);
    footerDv.setUint32(4, innerData.byteLength, false);

    const dupPayload = new TextEncoder().encode("shared-dedup-blob");
    const emptyPayload = new Uint8Array(0);

    const archive = await encodePack(
      [
        { key: 100n, value: bigPayload },
        { key: 200n, value: dupPayload },
        { key: 201n, value: dupPayload }, // deduplicates onto same physical span as 200n
        { key: 300n, value: emptyPayload },
      ],
      {
        payloadCompression: "none",
        internalCompression: "gzip",
        deduplicate: true,
        wholePackMaxBytes: 0,
      },
    );

    const tracked = makeCountingSource(archive, '"etag-m1"');
    const reader = HexPackReader.fromSource(tracked.source, {
      prefetchBytes: 4096,
      etagValidation: "strict",
    });

    const header = await reader.getHeader();
    expect(header.mode).toBe(1);
    expect(header.dataOffset).toBeLessThan(4096);
    expect(tracked.reads).toHaveLength(1);

    // locateMany must NOT touch Data Section bytes (0 additional reads on warm dir).
    const res = await reader.locateMany([100n, 200n, 201n, 300n, 999n, 100n]);
    expect(tracked.reads).toHaveLength(1);
    expect(res.stats.httpRequests).toBe(0);
    expect(res.stats.bytesFetched).toBe(0);

    const loc100 = res.locations.get(100n);
    expect(loc100).not.toBeNull();
    expect(loc100!.offset).not.toBeNull();
    expect(loc100!.offset!).toBeGreaterThanOrEqual(header.dataOffset);
    expect(loc100!.length).toBe(bigPayload.byteLength);
    expect(loc100!.payloadCompression).toBe("none");
    expect(loc100!.etag).toBe('"etag-m1"');

    // Deduplicated keys share the exact same physical offset and length.
    const loc200 = res.locations.get(200n);
    const loc201 = res.locations.get(201n);
    expect(loc200).toEqual(loc201);
    expect(loc200!.length).toBe(dupPayload.byteLength);

    // Empty payload is present (length 0, non-null offset), missing key is null.
    const loc300 = res.locations.get(300n);
    expect(loc300).not.toBeNull();
    expect(loc300!.offset).not.toBeNull();
    expect(loc300!.length).toBe(0);
    expect(res.locations.get(999n)).toBeNull();

    // Perform a nested sub-range read inside the 200 KiB entry (16 B footer + 32 B inner slice = 48 B total, never 200 KiB!).
    const footerSlice = await tracked.source.read(loc100!.offset! + loc100!.length - 16, 16);
    expect(footerSlice.etag).toBe(loc100!.etag);
    const dv = new DataView(footerSlice.bytes.buffer, footerSlice.bytes.byteOffset, 16);
    const subOff = dv.getUint32(0, false);
    const subLen = dv.getUint32(4, false);
    const innerSlice = await tracked.source.read(loc100!.offset! + subOff, subLen);
    expect(new TextDecoder().decode(innerSlice.bytes)).toBe("nested-subrange-payload-verified");
    expect(footerSlice.bytes.byteLength + innerSlice.bytes.byteLength).toBe(48);

    // Empty batch returns empty map without errors.
    const emptyRes = await reader.locateMany([]);
    expect(emptyRes.locations.size).toBe(0);
  });

  it("handles Mode-1 2-level leaf directories, external HexPackCache ETag preservation, and StalePackError", async () => {
    const entries: PackEntryInput[] = [];
    const keys: bigint[] = [];
    let k = 1000n;
    for (let i = 0; i < 1500; i += 1) {
      k += BigInt(13 + ((i * 7919) % 10_000));
      keys.push(k);
      entries.push({
        key: k,
        value: new TextEncoder().encode(`cell-${i}-${"x".repeat(32 + (i % 64))}`),
      });
    }
    const archive = await encodePack(entries, {
      payloadCompression: "gzip",
      internalCompression: "gzip",
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 256,
      leafTargetEntries: 64,
    });

    const tracked = makeCountingSource(archive, '"etag-2lvl"');
    const sharedCache = new HexPackCache(2 * 1024 * 1024);

    // Cold reader resolves RootDir + LeafDir without reading Data Section.
    const reader1 = HexPackReader.fromSource(tracked.source, {
      prefetchBytes: 512,
      cache: sharedCache,
      cacheKey: "two-level",
      deduplicateInFlight: false,
      etagValidation: "strict",
    });
    const header = await reader1.getHeader();
    expect(header.hasLeafDirs).toBe(true);

    const targetKey = keys[700]!;
    const loc1 = await reader1.locate(targetKey);
    expect(loc1.key).toBe(targetKey);
    expect(loc1.location).not.toBeNull();
    expect(loc1.location!.offset!).toBeGreaterThanOrEqual(header.dataOffset);
    expect(loc1.location!.payloadCompression).toBe("gzip");
    expect(loc1.location!.etag).toBe('"etag-2lvl"');
    // Confirm no read touched the Data Section!
    for (const r of tracked.reads) {
      expect(r.offset).toBeLessThan(header.dataOffset);
    }

    // Second per-request reader sharing HexPackCache answers with 0 HTTP requests and preserves ETag.
    const readsBefore = tracked.reads.length;
    const reader2 = HexPackReader.fromSource(tracked.source, {
      prefetchBytes: 512,
      cache: sharedCache,
      cacheKey: "two-level",
      deduplicateInFlight: false,
      etagValidation: "strict",
    });
    const loc2 = await reader2.locate(targetKey);
    expect(tracked.reads.length).toBe(readsBefore);
    expect(loc2.stats.httpRequests).toBe(0);
    expect(loc2.location).toEqual(loc1.location);

    // Archive ETag rotates before fetching an uncached leaf -> strict StalePackError!
    tracked.setArchive(archive, '"etag-rotated"');
    const uncachedLeafKey = keys[1499]!;
    await expect(reader2.locate(uncachedLeafKey)).rejects.toBeInstanceOf(StalePackError);
  });

  it("returns offset: null with exact raw byte length in Mode 0 (MODE_WHOLE)", async () => {
    const v1 = new TextEncoder().encode("mode0-alpha");
    const archive = await encodePack(
      [
        { key: 1n, value: v1 },
        { key: 2n, value: new Uint8Array(0) },
      ],
      { wholePackMaxBytes: 128 * 1024, payloadCompression: "none" },
    );

    const tracked = makeCountingSource(archive, '"etag-m0"');
    const reader = HexPackReader.fromSource(tracked.source);
    const res = await reader.locateMany([1n, 2n, 3n]);
    expect(res.stats.mode).toBe(0);
    expect(res.locations.get(1n)).toEqual({
      offset: null,
      length: v1.byteLength,
      payloadCompression: "none",
      etag: '"etag-m0"',
    });
    expect(res.locations.get(2n)).toEqual({
      offset: null,
      length: 0,
      payloadCompression: "none",
      etag: '"etag-m0"',
    });
    expect(res.locations.get(3n)).toBeNull();
  });
});
