import { describe, expect, it } from "vitest";
import {
  ByteWriter,
  decodeDirectory,
  decodeHeader,
  decodeWholeBody,
  encodeHeader,
  encodePack,
  fetchSource,
  HexPackCache,
  HexPackError,
  HexPackReader,
  InvalidPackError,
  MODE_INDEXED,
  MODE_WHOLE,
  NetworkError,
  StalePackError,
  type ByteSource,
} from "../src/index.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

describe("Pre-release hardening regressions (#1–#8)", () => {
  it("#1 rejects forged huge varint counts immediately without OOM pre-allocation", () => {
    const dirPayload = new ByteWriter();
    dirPayload.varint(500_000_000); // forged 500M entries in a 10-byte buffer
    dirPayload.bytes(new Uint8Array([1, 1, 1, 1]));

    expect(() =>
      decodeDirectory(dirPayload.finish(), {
        allowLeafPointers: false,
        leafDirsLength: 0,
        dataLength: 1024,
        payloadCompressionId: 0,
      }),
    ).toThrow(InvalidPackError);

    const wholeHeader = decodeHeader(
      encodeHeader({
        mode: MODE_WHOLE,
        flags: 0,
        internalCompressionId: 0,
        payloadCompressionId: 0,
        keyKind: 0,
        entryCount: 500_000_000,
        uniquePayloadCount: 500_000_000,
        metadataOffset: 0,
        metadataLength: 0,
        rootDirOffset: 96,
        rootDirLength: 16,
        leafDirsOffset: 0,
        leafDirsLength: 0,
        dataOffset: 0,
        dataLength: 0,
        totalArchiveBytes: 112,
        rootDirCrc32: 0,
        metadataCrc32: 0,
      }),
    );

    const wholeBody = new ByteWriter();
    wholeBody.varint(500_000_000);
    wholeBody.bytes(new Uint8Array([1, 1]));

    expect(() => decodeWholeBody(wholeBody.finish(), wholeHeader)).toThrow(InvalidPackError);
  });

  it("#2 supports shared pure-data HexPackCache + deduplicateInFlight=false for request-isolated edge runtimes", async () => {
    const archiveA = await encodePack(
      Array.from({ length: 40 }, (_, i) => ({
        key: 100n + BigInt(i),
        value: enc.encode(`archiveA-${i}-${"x".repeat(80)}`),
      })),
      { wholePackMaxBytes: 0, internalCompression: "gzip", payloadCompression: "none" },
    );
    const archiveB = await encodePack(
      Array.from({ length: 20 }, (_, i) => ({
        key: 100n + BigInt(i),
        value: enc.encode(`archiveB-${i}`),
      })),
    );

    const sharedCache = new HexPackCache(2 * 1024 * 1024);

    let readsA = 0;
    const makeSourceA = (etag: string): ByteSource => ({
      async read(offset, length) {
        readsA += 1;
        const end = Math.min(archiveA.byteLength, offset + length);
        return {
          bytes: archiveA.subarray(offset, end),
          totalLength: archiveA.byteLength,
          etag,
          fullArchive: false,
        };
      },
    });

    // Request 1 warms shared pure-data cache for archive A
    const req1 = HexPackReader.fromSource(makeSourceA('"v1"'), {
      cache: sharedCache,
      cacheKey: "region-a.hpk",
      deduplicateInFlight: false,
      prefetchBytes: 512,
    });
    const r1 = await req1.get(135n);
    expect(dec.decode(r1.value!)).toContain("archiveA-35");
    expect(readsA).toBe(2); // GET #1 (header+root) + GET #2 (cell)

    // Request 2 creates a brand-new per-request reader sharing the exact same pure-data HexPackCache:
    // Root directory hits L1 cache -> ONLY 1 GET (for the cell), 0 header/root reads!
    const req2 = HexPackReader.fromSource(makeSourceA('"v1"'), {
      cache: sharedCache,
      cacheKey: "region-a.hpk",
      deduplicateInFlight: false,
      prefetchBytes: 512,
    });
    const r2 = await req2.get(138n);
    expect(dec.decode(r2.value!)).toContain("archiveA-38");
    expect(readsA).toBe(3); // +1 GET only!
    expect(req2.currentEtag).toBe('"v1"');

    // Request 3 sees changed ETag from remote storage even with warm shared cache -> StalePackError!
    const req3 = HexPackReader.fromSource(makeSourceA('"v2"'), {
      cache: sharedCache,
      cacheKey: "region-a.hpk",
      deduplicateInFlight: false,
      prefetchBytes: 512,
    });
    await expect(req3.get(139n)).rejects.toThrow(StalePackError);

    // Archive B uses a different cacheKey in the exact same HexPackCache; resetting A does not evict B!
    const reqB = HexPackReader.fromBytes(archiveB, {
      cache: sharedCache,
      cacheKey: "region-b.hpk",
      deduplicateInFlight: false,
    });
    expect(dec.decode((await reqB.get(105n)).value!)).toBe("archiveB-5");
    req3.reset();
    expect(sharedCache.size).toBeGreaterThan(0);

    // Verify deduplicateInFlight: false executes concurrent cold loads independently (zero shared I/O promises)
    let concurrentColdLoads = 0;
    const coldCache = new HexPackCache(1024 * 1024);
    const slowSource: ByteSource = {
      async read(offset, length) {
        concurrentColdLoads += 1;
        await new Promise((r) => setTimeout(r, 15));
        const end = Math.min(archiveB.byteLength, offset + length);
        return { bytes: archiveB.subarray(offset, end), totalLength: archiveB.byteLength };
      },
    };
    const isoReader = HexPackReader.fromSource(slowSource, {
      cache: coldCache,
      cacheKey: "iso-b",
      deduplicateInFlight: false,
    });
    await Promise.all([isoReader.get(100n), isoReader.get(101n)]);
    expect(concurrentColdLoads).toBe(2);
  });

  it("#3 commits ensureOpened() state atomically so transient GET #2 boot failures do not poison retries", async () => {
    const archive = await encodePack(
      Array.from({ length: 120 }, (_, i) => ({
        key: 1000n + BigInt(i * 13),
        value: enc.encode(`val-${i}`),
      })),
      { wholePackMaxBytes: 0, internalCompression: "none", payloadCompression: "none" },
    );

    let failSecondReadOnce = true;
    const flakySource: ByteSource = {
      async read(offset, length) {
        if (offset > 0 && failSecondReadOnce) {
          failSecondReadOnce = false;
          throw new NetworkError("Transient 503 during rootDir fetch", 503);
        }
        const end = Math.min(archive.byteLength, offset + length);
        return {
          bytes: archive.subarray(offset, end),
          totalLength: archive.byteLength,
          etag: failSecondReadOnce ? '"stale-before-fail"' : '"healthy-v1"',
        };
      },
    };

    // Tiny prefetchBytes (96) forces rootDir to require a second read during ensureOpened().
    const reader = HexPackReader.fromSource(flakySource, { prefetchBytes: 96 });
    await expect(reader.get(1000n)).rejects.toThrow(NetworkError);
    // Failed boot must NOT have poisoned currentEtag!
    expect(reader.currentEtag).toBeUndefined();

    // Retry succeeds cleanly with fresh ETag
    const ok = await reader.get(1000n);
    expect(dec.decode(ok.value!)).toBe("val-0");
    expect(reader.currentEtag).toBe('"healthy-v1"');
  });

  it("#4 checks header CRC32 before field semantics (corrupt compression byte throws InvalidPackError)", () => {
    const raw = encodeHeader({
      mode: MODE_INDEXED,
      flags: 0,
      internalCompressionId: 1,
      payloadCompressionId: 1,
      keyKind: 1,
      entryCount: 1,
      uniquePayloadCount: 1,
      metadataOffset: 0,
      metadataLength: 0,
      rootDirOffset: 96,
      rootDirLength: 16,
      leafDirsOffset: 0,
      leafDirsLength: 0,
      dataOffset: 112,
      dataLength: 16,
      totalArchiveBytes: 128,
      rootDirCrc32: 0,
      metadataCrc32: 0,
    });
    // Flip bit in internalCompression byte (offset 7) to invalid codec ID 0xFF
    raw[7] = 0xff;
    expect(() => decodeHeader(raw)).toThrow(InvalidPackError);
  });

  it("#5 isolates caller mutations from cached Mode 0 and uncompressed/deduplicated Mode 1 buffers", async () => {
    const m0 = await encodePack([{ key: 1n, value: enc.encode("immutable-m0") }]);
    const r0 = HexPackReader.fromBytes(m0);
    const first = (await r0.get(1n)).value!;
    first[0] = 0x58; // mutate caller's buffer
    expect(dec.decode((await r0.get(1n)).value!)).toBe("immutable-m0");

    const shared = enc.encode("shared-m1");
    const m1 = await encodePack(
      [
        { key: 1n, value: shared },
        { key: 2n, value: shared },
      ],
      { wholePackMaxBytes: 0, internalCompression: "none", payloadCompression: "none" },
    );
    const r1 = HexPackReader.fromBytes(m1);
    const batch = await r1.getMany([1n, 2n]);
    batch.values.get(1n)![0] = 0x5a; // mutate key 1's buffer
    expect(dec.decode(batch.values.get(2n)!)).toBe("shared-m1");
    expect(dec.decode((await r1.get(1n)).value!)).toBe("shared-m1");
  });

  it("#6 avoids re-fetching initialPrefetch spans in streamMany() and multi-leaf resolution", async () => {
    const archive = await encodePack(
      Array.from({ length: 120 }, (_, i) => ({
        key: 1000n + BigInt(i * 7),
        value: enc.encode(`item-${i}-${"a".repeat(120)}`),
      })),
      { wholePackMaxBytes: 0, rootDirBudgetBytes: 128, leafTargetEntries: 20, payloadCompression: "none" },
    );

    const requestedRanges: Array<[number, number]> = [];
    const trackingSource: ByteSource = {
      async read(offset, length) {
        requestedRanges.push([offset, length]);
        const end = Math.min(archive.byteLength, offset + length);
        return {
          bytes: archive.subarray(offset, end),
          totalLength: archive.byteLength,
          fullArchive: false,
        };
      },
    };

    // Prefetch covers Header + RootDir + first LeafDir + first few data blobs, but not the tail.
    const prefetchBytes = 4096;
    const reader = HexPackReader.fromSource(trackingSource, { prefetchBytes });
    const results = new Map<bigint, Uint8Array | null>();
    for await (const entry of reader.streamMany([1000n, 1000n + BigInt(119 * 7)])) {
      results.set(entry.key, entry.value);
    }
    expect(dec.decode(results.get(1000n)!)).toContain("item-0-");
    expect(dec.decode(results.get(1000n + BigInt(119 * 7))!)).toContain("item-119-");
    // No follow-up range request should ever re-fetch bytes already inside [0, prefetchBytes).
    for (let i = 1; i < requestedRanges.length; i += 1) {
      expect(requestedRanges[i]![0]).toBeGreaterThanOrEqual(prefetchBytes);
    }
  });

  it("#7 supports raw binary metadata in getRawMetadata() & verify(), and rejects non-JSON metadata", async () => {
    const binMeta = new Uint8Array([0x00, 0xde, 0xad, 0xbe, 0xef]);
    const archive = await encodePack([{ key: 1n, value: enc.encode("ok") }], {
      metadata: binMeta,
    });
    const reader = HexPackReader.fromBytes(archive);
    expect(await reader.getRawMetadata()).toEqual(binMeta);
    expect((await reader.verify({ deep: true })).valid).toBe(true);
    await expect(reader.getMetadata()).rejects.toThrow(InvalidPackError);

    await expect(
      encodePack([{ key: 1n, value: enc.encode("ok") }], { metadata: () => "not-json" }),
    ).rejects.toThrow(HexPackError);
  });

  it("#8 rejects HTTP 206 responses whose body byte length disagrees with Content-Range", async () => {
    const mockFetch: typeof globalThis.fetch = async () =>
      new Response(new Uint8Array([1, 2, 3]), {
        status: 206,
        headers: {
          "Content-Range": "bytes 0-99/1000", // claims 100 bytes, body only has 3!
        },
      });

    const src = fetchSource("https://example.test/corrupt.hpk", { fetch: mockFetch });
    await expect(src.read(0, 100)).rejects.toThrow(InvalidPackError);
  });
});
