import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { open } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ByteLruCache,
  compressBytes,
  encodePack,
  HexPackCache,
  HexPackError,
  HexPackReader,
  MODE_INDEXED,
  MODE_WHOLE,
  type ByteSource,
  type CompressionCodec,
  type PackEntryInput,
} from "../src/index.js";
import { fileSource, writePackFile, writePackHandle } from "../src/node.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

/** Wraps an archive buffer and throws if any read touches the Mode 1 Data Section. */
function makeDirectoryOnlySource(archiveBytes: Uint8Array, dataOffset: number): {
  source: ByteSource;
  getReads: () => number;
} {
  let reads = 0;
  const source: ByteSource = {
    async read(offset, length) {
      reads += 1;
      if (dataOffset > 0 && offset >= dataOffset) {
        throw new Error(`Unexpected Data Section read at offset ${offset} (dataOffset=${dataOffset})`);
      }
      const end = Math.min(archiveBytes.byteLength, offset + length);
      return {
        bytes: archiveBytes.subarray(offset, end),
        totalLength: archiveBytes.byteLength,
        etag: '"dir-only-v1"',
        fullArchive: false,
      };
    },
    async size() {
      return archiveBytes.byteLength;
    },
  };
  return { source, getReads: () => reads };
}

describe("v0.2.0: precompressed passthrough", () => {
  it("packs pre-gzipped blobs directly into Mode 1 with dedup, RLE, Hilbert, and mixed raw entries", async () => {
    const sharedRaw = enc.encode(JSON.stringify({ kind: "shared-precompressed", n: 99 }));
    const sharedGz = await compressBytes(sharedRaw, "gzip");
    const uniqueRaw = enc.encode("unique-precompressed-payload-" + "k".repeat(120));
    const uniqueGz = await compressBytes(uniqueRaw, "gzip");
    const rawMixed = enc.encode("raw-entry-compressed-by-encoder");

    const entries: PackEntryInput[] = [
      // Consecutive keys with identical precompressed blob -> dedup + RLE runLength=3
      { key: 100n, value: sharedGz, precompressed: true, coord: [37.78, -122.41] },
      { key: 101n, value: sharedGz, precompressed: true, coord: [37.781, -122.41] },
      { key: 102n, value: sharedGz, precompressed: true, coord: [37.782, -122.41] },
      // Distinct precompressed entry
      { key: 200n, value: uniqueGz, precompressed: true, coord: [37.79, -122.40] },
      // Mixed raw (uncompressed) entry in the same pack
      { key: 300n, value: rawMixed, precompressed: false, coord: [37.80, -122.39] },
      // Raw entry whose uncompressed bytes happen to match sharedGz bytes — MUST NOT dedup with precompressed!
      { key: 400n, value: sharedGz, precompressed: false, coord: [37.81, -122.38] },
    ];

    // Even with default wholePackMaxBytes (128 KiB), precompressed entries select Mode 1.
    const archive = await encodePack(entries, {
      keyKind: "h3",
      internalCompression: "gzip",
      payloadCompression: "gzip",
    });

    const reader = HexPackReader.fromBytes(archive);
    const header = await reader.getHeader();
    expect(header.mode).toBe(MODE_INDEXED);
    expect(header.clustered).toBe(true);
    expect(header.deduplicated).toBe(true);
    expect(header.entryCount).toBe(6);
    // 4 unique payloads: sharedGz (pre), uniqueGz (pre), rawMixed (raw), sharedGz-as-raw (raw)
    expect(header.uniquePayloadCount).toBe(4);

    const batch = await reader.getMany([100n, 101n, 102n, 200n, 300n, 400n]);
    expect(batch.values.get(100n)).toEqual(sharedRaw);
    expect(batch.values.get(101n)).toEqual(sharedRaw);
    expect(batch.values.get(102n)).toEqual(sharedRaw);
    expect(batch.values.get(200n)).toEqual(uniqueRaw);
    expect(batch.values.get(300n)).toEqual(rawMixed);
    // Key 400 was NOT marked precompressed, so its decoded output MUST equal the raw sharedGz bytes!
    expect(batch.values.get(400n)).toEqual(sharedGz);

    const report = await reader.verify({ deep: true });
    expect(report.valid).toBe(true);
    expect(report.verifiedEntries).toBe(6);
  });

  it("validates precompressed inputs strictly and supports deflate-raw, none, and custom codecs", async () => {
    // Rejects empty precompressed payload when compressed
    await expect(
      encodePack([{ key: 1n, value: new Uint8Array(0), precompressed: true }], {
        payloadCompression: "gzip",
      }),
    ).rejects.toThrow(HexPackError);

    // Rejects non-gzip raw bytes marked precompressed with built-in gzip
    await expect(
      encodePack([{ key: 1n, value: enc.encode("not-a-gzip-stream-at-all"), precompressed: true }], {
        payloadCompression: "gzip",
      }),
    ).rejects.toThrow(HexPackError);

    // Works with deflate-raw precompressed
    const raw = enc.encode("deflate-raw-precompressed");
    const def = await compressBytes(raw, "deflate-raw");
    const defArchive = await encodePack([{ key: 5n, value: def, precompressed: true }], {
      payloadCompression: "deflate-raw",
    });
    expect((await HexPackReader.fromBytes(defArchive).get(5n)).value).toEqual(raw);

    // Works with payloadCompression: "none" (can still use Mode 0!)
    const noneArchive = await encodePack([{ key: 6n, value: raw, precompressed: true }], {
      payloadCompression: "none",
    });
    const noneReader = HexPackReader.fromBytes(noneArchive);
    expect((await noneReader.getHeader()).mode).toBe(MODE_WHOLE);
    expect((await noneReader.get(6n)).value).toEqual(raw);

    // Custom gzip codec bypasses built-in RFC 1952 magic check
    const xorCodec: CompressionCodec = {
      async compress(d) {
        return d.map((b) => b ^ 0x33);
      },
      async decompress(d) {
        return d.map((b) => b ^ 0x33);
      },
    };
    const preXor = await xorCodec.compress(enc.encode("custom-codec-ok"));
    const customArchive = await encodePack([{ key: 7n, value: preXor, precompressed: true }], {
      payloadCompression: "gzip",
      codecs: { gzip: xorCodec },
    });
    const customReader = HexPackReader.fromBytes(customArchive, { codecs: { gzip: xorCodec } });
    expect(dec.decode((await customReader.get(7n)).value!)).toBe("custom-codec-ok");
  });
});

describe("v0.2.0: writePackFile, writePackHandle, and AsyncIterable", () => {
  it("writes byte-identical archives to encodePack across Mode 0, 2-level Mode 1, large (>1 MiB) blobs, and AsyncIterable", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hexpack-write-"));
    try {
      // 1. Mode 0 with metadata + dedup
      const m0Entries: PackEntryInput[] = [
        { key: 10n, value: enc.encode("alpha") },
        { key: 20n, value: enc.encode("alpha") },
        { key: 30n, value: enc.encode("beta") },
      ];
      const m0Mem = await encodePack(m0Entries, { metadata: { mode: 0 } });
      const m0Path = join(dir, "m0.hpk");
      const m0Header = await writePackFile(m0Path, m0Entries, { metadata: { mode: 0 } });
      expect(readFileSync(m0Path)).toEqual(Buffer.from(m0Mem));
      expect(m0Header.mode).toBe(MODE_WHOLE);
      expect(m0Header.totalArchiveBytes).toBe(m0Mem.byteLength);

      // 2. Mode 1 2-level with > 1 MiB blob (exercises direct large-chunk bypass in staging writer)
      const bigBlob = new Uint8Array(1_250_000);
      for (let i = 0; i < bigBlob.byteLength; i += 997) {
        bigBlob[i] = (i * 31) & 0xff;
      }
      const m1Entries: PackEntryInput[] = [
        { key: 1n, value: bigBlob, coord: [37.7, -122.4] },
        ...Array.from({ length: 180 }, (_, i) => ({
          key: 100n + BigInt(i * 11),
          value: enc.encode(`payload-${i}-${"p".repeat(60)}`),
          coord: [37.7 + (i % 15) * 0.01, -122.4 + Math.floor(i / 15) * 0.01] as const,
        })),
      ];
      const opts = {
        wholePackMaxBytes: 0,
        rootDirBudgetBytes: 128,
        leafTargetEntries: 32,
        internalCompression: "gzip" as const,
        payloadCompression: "none" as const,
      };
      const m1Mem = await encodePack(m1Entries, opts);

      // Feed via AsyncIterable into writePackFile
      async function* asyncEntries(): AsyncGenerator<PackEntryInput> {
        for (const e of m1Entries) {
          yield e;
        }
      }
      const m1Path = join(dir, "m1.hpk");
      const m1Header = await writePackFile(m1Path, asyncEntries(), opts);
      expect(readFileSync(m1Path)).toEqual(Buffer.from(m1Mem));
      expect(m1Header.hasLeafDirs).toBe(true);
      expect(m1Header.totalArchiveBytes).toBe(m1Mem.byteLength);

      // Feed via writePackHandle directly
      const handlePath = join(dir, "handle.hpk");
      const fh = await open(handlePath, "w");
      try {
        const hHeader = await writePackHandle(fh, m1Entries, opts);
        expect(hHeader).toEqual(m1Header);
      } finally {
        await fh.close();
      }
      expect(readFileSync(handlePath)).toEqual(Buffer.from(m1Mem));

      // Verify AsyncIterable also works in encodePack()
      const m1FromAsyncMem = await encodePack(asyncEntries(), opts);
      expect(m1FromAsyncMem).toEqual(m1Mem);

      // Fail-safe: invalid input MUST NOT truncate an existing file on disk
      const sentinel = Buffer.from("EXISTING-ARCHIVE-DO-NOT-TRUNCATE");
      const guardPath = join(dir, "existing.hpk");
      writeFileSync(guardPath, sentinel);
      await expect(
        writePackFile(guardPath, [
          { key: 1n, value: enc.encode("dup-a") },
          { key: 1n, value: enc.encode("dup-b") },
        ]),
      ).rejects.toThrow(HexPackError);
      expect(readFileSync(guardPath)).toEqual(sentinel);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("v0.2.0: directory-only has(), hasMany(), and keys()", () => {
  it("checks existence and enumerates strictly ascending keys across Mode 0, 1-level RLE, and 2-level (>20 leaves) with ZERO Data Section reads", async () => {
    // 1. Empty archive
    const emptyBytes = await encodePack([]);
    const emptyReader = HexPackReader.fromBytes(emptyBytes);
    expect(await emptyReader.has(1n)).toBe(false);
    const emptyKeys: bigint[] = [];
    for await (const k of emptyReader.keys()) emptyKeys.push(k);
    expect(emptyKeys).toEqual([]);

    // 2. Mode 0 archive
    const m0Expected = [5n, 100n, 9999n];
    const m0Bytes = await encodePack(
      [...m0Expected].reverse().map((k) => ({ key: k, value: enc.encode(`v-${k}`) })),
    );
    const m0Reader = HexPackReader.fromBytes(m0Bytes);
    expect(await m0Reader.has(100n)).toBe(true);
    expect(await m0Reader.has(101n)).toBe(false);
    const m0HasMany = await m0Reader.hasMany([5n, 9999n, 777n, 5n]);
    expect(m0HasMany.present.get(5n)).toBe(true);
    expect(m0HasMany.present.get(9999n)).toBe(true);
    expect(m0HasMany.present.get(777n)).toBe(false);
    expect(m0HasMany.present.size).toBe(3);
    const m0Keys: bigint[] = [];
    for await (const k of m0Reader.keys()) m0Keys.push(k);
    expect(m0Keys).toEqual(m0Expected);

    // 3. Mode 1 1-level archive with RLE runs (10 consecutive keys sharing payload)
    const shared = enc.encode("rle-shared-cell-payload");
    const rleEntries: PackEntryInput[] = [
      ...Array.from({ length: 10 }, (_, i) => ({ key: 500n + BigInt(i), value: shared })),
      { key: 700n, value: enc.encode("distinct-700") },
    ];
    const rleBytes = await encodePack(rleEntries, {
      wholePackMaxBytes: 0,
      internalCompression: "gzip",
      payloadCompression: "gzip",
    });
    const rleHeader = await HexPackReader.fromBytes(rleBytes).getHeader();
    const rleDirOnly = makeDirectoryOnlySource(rleBytes, rleHeader.dataOffset);
    const rleReader = HexPackReader.fromSource(rleDirOnly.source, {
      prefetchBytes: rleHeader.dataOffset, // covers Header + RootDir ONLY, stops right before Data Section
    });

    expect(await rleReader.has(500n)).toBe(true);
    expect(await rleReader.has(505n)).toBe(true);
    expect(await rleReader.has(509n)).toBe(true);
    expect(await rleReader.has(510n)).toBe(false);
    expect(await rleReader.has(700n)).toBe(true);

    const rleKeys: bigint[] = [];
    for await (const k of rleReader.keys()) rleKeys.push(k);
    expect(rleKeys).toEqual([500n, 501n, 502n, 503n, 504n, 505n, 506n, 507n, 508n, 509n, 700n]);

    // 4. Mode 1 2-level archive with > 20 leaf directories (tests multi-batch LEAF_BATCH_SIZE=16) + RLE
    const expected2L: bigint[] = [];
    const entries2L: PackEntryInput[] = [];
    for (let i = 0; i < 600; i += 1) {
      const k = 0x892830000000000n + BigInt(i < 20 ? i : i * 17);
      expected2L.push(k);
      entries2L.push({
        key: k,
        value: i < 20 ? shared : enc.encode(`cell-2L-${i}-${"a".repeat(32)}`),
        coord: [37.0 + (i % 30) * 0.01, -122.0 + Math.floor(i / 30) * 0.01],
      });
    }
    const bytes2L = await encodePack(entries2L, {
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 256,
      leafTargetEntries: 24, // ~25 leaf directories
      internalCompression: "gzip",
      payloadCompression: "gzip",
    });
    const header2L = await HexPackReader.fromBytes(bytes2L).getHeader();
    expect(header2L.hasLeafDirs).toBe(true);

    const dirOnly2L = makeDirectoryOnlySource(bytes2L, header2L.dataOffset);
    const reader2L = HexPackReader.fromSource(dirOnly2L.source, {
      prefetchBytes: header2L.rootDirOffset + header2L.rootDirLength, // stops before leafDirs & data!
    });

    const probe = await reader2L.hasMany([
      expected2L[0]!,
      expected2L[12]!,
      expected2L[300]!,
      expected2L[599]!,
      expected2L[599]! + 1n,
    ]);
    expect(probe.present.get(expected2L[0]!)).toBe(true);
    expect(probe.present.get(expected2L[12]!)).toBe(true);
    expect(probe.present.get(expected2L[300]!)).toBe(true);
    expect(probe.present.get(expected2L[599]!)).toBe(true);
    expect(probe.present.get(expected2L[599]! + 1n)).toBe(false);

    // Full key enumeration across all ~25 leaf directories without ever reading Data Section!
    const got2L: bigint[] = [];
    for await (const k of reader2L.keys()) {
      got2L.push(k);
    }
    expect(got2L).toEqual(expected2L);

    // Warm hasMany after keys() cached all leaves -> 0 HTTP requests!
    const warmProbe = await reader2L.hasMany([expected2L[50]!, expected2L[550]!]);
    expect(warmProbe.stats.httpRequests).toBe(0);
    expect(warmProbe.present.get(expected2L[50]!)).toBe(true);
    expect(warmProbe.present.get(expected2L[550]!)).toBe(true);

    // AbortSignal stops keys() mid-stream cleanly
    const ac = new AbortController();
    const partial: bigint[] = [];
    await expect(async () => {
      for await (const k of reader2L.keys({ signal: ac.signal })) {
        partial.push(k);
        if (partial.length === 5) ac.abort();
      }
    }).rejects.toThrow();
    expect(partial.length).toBeGreaterThanOrEqual(5);
    expect(partial.length).toBeLessThan(expected2L.length);
  });
});

describe("v0.2.0: ByteLruCache & HexPackCache stats()", () => {
  it("tracks exact hits, misses, evictions, and byteSize without double-counting on HexPackReader", async () => {
    const lru = new ByteLruCache<string>(100);
    expect(lru.stats()).toEqual({
      hits: 0,
      misses: 0,
      evictions: 0,
      entries: 0,
      byteSize: 0,
      maxBytes: 100,
    });
    expect(lru.get("missing")).toBeUndefined();
    lru.set("a", "1", 60);
    lru.set("b", "2", 60); // evicts "a"
    expect(lru.get("b")).toBe("2");
    expect(lru.get("a")).toBeUndefined();
    expect(lru.stats()).toEqual({
      hits: 1,
      misses: 2,
      evictions: 1,
      entries: 1,
      byteSize: 60,
      maxBytes: 100,
    });
    lru.resetStats();
    expect(lru.stats()).toEqual({
      hits: 0,
      misses: 0,
      evictions: 0,
      entries: 1,
      byteSize: 60,
      maxBytes: 100,
    });

    // End-to-end with HexPackCache shared across per-request HexPackReaders (2-level archive)
    const keys2L: bigint[] = [];
    const entries2L = Array.from({ length: 400 }, (_, i) => {
      // Scattered uint64 keys + varied offsets so 1-level compressed root exceeds 128 B -> 2-level
      const k = 1000n + BigInt(i * 1973 + ((i * 7919) % 1000));
      keys2L.push(k);
      return {
        key: k,
        value: enc.encode(`val-${i}-${"q".repeat((i % 37) + 10)}`),
        coord: [37.0 + ((i * 73) % 100) * 0.01, -122.0 + ((i * 41) % 100) * 0.01] as const,
      };
    });
    const archive = await encodePack(entries2L, {
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 128,
      leafTargetEntries: 50,
      payloadCompression: "none",
    });

    const cache = new HexPackCache(4 * 1024 * 1024);
    expect(cache.maxBytes).toBe(4 * 1024 * 1024);

    // Cold request #1: 1 miss for open + 1 miss for single leaf = 2 misses, 0 hits
    const r1 = HexPackReader.fromBytes(archive, {
      cache,
      cacheKey: "layer-a",
      deduplicateInFlight: false,
    });
    expect((await r1.getHeader()).hasLeafDirs).toBe(true);
    // Reset stats after header check or inspect exact count: getHeader() counted 1 miss (open).
    // Now r1.has() hits open (1 hit) + misses leaf (1 miss) -> total 2 misses, 1 hit.
    await r1.has(keys2L[0]!);
    expect(cache.stats().misses).toBe(2);
    expect(cache.stats().hits).toBe(1);

    // Warm request #2 (brand-new reader, same key / same leaf): +1 hit for open + 1 hit for leaf
    const r2 = HexPackReader.fromBytes(archive, {
      cache,
      cacheKey: "layer-a",
      deduplicateInFlight: false,
    });
    await r2.has(keys2L[0]!);
    expect(cache.stats().misses).toBe(2);
    expect(cache.stats().hits).toBe(3);

    // Reset stats preserves entries
    const entriesBefore = cache.stats().entries;
    cache.resetStats();
    expect(cache.stats().hits).toBe(0);
    expect(cache.stats().misses).toBe(0);
    expect(cache.stats().entries).toBe(entriesBefore);
  });
});

describe("v0.2.0: 40,000-entry 2-level streaming scale test", () => {
  it("packs, enumerates, probes, and deep-verifies 40,000 precompressed entries via writePackFile", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hexpack-40k-"));
    try {
      const count = 40_000;
      // Prepare 512 distinct pre-gzipped payloads + realistic scattered H3-like uint64 keys
      const pool: Uint8Array[] = [];
      for (let i = 0; i < 512; i += 1) {
        pool.push(
          await compressBytes(
            enc.encode(`{"bucket":${i},"pad":"${"x".repeat((i % 40) + 8)}","items":[1,2,3,4]}`),
            "gzip",
          ),
        );
      }

      const filePath = join(dir, "scale40k.hpk");
      const keyFor = (i: number): bigint => {
        const mix = BigInt((((i * 2654435761) >>> 0) ^ ((i >>> 4) * 2246822519)) >>> 0);
        return 0x852800000000000n | (mix << 16n) | BigInt(i);
      };

      const header = await writePackFile(
        filePath,
        (function* () {
          for (let i = 0; i < count; i += 1) {
            yield {
              key: keyFor(i),
              value: pool[i % pool.length]!,
              precompressed: true,
              coord: [25.0 + (i % 200) * 0.1, -124.0 + Math.floor(i / 200) * 0.25] as const,
            };
          }
        })(),
        {
          keyKind: "h3",
          internalCompression: "gzip",
          payloadCompression: "gzip",
          rootDirBudgetBytes: 64 * 1024,
          leafTargetEntries: 2048,
        },
      );

      expect(header.mode).toBe(MODE_INDEXED);
      expect(header.entryCount).toBe(count);
      expect(header.uniquePayloadCount).toBe(512);
      expect(header.hasLeafDirs).toBe(true);
      expect(header.rootDirLength).toBeLessThanOrEqual(64 * 1024);

      const src = fileSource(filePath);
      try {
        const reader = HexPackReader.fromSource(src);
        let enumerated = 0;
        let prev = -1n;
        for await (const k of reader.keys()) {
          expect(k > prev).toBe(true);
          prev = k;
          enumerated += 1;
        }
        expect(enumerated).toBe(count);

        const sampleKey = keyFor(25_000);
        expect(await reader.has(sampleKey)).toBe(true);
        expect(await reader.has(1n)).toBe(false);
        const got = await reader.get(sampleKey);
        expect(dec.decode(got.value!)).toContain(`"bucket":${25_000 % 512}`);

        const report = await reader.verify({ deep: true });
        expect(report.valid).toBe(true);
        expect(report.verifiedEntries).toBe(count);
        expect(report.leafDirectoryCount).toBeGreaterThanOrEqual(10);
      } finally {
        await src.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
