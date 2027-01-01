import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import * as zlib from "node:zlib";
import { describe, expect, it } from "vitest";
import {
  bufferSource,
  crc32,
  decodeHeaderV2,
  decodeSolidBlock,
  DecompressionLimitError,
  encodePack,
  encodePackV2,
  encodePackV2Sections,
  encodeSolidBlock,
  FLAG_HAS_DICT,
  FLAG_SOLID_BLOCK_CRC32,
  FLAG_SOLID_BLOCKS,
  HEADER_V2_BYTES,
  HexPackCache,
  HexPackError,
  HexPackV2Reader,
  InvalidPackError,
  openLayeredPack,
  splicePack,
  UnsupportedCompressionError,
  type ByteSource,
} from "../src/index.js";
import {
  fileSource,
  nodeBrotliCodec,
  nodeCodecs,
  nodeDeflateDictCodec,
  nodeZstdCodec,
  splicePackFile,
  writePackV2File,
} from "../src/node.js";

const CLI_PATH = resolve("bin/hexpack.mjs");
const enc = new TextEncoder();
const dec = new TextDecoder();

const HAS_NATIVE_ZSTD =
  typeof (zlib as unknown as { zstdCompressSync?: unknown }).zstdCompressSync === "function";

function createCountingSource(buf: Uint8Array, etag = '"v080-etag"'): {
  source: ByteSource;
  reads: Array<{ offset: number; length: number }>;
  resetCounts: () => void;
} {
  const base = bufferSource(buf, { etag });
  const reads: Array<{ offset: number; length: number }> = [];
  const source: ByteSource = {
    async read(offset, length, opts) {
      reads.push({ offset, length });
      const res = await base.read(offset, length, opts);
      // Force partial-range semantics (as HTTP 206 would) unless the entire archive is requested
      // in one prefix read, so tests verify real range counts & solid-block caching.
      const isFull = offset === 0 && length >= buf.byteLength;
      return { ...res, fullArchive: isFull };
    },
    ...(base.size ? { size: base.size } : {}),
  };
  return {
    source,
    reads,
    resetCounts() {
      reads.length = 0;
    },
  };
}

function makeStructuredDict(): Uint8Array {
  return enc.encode(
    [
      '{"type":"Feature","category":"coffee_shop","street":"Market Street","city":"San Francisco","country":"US","open":true,"tags":["wifi","espresso","pastry","outdoor_seating"]}',
      '{"type":"Feature","category":"restaurant","street":"Folsom Street","city":"San Francisco","country":"US","open":true,"tags":["dinner","takeout","reservations"]}',
      '{"type":"Feature","category":"pharmacy","street":"Mission Street","city":"San Francisco","country":"US","open":true,"tags":["24h","drive_thru","clinic"]}',
      '{"type":"Feature","category":"bakery","street":"Valencia Street","city":"San Francisco","country":"US","open":true,"tags":["sourdough","croissant","coffee"]}',
    ].join("\n"),
  );
}

function makeStructuredPayload(i: number): Uint8Array {
  const cats = ["coffee_shop", "restaurant", "pharmacy", "bakery"];
  const streets = ["Market Street", "Folsom Street", "Mission Street", "Valencia Street"];
  return enc.encode(
    JSON.stringify({
      type: "Feature",
      id: i,
      category: cats[i % cats.length],
      street: streets[i % streets.length],
      city: "San Francisco",
      country: "US",
      open: true,
      tags: ["wifi", "espresso", "pastry", `slot_${i % 7}`],
    }),
  );
}

describe("v0.8.0: Solid-block frame codec (encodeSolidBlock / decodeSolidBlock)", () => {
  it("round-trips 1 item, 500 items, and 0-byte items with zero-copy subarrays", () => {
    const single = [enc.encode("solo-item")];
    const decSingle = decodeSolidBlock(encodeSolidBlock(single));
    expect(decSingle).toHaveLength(1);
    expect(dec.decode(decSingle[0]!)).toBe("solo-item");

    const many = Array.from({ length: 500 }, (_, i) =>
      i % 13 === 0 ? new Uint8Array(0) : enc.encode(`item-${i}-${"x".repeat(i % 29)}`),
    );
    const frame = encodeSolidBlock(many);
    const decoded = decodeSolidBlock(frame);
    expect(decoded).toHaveLength(500);
    for (let i = 0; i < 500; i += 1) {
      expect(decoded[i]).toEqual(many[i]);
      expect(decoded[i]!.buffer).toBe(frame.buffer);
    }
  });

  it("rejects empty, truncated, trailing, and crafted itemCount frames", () => {
    expect(() => encodeSolidBlock([])).toThrow(InvalidPackError);
    expect(() => decodeSolidBlock(new Uint8Array(0))).toThrow(InvalidPackError);
    expect(() => decodeSolidBlock(new Uint8Array([0]))).toThrow(InvalidPackError);
    // itemCount=100 in a 4-byte buffer
    expect(() => decodeSolidBlock(new Uint8Array([100, 1, 1, 1]))).toThrow(InvalidPackError);

    const valid = encodeSolidBlock([enc.encode("abc"), enc.encode("defg")]);
    // Truncated
    expect(() => decodeSolidBlock(valid.subarray(0, valid.byteLength - 1))).toThrow(InvalidPackError);
    // Trailing byte
    const withTrailing = new Uint8Array(valid.byteLength + 1);
    withTrailing.set(valid, 0);
    withTrailing[valid.byteLength] = 0x42;
    expect(() => decodeSolidBlock(withTrailing)).toThrow(InvalidPackError);
  });
});

describe("v0.8.0: Hilbert Solid-Block Packing (FLAG_SOLID_BLOCKS)", () => {
  it("packs 2-level uint64 archive with Hilbert clustering, dedup, tombstones, empty & oversized items, and solid-block caching", async () => {
    const entries = [];
    const expected = new Map<bigint, Uint8Array | null>();
    const tombKeys = new Set<bigint>();
    const sharedBlob = enc.encode("SHARED-REPEATED-PAYLOAD-FOR-DEDUP-CHECK");
    const bigBlob = new Uint8Array(12_000).fill(0x5a);

    for (let i = 0; i < 400; i += 1) {
      // Include consecutive runs for RLE + non-consecutive keys
      const key = 0x892830820000000n + BigInt(i < 20 ? i : i * 7);
      const lat = 37.75 + (i % 20) * 0.001;
      const lng = -122.45 + Math.floor(i / 20) * 0.001;

      if (i % 37 === 0) {
        entries.push({ key, tombstone: true as const });
        tombKeys.add(key);
        expected.set(key, null);
      } else if (i === 5) {
        entries.push({ key, value: new Uint8Array(0), coord: [lat, lng] as const });
        expected.set(key, new Uint8Array(0));
      } else if (i === 6) {
        entries.push({ key, value: bigBlob, coord: [lat, lng] as const });
        expected.set(key, bigBlob);
      } else if (i < 12 || i % 19 === 0) {
        entries.push({ key, value: sharedBlob, coord: [lat, lng] as const });
        expected.set(key, sharedBlob);
      } else {
        const val = makeStructuredPayload(i);
        entries.push({ key, value: val, coord: [lat, lng] as const });
        expected.set(key, val);
      }
    }

    const sections = await encodePackV2Sections(entries, {
      keyMode: "uint64",
      keyKind: "h3",
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 256,
      leafTargetEntries: 48,
      solidBlockTargetBytes: 4096,
      deduplicate: true,
      metadata: { mode: "solid-u64" },
    });

    expect(sections.header.hasSolidBlocks).toBe(true);
    expect(sections.header.clustered).toBe(true);
    expect(sections.header.deduplicated).toBe(true);
    expect(sections.header.hasLeafDirs).toBe(true);
    expect(sections.header.hasTombstones).toBe(true);
    expect(sections.solidBlockCount).toBeGreaterThan(2);
    expect(sections.solidBlockCount).toBeLessThan(sections.header.uniquePayloadCount);

    const archive = await encodePackV2(entries, {
      keyMode: "uint64",
      keyKind: "h3",
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 256,
      leafTargetEntries: 48,
      solidBlockTargetBytes: 4096,
      deduplicate: true,
      metadata: { mode: "solid-u64" },
    });

    // Use a small prefetch that covers header+filter+rootDir+leafDirs so we measure exact data Range GETs.
    const prefetch = sections.header.directoryEndOffset;
    const { source, reads, resetCounts } = createCountingSource(archive);
    const sharedCache = new HexPackCache(4 * 1024 * 1024);
    const reader = new HexPackV2Reader(source, { prefetchBytes: prefetch, cache: sharedCache });

    // Full verify --deep
    const report = await reader.verify({ deep: true });
    expect(report.valid).toBe(true);
    expect(report.verifiedEntries).toBe(400);
    expect(report.leafDirectoryCount).toBeGreaterThan(1);

    // Exhaustive round-trip check across all 400 keys via getMany
    const allKeys = Array.from(expected.keys());
    const batch = await reader.getMany(allKeys);
    for (const k of allKeys) {
      if (tombKeys.has(k)) {
        expect(batch.tombstones.has(k)).toBe(true);
        expect(batch.values.get(k)).toBeNull();
      } else {
        expect(batch.tombstones.has(k)).toBe(false);
        expect(batch.values.get(k)).toEqual(expected.get(k));
      }
    }

    // Verify getRangeU64WithTombstones on solid-block archive
    const rangeRes = await reader.getRangeU64WithTombstones(allKeys[0]!, allKeys[25]!, {
      includeTombstones: true,
    });
    expect(rangeRes.entries.length).toBe(26);
    for (const item of rangeRes.entries) {
      if (tombKeys.has(item.key)) {
        expect(item.tombstone).toBe(true);
        expect(item.value).toBeNull();
      } else {
        expect(item.tombstone).toBe(false);
        expect(item.value).toEqual(expected.get(item.key));
      }
    }

    // Measure exact Range GET count & solid-block cache hit on a fresh reader with clean cache
    const { source: src2, reads: reads2, resetCounts: reset2 } = createCountingSource(archive);
    const sharedCache2 = new HexPackCache(4 * 1024 * 1024);
    const reader2 = new HexPackV2Reader(src2, { prefetchBytes: prefetch, cache: sharedCache2 });
    await reader2.getHeader(); // 1 prefix GET covering header + filter + rootDir + leafDirs
    reset2();

    // Find two distinct keys that share the same physical solid block
    const dump = await reader2.readAllEntriesRaw();
    const byBlock = new Map<string, bigint[]>();
    for (const e of dump.u64Entries ?? []) {
      if (e.tombstone) continue;
      const bk = `${e.offset}:${e.length}`;
      const list = byBlock.get(bk) ?? [];
      list.push(e.key);
      byBlock.set(bk, list);
    }
    const multiKeyBlock = Array.from(byBlock.values()).find((ks) => ks.length >= 4);
    expect(multiKeyBlock).toBeDefined();

    reset2();
    const firstKey = multiKeyBlock![0]!;
    const secondKey = multiKeyBlock![1]!;
    const thirdKey = multiKeyBlock![2]!;

    // Fetching first key fetches the solid block ONCE (1 Range GET)
    const r1 = await reader2.get(firstKey);
    expect(r1.value).toEqual(expected.get(firstKey));
    expect(reads2.length).toBe(1);

    // Mutate caller's returned buffer and verify cached solid block stays isolated!
    if (r1.value && r1.value.byteLength > 0) r1.value[0] = (r1.value[0] ?? 0) ^ 0xff;
    const r1Again = await reader2.get(firstKey);
    expect(r1Again.value).toEqual(expected.get(firstKey));
    expect(reads2.length).toBe(1); // 0 additional GETs

    // Sibling key in the same solid block -> 0 additional HTTP Range GETs!
    const r2 = await reader2.get(secondKey);
    expect(r2.value).toEqual(expected.get(secondKey));
    expect(reads2.length).toBe(1);

    // Fresh reader sharing HexPackCache hits cached open + leaf + solid block -> 0 Range GETs!
    const reader3 = new HexPackV2Reader(src2, { prefetchBytes: prefetch, cache: sharedCache2 });
    const r3 = await reader3.get(thirdKey);
    expect(r3.value).toEqual(expected.get(thirdKey));
    expect(reads2.length).toBe(1);

    // Keep linter happy about `reads` / `resetCounts`
    resetCounts();
    expect(reads).toHaveLength(0);
  });

  it("packs 2-level bytes archive with solid blocks, scanPrefix, and openLayeredPack (over solid & HPK1 bases)", async () => {
    const baseEntries = [];
    const cities = ["sf", "ist", "tyo"];
    for (let i = 0; i < 240; i += 1) {
      const city = cities[i % cities.length]!;
      const key = `city:${city}:${String(i).padStart(4, "0")}`;
      baseEntries.push({
        key,
        value: makeStructuredPayload(i),
        coord: [37.7 + (i % 15) * 0.002, -122.4 + Math.floor(i / 15) * 0.002] as const,
      });
    }

    const baseArchive = await encodePackV2(baseEntries, {
      keyMode: "bytes",
      keyKind: "utf8",
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 256,
      leafTargetEntries: 40,
      solidBlockTargetBytes: 3072,
    });

    const baseReader = HexPackV2Reader.fromBuffer(baseArchive);
    const hdr = await baseReader.getHeader();
    expect(hdr.hasSolidBlocks).toBe(true);
    expect(hdr.hasLeafDirs).toBe(true);
    expect(hdr.keyMode).toBe("bytes");

    const v = await baseReader.verify({ deep: true });
    expect(v.valid).toBe(true);
    expect(v.verifiedEntries).toBe(240);

    // Prefix scan with and without limit
    const sfAll = await baseReader.scanPrefix("city:sf:");
    expect(sfAll.entries).toHaveLength(80);
    expect(sfAll.entries[0]!.keyString).toBe("city:sf:0000");
    expect(sfAll.entries[0]!.value).toEqual(makeStructuredPayload(0));

    const sfTop5 = await baseReader.scanPrefix("city:sf:", { limit: 5 });
    expect(sfTop5.entries).toHaveLength(5);

    // Layer a solid-block delta (update + delete + insert) over the solid-block base
    const deltaArchive = await encodePackV2(
      [
        { key: "city:sf:0000", value: enc.encode('{"updated":true}') },
        { key: "city:sf:0003", tombstone: true },
        { key: "city:sf:0001-new", value: enc.encode('{"inserted":true}') },
      ],
      {
        keyMode: "bytes",
        wholePackMaxBytes: 0,
        solidBlockTargetBytes: 1024,
      },
    );

    const layered = openLayeredPack([deltaArchive, baseArchive]);
    const gUpdated = await layered.getBytes("city:sf:0000");
    expect(dec.decode(gUpdated.value!)).toBe('{"updated":true}');
    expect(gUpdated.layerIndex).toBe(0);

    const gDeleted = await layered.getBytes("city:sf:0003");
    expect(gDeleted.deleted).toBe(true);
    expect(gDeleted.value).toBeNull();

    const gUntouched = await layered.getBytes("city:ist:0001");
    expect(gUntouched.value).toEqual(makeStructuredPayload(1));
    expect(gUntouched.layerIndex).toBe(1);

    const scanLayered = await layered.scanPrefix("city:sf:", { limit: 6 });
    expect(scanLayered.entries.map((e) => e.keyString)).toEqual([
      "city:sf:0000",
      "city:sf:0001-new",
      "city:sf:0006",
      "city:sf:0009",
      "city:sf:0012",
      "city:sf:0015",
    ]);

    // Also layer a solid-block uint64 HPK2 delta over an HPK1 v1 base!
    const v1Base = await encodePack(
      [
        { key: 10n, value: enc.encode("v1-ten") },
        { key: 20n, value: enc.encode("v1-twenty") },
        { key: 30n, value: enc.encode("v1-thirty") },
      ],
      { wholePackMaxBytes: 0 },
    );
    const solidDelta = await encodePackV2(
      [
        { key: 10n, value: enc.encode("v2-ten-solid") },
        { key: 20n, tombstone: true },
        { key: 40n, value: enc.encode("v2-forty-solid") },
      ],
      { wholePackMaxBytes: 0, solidBlockTargetBytes: 1024 },
    );
    const mixedLayered = openLayeredPack([solidDelta, v1Base]);
    expect(dec.decode((await mixedLayered.get(10n)).value!)).toBe("v2-ten-solid");
    expect((await mixedLayered.get(20n)).deleted).toBe(true);
    expect(dec.decode((await mixedLayered.get(30n)).value!)).toBe("v1-thirty");
    expect(dec.decode((await mixedLayered.get(40n)).value!)).toBe("v2-forty-solid");
  });

  it("rejects precompressed: true when solidBlockTargetBytes is set", async () => {
    await expect(
      encodePackV2(
        [{ key: 1n, value: zlib.gzipSync(enc.encode("hi")), precompressed: true }],
        { wholePackMaxBytes: 0, solidBlockTargetBytes: 4096 },
      ),
    ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
  });
});

describe("v0.8.0: Archive Dictionaries (FLAG_HAS_DICT) & Built-in Zero-Dependency Node Codecs", () => {
  it("supports deflate-raw + shared dictionary in per-entry & solid-block Mode 1 with 1-GET prefix and real size savings", async () => {
    const dict = makeStructuredDict();
    const codecs = nodeCodecs({ deflateLevel: 9 });
    const entries = Array.from({ length: 180 }, (_, i) => ({
      key: 0x892830800000000n + BigInt(i * 11),
      value: makeStructuredPayload(i),
      coord: [37.76 + (i % 15) * 0.001, -122.42 + Math.floor(i / 15) * 0.001] as const,
    }));

    const noDictPerEntry = await encodePackV2(entries, {
      wholePackMaxBytes: 0,
      payloadCompression: "deflate-raw",
      codecs,
    });
    const dictPerEntry = await encodePackV2(entries, {
      wholePackMaxBytes: 0,
      payloadCompression: "deflate-raw",
      dictionary: dict,
      codecs,
    });
    const dictSolid = await encodePackV2(entries, {
      wholePackMaxBytes: 0,
      payloadCompression: "deflate-raw",
      dictionary: dict,
      solidBlockTargetBytes: 4096,
      rootDirBudgetBytes: 256,
      leafTargetEntries: 40,
      codecs,
    });

    // Shared dictionary meaningfully shrinks small per-entry payloads; solid blocks shrink further!
    expect(dictPerEntry.byteLength).toBeLessThan(noDictPerEntry.byteLength);
    expect(dictSolid.byteLength).toBeLessThan(dictPerEntry.byteLength);

    // Verify 1 single prefix GET fetches header + filter + dict + rootDir (0 extra GETs for dict!)
    const { source, reads } = createCountingSource(dictPerEntry);
    const reader = new HexPackV2Reader(source, { prefetchBytes: 64 * 1024, codecs });
    const hdr = await reader.getHeader();
    expect(hdr.hasDict).toBe(true);
    expect(hdr.dictLength).toBe(dict.byteLength);
    expect(hdr.dictCrc32).toBe(crc32(dict));
    expect(reads.length).toBe(1);

    const readDict = await reader.getDictionary();
    expect(readDict).toEqual(dict);
    expect(reads.length).toBe(1);
    // Isolation check: mutating returned dictionary copy does not affect reader
    readDict![0] = (readDict![0] ?? 0) ^ 0xff;
    expect(await reader.getDictionary()).toEqual(dict);

    // Verify both per-entry and solid-block dictionary archives completely
    for (const buf of [dictPerEntry, dictSolid]) {
      const r = HexPackV2Reader.fromBuffer(buf, { codecs });
      const rep = await r.verify({ deep: true });
      expect(rep.valid).toBe(true);
      expect(rep.verifiedEntries).toBe(180);
      const batch = await r.getMany(entries.map((e) => e.key));
      for (const e of entries) {
        expect(batch.values.get(e.key)).toEqual(e.value);
      }
    }
  });

  it("supports native brotli (id=4) for both internalCompression and payloadCompression (per-entry & solid)", async () => {
    const codecs = { brotli: nodeBrotliCodec({ quality: 5 }) };
    const entries = Array.from({ length: 120 }, (_, i) => ({
      key: `poi:${String(i).padStart(4, "0")}`,
      value: makeStructuredPayload(i),
    }));

    const brotliSolid = await encodePackV2(entries, {
      keyMode: "bytes",
      wholePackMaxBytes: 0,
      internalCompression: "brotli",
      payloadCompression: "brotli",
      solidBlockTargetBytes: 4096,
      rootDirBudgetBytes: 256,
      leafTargetEntries: 32,
      metadata: { codec: "brotli-solid" },
      codecs,
    });

    const r = HexPackV2Reader.fromBuffer(brotliSolid, { codecs });
    const hdr = await r.getHeader();
    expect(hdr.internalCompression).toBe("brotli");
    expect(hdr.internalCompressionId).toBe(4);
    expect(hdr.payloadCompression).toBe("brotli");
    expect(hdr.payloadCompressionId).toBe(4);
    expect(hdr.hasSolidBlocks).toBe(true);
    expect(await r.getMetadata()).toEqual({ codec: "brotli-solid" });
    expect((await r.verify({ deep: true })).valid).toBe(true);

    const scan = await r.scanPrefix("poi:00", { limit: 10 });
    expect(scan.entries).toHaveLength(10);
    expect(scan.entries[0]!.value).toEqual(makeStructuredPayload(0));

    // Without brotli codec registered, reading throws UnsupportedCompressionError
    const noCodecReader = HexPackV2Reader.fromBuffer(brotliSolid);
    await expect(noCodecReader.getBytes("poi:0000")).rejects.toThrow(UnsupportedCompressionError);
  });

  it.skipIf(!HAS_NATIVE_ZSTD)(
    "supports native Node.js zstd + shared dictionary (per-entry & solid-block Mode 1)",
    async () => {
      const dict = makeStructuredDict();
      const codecs = { zstd: nodeZstdCodec({ level: 9 }) };
      const entries = Array.from({ length: 160 }, (_, i) => ({
        key: 1000n + BigInt(i),
        value: makeStructuredPayload(i),
      }));

      const noDict = await encodePackV2(entries, {
        wholePackMaxBytes: 0,
        payloadCompression: "zstd",
        codecs,
      });
      const withDict = await encodePackV2(entries, {
        wholePackMaxBytes: 0,
        payloadCompression: "zstd",
        dictionary: dict,
        codecs,
      });
      const withDictSolid = await encodePackV2(entries, {
        wholePackMaxBytes: 0,
        payloadCompression: "zstd",
        dictionary: dict,
        solidBlockTargetBytes: 4096,
        codecs,
      });

      expect(withDict.byteLength).toBeLessThan(noDict.byteLength);
      expect(withDictSolid.byteLength).toBeLessThan(withDict.byteLength);

      for (const buf of [withDict, withDictSolid]) {
        const r = HexPackV2Reader.fromBuffer(buf, { codecs });
        const rep = await r.verify({ deep: true });
        expect(rep.valid).toBe(true);
        const batch = await r.getMany(entries.map((e) => e.key));
        for (const e of entries) {
          expect(batch.values.get(e.key)).toEqual(e.value);
        }
      }
    },
  );

  it("enforces DecompressionLimitError across nodeBrotliCodec, nodeDeflateDictCodec, and nodeZstdCodec", async () => {
    const bomb = new Uint8Array(2 * 1024 * 1024).fill(0x41);
    const dict = makeStructuredDict();

    const brotli = nodeBrotliCodec({ quality: 4 });
    const brComp = await brotli.compress(bomb);
    await expect(brotli.decompress(brComp, 64 * 1024)).rejects.toThrow(DecompressionLimitError);

    const deflate = nodeDeflateDictCodec({ level: 6 });
    const dfComp = await deflate.compress(bomb, dict);
    await expect(deflate.decompress(dfComp, 64 * 1024, dict)).rejects.toThrow(DecompressionLimitError);

    if (HAS_NATIVE_ZSTD) {
      const zstd = nodeZstdCodec({ level: 3 });
      const zsComp = await zstd.compress(bomb, dict);
      await expect(zstd.decompress(zsComp, 64 * 1024, dict)).rejects.toThrow(DecompressionLimitError);
    }
  });

  it("validates dictionary / flag / header corruption guards strictly", async () => {
    const dict = makeStructuredDict();
    const codecs = nodeCodecs();

    // dictionary + payloadCompression='none' -> INVALID_ARGUMENT
    await expect(
      encodePackV2([{ key: 1n, value: enc.encode("a") }], {
        wholePackMaxBytes: 0,
        payloadCompression: "none",
        dictionary: dict,
        codecs,
      }),
    ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });

    // dictionary without custom codec -> UnsupportedCompressionError
    await expect(
      encodePackV2([{ key: 1n, value: enc.encode("a") }], {
        wholePackMaxBytes: 0,
        payloadCompression: "deflate-raw",
        dictionary: dict,
      }),
    ).rejects.toThrow(UnsupportedCompressionError);

    // nodeBrotliCodec rejects custom raw dictionary
    await expect(
      encodePackV2([{ key: 1n, value: enc.encode("a") }], {
        wholePackMaxBytes: 0,
        payloadCompression: "brotli",
        dictionary: dict,
        codecs,
      }),
    ).rejects.toThrow(UnsupportedCompressionError);

    // Flipping a byte in the dict section triggers Dictionary CRC32 mismatch
    const validDictPack = await encodePackV2(
      [{ key: 1n, value: makeStructuredPayload(1) }],
      { wholePackMaxBytes: 0, payloadCompression: "deflate-raw", dictionary: dict, codecs },
    );
    const hdr = decodeHeaderV2(validDictPack);
    const badDict = validDictPack.slice();
    badDict[hdr.dictOffset] = (badDict[hdr.dictOffset] ?? 0) ^ 0x01;
    await expect(HexPackV2Reader.fromBuffer(badDict, { codecs }).get(1n)).rejects.toThrow(InvalidPackError);

    // Non-zero bytes 112..123 without FLAG_HAS_DICT must fail decodeHeaderV2 even with valid header CRC
    const plain = await encodePackV2([{ key: 1n, value: enc.encode("plain") }], { wholePackMaxBytes: 0 });
    const badReserved = plain.slice();
    badReserved[112] = 1;
    new DataView(badReserved.buffer).setUint32(HEADER_V2_BYTES - 4, crc32(badReserved, 0, HEADER_V2_BYTES - 4), true);
    expect(() => decodeHeaderV2(badReserved)).toThrow(InvalidPackError);

    // Mode 0 with FLAG_SOLID_BLOCKS or FLAG_HAS_DICT must fail decodeHeaderV2
    const mode0 = await encodePackV2([{ key: 1n, value: enc.encode("small") }]);
    for (const badFlag of [FLAG_SOLID_BLOCKS, FLAG_HAS_DICT]) {
      const m = mode0.slice();
      m[6] = (m[6] ?? 0) | badFlag;
      new DataView(m.buffer).setUint32(HEADER_V2_BYTES - 4, crc32(m, 0, HEADER_V2_BYTES - 4), true);
      expect(() => decodeHeaderV2(m)).toThrow(InvalidPackError);
    }

    // Corrupting itemIndex out of bounds inside a solid-block archive must fail get() & verify({ deep: true })
    const solidUncomp = await encodePackV2(
      [
        { key: 10n, value: enc.encode("alpha") },
        { key: 20n, value: enc.encode("beta") },
      ],
      {
        wholePackMaxBytes: 0,
        internalCompression: "none",
        payloadCompression: "none",
        solidBlockTargetBytes: 1024,
      },
    );
    const sHdr = decodeHeaderV2(solidUncomp);
    const badItemIdx = solidUncomp.slice();
    // In uncompressed u64 solid directory, the last byte is itemIndex[1] (was 1 -> set to 99)
    const lastRootByte = sHdr.rootDirOffset + sHdr.rootDirLength - 1;
    badItemIdx[lastRootByte] = 99;
    const newRootCrc = crc32(badItemIdx, sHdr.rootDirOffset, sHdr.rootDirOffset + sHdr.rootDirLength);
    new DataView(badItemIdx.buffer).setUint32(100, newRootCrc, true);
    new DataView(badItemIdx.buffer).setUint32(HEADER_V2_BYTES - 4, crc32(badItemIdx, 0, HEADER_V2_BYTES - 4), true);
    const badIdxReader = HexPackV2Reader.fromBuffer(badItemIdx);
    await expect(badIdxReader.get(20n)).rejects.toThrow(InvalidPackError);
    const badVerify = await badIdxReader.verify({ deep: true });
    expect(badVerify.valid).toBe(false);
    expect(badVerify.issues.some((s) => s.includes("directory references index 99"))).toBe(true);
  });
});

describe("v0.8.0: writePackV2File, splicePack, and CLI", () => {
  it("writes byte-identical solid-block + dictionary archives via writePackV2File and splices cleanly", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hexpack-v080-"));
    try {
      const dict = makeStructuredDict();
      const codecs = nodeCodecs({ brotliQuality: 5, deflateLevel: 6, zstdLevel: 6 });

      const entries = Array.from({ length: 120 }, (_, i) => ({
        key: 500n + BigInt(i),
        value: makeStructuredPayload(i),
        coord: [37.75 + (i % 10) * 0.002, -122.42 + Math.floor(i / 10) * 0.002] as const,
      }));

      // 1) writePackV2File matches encodePackV2 bit-for-bit (solid + dict + deflate-raw)
      const encodeOpts = {
        wholePackMaxBytes: 0,
        payloadCompression: "deflate-raw" as const,
        dictionary: dict,
        solidBlockTargetBytes: 3072,
        metadata: { version: "0.8.0-solid-dict" },
        codecs,
      };
      const memBytes = await encodePackV2(entries, encodeOpts);
      const filePath = join(dir, "solid-dict.hpk");
      const writtenHeader = await writePackV2File(filePath, entries, encodeOpts);
      const diskBytes = new Uint8Array(readFileSync(filePath));
      expect(diskBytes).toEqual(memBytes);
      expect(writtenHeader.hasSolidBlocks).toBe(true);
      expect(writtenHeader.hasDict).toBe(true);

      // 2) splicePack on per-entry dict base preserves dictionary with zeroRecompress === true!
      const perEntryDictBase = await encodePackV2(entries, {
        wholePackMaxBytes: 0,
        payloadCompression: "deflate-raw",
        dictionary: dict,
        codecs,
      });
      const splicedZero = await splicePack({
        base: perEntryDictBase,
        upserts: [{ key: 500n, value: enc.encode('{"updated":500}') }],
        deletes: [501n],
        encodeOptions: { codecs },
      });
      expect(splicedZero.stats.zeroRecompress).toBe(true);
      expect(splicedZero.header.hasDict).toBe(true);
      const rZero = HexPackV2Reader.fromBuffer(splicedZero.bytes, { codecs });
      expect((await rZero.verify({ deep: true })).valid).toBe(true);
      expect(dec.decode((await rZero.get(500n)).value!)).toBe('{"updated":500}');
      expect((await rZero.get(501n)).value).toBeNull();
      expect((await rZero.get(502n)).value).toEqual(makeStructuredPayload(2));

      // 3) splicePack stripping dictionary explicitly (dictionary: new Uint8Array(0))
      const stripped = await splicePack({
        base: HexPackV2Reader.fromBuffer(perEntryDictBase, { codecs }),
        encodeOptions: { payloadCompression: "gzip", dictionary: new Uint8Array(0) },
      });
      expect(stripped.stats.zeroRecompress).toBe(false);
      expect(stripped.header.hasDict).toBe(false);
      // Readable with default reader (no custom codecs needed!)
      const rStripped = HexPackV2Reader.fromBuffer(stripped.bytes);
      expect((await rStripped.get(500n)).value).toEqual(makeStructuredPayload(0));

      // 4) splicePackFile on solid-block base -> repacked solid-block archive
      const outSplicePath = join(dir, "solid-spliced.hpk");
      const spliceFileRes = await splicePackFile(filePath, outSplicePath, {
        upserts: [
          { key: 500n, value: enc.encode('{"spliced":true}') },
          { key: 9999n, value: enc.encode('{"added":true}') },
        ],
        deletes: [505n],
        encodeOptions: { solidBlockTargetBytes: 3072, codecs },
      });
      expect(spliceFileRes.stats.zeroRecompress).toBe(false);
      expect(spliceFileRes.header.hasSolidBlocks).toBe(true);
      expect(spliceFileRes.header.hasDict).toBe(true);

      const srcOut = fileSource(outSplicePath);
      try {
        const rOut = new HexPackV2Reader(srcOut, { codecs });
        expect((await rOut.verify({ deep: true })).valid).toBe(true);
        expect(dec.decode((await rOut.get(500n)).value!)).toBe('{"spliced":true}');
        expect((await rOut.get(505n)).value).toBeNull();
        expect(dec.decode((await rOut.get(9999n)).value!)).toBe('{"added":true}');
        expect((await rOut.get(510n)).value).toEqual(makeStructuredPayload(10));
      } finally {
        await srcOut.close();
      }

      // 5) splicePack on bytes solid-block archive
      const bytesSolid = await encodePackV2(
        [
          { key: "k/a", value: enc.encode("va") },
          { key: "k/b", value: enc.encode("vb") },
          { key: "k/c", value: enc.encode("vc") },
        ],
        { keyMode: "bytes", wholePackMaxBytes: 0, solidBlockTargetBytes: 1024 },
      );
      const bytesSpliced = await splicePack({
        base: bytesSolid,
        upserts: [{ key: "k/b", value: enc.encode("vb-new") }],
        deletes: ["k/c"],
        encodeOptions: { wholePackMaxBytes: 0, solidBlockTargetBytes: 1024 },
      });
      const rBytes = HexPackV2Reader.fromBuffer(bytesSpliced.bytes);
      expect(dec.decode((await rBytes.getBytes("k/a")).value!)).toBe("va");
      expect(dec.decode((await rBytes.getBytes("k/b")).value!)).toBe("vb-new");
      expect((await rBytes.getBytes("k/c")).value).toBeNull();

      // 6) CLI inspect, verify --deep, and diff --content on solid-block + dict + brotli archives
      const inspectOut = execFileSync(process.execPath, [CLI_PATH, "inspect", filePath], {
        encoding: "utf8",
      });
      expect(inspectOut).toContain("SOLID_BLOCKS");
      expect(inspectOut).toContain("HAS_DICT");
      expect(inspectOut).toContain("  dict ");

      const verifyOut = execFileSync(process.execPath, [CLI_PATH, "verify", filePath, "--deep"], {
        encoding: "utf8",
      });
      expect(verifyOut).toContain("[PASS]");

      const diffJson = JSON.parse(
        execFileSync(process.execPath, [CLI_PATH, "diff", filePath, outSplicePath, "--content", "--json"], {
          encoding: "utf8",
        }),
      );
      expect(diffJson.identical).toBe(false);
      expect(diffJson.keys.added).toBe(1);
      expect(diffJson.keys.removed).toBe(1);
      expect(diffJson.keys.modified).toBe(1);
      expect(diffJson.keys.unchanged).toBe(118);

      // Also verify CLI works out-of-the-box on brotli archive!
      const brPath = join(dir, "brotli.hpk");
      writeFileSync(
        brPath,
        await encodePackV2(entries.slice(0, 20), {
          wholePackMaxBytes: 0,
          internalCompression: "brotli",
          payloadCompression: "brotli",
          solidBlockTargetBytes: 2048,
          codecs,
        }),
      );
      const brVerify = execFileSync(process.execPath, [CLI_PATH, "verify", brPath, "--deep"], {
        encoding: "utf8",
      });
      expect(brVerify).toContain("[PASS]");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("v0.8.0: Security & Corruption Fuzzing (Solid Blocks + Dictionary)", () => {
  it("never crashes or hangs on 250 deterministic byte mutations & truncations across solid-block & dictionary archives", async () => {
    const dict = makeStructuredDict();
    const codecs = nodeCodecs();

    const solidU64 = await encodePackV2(
      Array.from({ length: 140 }, (_, i) => ({
        key: 100n + BigInt(i * 3),
        value: makeStructuredPayload(i),
        coord: [37.7 + (i % 12) * 0.002, -122.4 + Math.floor(i / 12) * 0.002] as const,
      })),
      {
        wholePackMaxBytes: 0,
        rootDirBudgetBytes: 256,
        leafTargetEntries: 32,
        solidBlockTargetBytes: 2048,
        payloadCompression: "deflate-raw",
        dictionary: dict,
        codecs,
      },
    );

    const solidBytes = await encodePackV2(
      Array.from({ length: 140 }, (_, i) => ({
        key: `seg:${String(i).padStart(4, "0")}`,
        value: makeStructuredPayload(i),
      })),
      {
        keyMode: "bytes",
        wholePackMaxBytes: 0,
        rootDirBudgetBytes: 256,
        leafTargetEntries: 32,
        solidBlockTargetBytes: 2048,
        payloadCompression: "brotli",
        codecs,
      },
    );

    let seed = 0x5f3759df;
    const nextU32 = (): number => {
      seed ^= seed << 13;
      seed ^= seed >>> 17;
      seed ^= seed << 5;
      return seed >>> 0;
    };

    const corpora = [solidU64, solidBytes];
    for (let iter = 0; iter < 250; iter += 1) {
      const base = corpora[iter % corpora.length]!;
      let mutated: Uint8Array;
      const mode = iter % 3;
      if (mode === 0) {
        // Truncate to arbitrary offset
        const cut = nextU32() % base.byteLength;
        mutated = base.subarray(0, cut);
      } else {
        mutated = base.slice();
        const flips = 1 + (nextU32() % 4);
        for (let f = 0; f < flips; f += 1) {
          const pos = nextU32() % mutated.byteLength;
          mutated[pos] = (mutated[pos] ?? 0) ^ (1 << (nextU32() & 7));
        }
      }

      const reader = HexPackV2Reader.fromBuffer(mutated, {
        codecs,
        maxDecompressedBytes: 256 * 1024,
      });
      try {
        await reader.verify({ deep: true });
        if (iter % 2 === 0) {
          await reader.get(100n);
        } else {
          await reader.scanPrefix("seg:00", { limit: 5 });
        }
      } catch (err) {
        expect(err).toBeInstanceOf(HexPackError);
      }
    }
  });
});

describe("v0.8.1: Solid-Block CRC32 (FLAG_SOLID_BLOCK_CRC32) & HexPackV2Reader range API parity", () => {
  it("verifies per-solid-block CRC32 on read and verify({ deep: true }) and rejects 1-bit payload corruption", async () => {
    const codecs = { brotli: nodeBrotliCodec({ quality: 4 }) };
    const entries = Array.from({ length: 60 }, (_, i) => ({
      key: 0x892830820000000n + BigInt(i),
      value: makeStructuredPayload(i),
      coord: [37.75 + (i % 10) * 0.001, -122.45 + Math.floor(i / 10) * 0.001] as const,
    }));

    // Opt-in flag must require solidBlockTargetBytes
    await expect(
      encodePackV2(entries, { wholePackMaxBytes: 0, solidBlockChecksums: true }),
    ).rejects.toThrow(HexPackError);

    // Without solidBlockChecksums: v0.8.0 backward compatibility preserved
    const legacyBuf = await encodePackV2(entries, {
      wholePackMaxBytes: 0,
      solidBlockTargetBytes: 2048,
      payloadCompression: "brotli",
      codecs,
    });
    const legacyHeader = decodeHeaderV2(legacyBuf);
    expect(legacyHeader.hasSolidBlocks).toBe(true);
    expect(legacyHeader.hasSolidBlockChecksums).toBe(false);
    expect(legacyHeader.flags & FLAG_SOLID_BLOCK_CRC32).toBe(0);

    // With solidBlockChecksums: FLAG_SOLID_BLOCK_CRC32 set and all reads + verify pass
    const crcBuf = await encodePackV2(entries, {
      wholePackMaxBytes: 0,
      solidBlockTargetBytes: 2048,
      solidBlockChecksums: true,
      payloadCompression: "none",
    });
    const crcHeader = decodeHeaderV2(crcBuf);
    expect(crcHeader.hasSolidBlocks).toBe(true);
    expect(crcHeader.hasSolidBlockChecksums).toBe(true);
    expect(crcHeader.flags & FLAG_SOLID_BLOCK_CRC32).toBe(FLAG_SOLID_BLOCK_CRC32);
    expect(crcBuf.byteLength).toBeGreaterThan(legacyBuf.byteLength);

    const rdr = HexPackV2Reader.fromBuffer(crcBuf);
    const verifyOk = await rdr.verify({ deep: true });
    expect(verifyOk.valid).toBe(true);
    const got = await rdr.get(0x892830820000005n);
    expect(got.value).toEqual(makeStructuredPayload(5));

    // Flip 1 bit inside the first on-disk solid block payload (dataOffset + 12)
    // Even with payloadCompression="none", CRC32 catches the bit flip immediately!
    const corrupted = crcBuf.slice();
    corrupted[crcHeader.dataOffset + 12] = (corrupted[crcHeader.dataOffset + 12] ?? 0) ^ 0x01;
    const badRdr = HexPackV2Reader.fromBuffer(corrupted);
    await expect(badRdr.get(0x892830820000000n)).rejects.toThrow(InvalidPackError);
    await expect(badRdr.verify({ deep: true })).rejects.toThrow(InvalidPackError);

    // Header invariant: setting SOLID_BLOCK_CRC32 without SOLID_BLOCKS must be rejected
    const badHeaderBytes = crcBuf.slice(0, HEADER_V2_BYTES);
    badHeaderBytes[6] = (badHeaderBytes[6]! & ~FLAG_SOLID_BLOCKS) | FLAG_SOLID_BLOCK_CRC32;
    new DataView(badHeaderBytes.buffer).setUint32(
      HEADER_V2_BYTES - 4,
      crc32(badHeaderBytes, 0, HEADER_V2_BYTES - 4),
      true,
    );
    expect(() => decodeHeaderV2(badHeaderBytes)).toThrow(InvalidPackError);
  });

  it("supports keysInRange() and getRange() on HexPackV2Reader across Mode 0, Mode 1 2-level, tombstones, and solid blocks", async () => {
    const entries = Array.from({ length: 120 }, (_, i) => {
      const key = 1000n + BigInt(i * 2);
      if (i % 10 === 0) return { key, tombstone: true as const };
      return {
        key,
        value: enc.encode(`val-${i}`),
        coord: [37.7 + i * 0.0005, -122.4 + i * 0.0005] as const,
      };
    });

    // Mode 0 (WHOLE)
    const wholeBuf = await encodePackV2(entries.slice(0, 30), { wholePackMaxBytes: 1024 * 1024 });
    const wholeRdr = HexPackV2Reader.fromBuffer(wholeBuf);
    const wholeKeys: bigint[] = [];
    for await (const k of wholeRdr.keysInRange(1000n, 1020n, { includeMin: false, includeMax: true })) {
      wholeKeys.push(k);
    }
    // 1000 is tombstone and excluded; 1002..1018 live, 1020 is tombstone (i=10)
    expect(wholeKeys).toEqual([1002n, 1004n, 1006n, 1008n, 1010n, 1012n, 1014n, 1016n, 1018n]);
    const wholeRange = await wholeRdr.getRange(1000n, 1020n, { includeMin: false, limit: 3 });
    expect(wholeRange.entries.map((e) => [e.key, dec.decode(e.value)])).toEqual([
      [1002n, "val-1"],
      [1004n, "val-2"],
      [1006n, "val-3"],
    ]);

    // Mode 1 2-level + solid blocks + solidBlockChecksums
    const indexedBuf = await encodePackV2(entries, {
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 128,
      leafTargetEntries: 16,
      solidBlockTargetBytes: 512,
      solidBlockChecksums: true,
    });
    const idxRdr = HexPackV2Reader.fromBuffer(indexedBuf);
    const idxKeys: bigint[] = [];
    for await (const k of idxRdr.keysInRange(1018n, 1042n, { includeMax: false })) {
      idxKeys.push(k);
    }
    // 1020 (i=10) and 1040 (i=20) are tombstones; 1042 excluded by includeMax: false
    expect(idxKeys).toEqual([1018n, 1022n, 1024n, 1026n, 1028n, 1030n, 1032n, 1034n, 1036n, 1038n]);

    const idxRange = await idxRdr.getRange(1018n, 1042n, { includeMax: false, limit: 4 });
    expect(idxRange.entries.map((e) => [e.key, dec.decode(e.value)])).toEqual([
      [1018n, "val-9"],
      [1022n, "val-11"],
      [1024n, "val-12"],
      [1026n, "val-13"],
    ]);

    // Empty / inverted range
    const empty = await idxRdr.getRange(1050n, 1040n);
    expect(empty.entries).toEqual([]);

    // Rejects keyMode='bytes'
    const bytesBuf = await encodePackV2([{ key: "a", value: enc.encode("1") }], { keyMode: "bytes" });
    const bytesRdr = HexPackV2Reader.fromBuffer(bytesBuf);
    await expect(bytesRdr.getRange(0n, 10n)).rejects.toThrow(HexPackError);
    await expect(async () => {
      for await (const _ of bytesRdr.keysInRange(0n, 10n)) {
        // unreachable
      }
    }).rejects.toThrow(HexPackError);
  });
});
