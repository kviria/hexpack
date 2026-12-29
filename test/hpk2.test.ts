import { execFileSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  ARCHIVE_V2_MAGIC,
  bufferSource,
  cosineInt8,
  createBinaryHyperplanes,
  decodeAnyHeader,
  decodeHeaderV2,
  decodeIVFHeaderBlob,
  dotInt8,
  encodeIVFPack,
  encodePack,
  encodePackV2,
  FILTER_KIND_BINARY_FUSE8,
  FILTER_KIND_EXACT_U64,
  hammingDistance,
  hammingSimilarity,
  HEADER_V2_BYTES,
  HexPackCache,
  HexPackError,
  HexPackV2Reader,
  InvalidPackError,
  KeyFilter,
  openLayeredPack,
  projectToBinary,
  quantizeFloat32ToInt8,
  searchIVF,
  splicePack,
  StalePackError,
  type ByteSource,
} from "../src/index.js";
import { fileSource, splicePackFile, writePackV2File } from "../src/node.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function countingSource(buf: Uint8Array): { source: ByteSource; reads: Array<{ offset: number; length: number }>; reset(): void } {
  const base = bufferSource(buf);
  const reads: Array<{ offset: number; length: number }> = [];
  return {
    reads,
    reset() {
      reads.length = 0;
    },
    source: {
      read(offset, length, opts) {
        reads.push({ offset, length });
        return base.read(offset, length, opts);
      },
      size: () => Promise.resolve(buf.byteLength),
    },
  };
}

describe("HPK2: Binary Fuse8 KeyFilter", () => {
  it("handles tiny exact sets (0, 1, 31) and large Binary Fuse8 sets (32, 1000, 25000) with 0% false negatives and <0.8% FP rate", () => {
    for (const n of [0, 1, 15, 31, 32, 1000]) {
      const keys = Array.from({ length: n }, (_, i) => BigInt(i * 97 + 13));
      const f = KeyFilter.buildFromU64(keys);
      expect(f.kind).toBe(n < 32 ? FILTER_KIND_EXACT_U64 : FILTER_KIND_BINARY_FUSE8);

      const roundTrip = KeyFilter.decode(f.encode());
      for (const k of keys) {
        expect(roundTrip.mightContainU64(k)).toBe(true);
      }
      if (n < 32) {
        for (let i = 0; i < 100; i += 1) {
          expect(roundTrip.mightContainU64(BigInt(i * 97 + 14))).toBe(false);
        }
      }
    }

    // 25,000-key scale verification (0% FN, ~0.39% FP, ~9-10 bits/key)
    const N = 25_000;
    const keys = Array.from({ length: N }, (_, i) => 0x892830828000000n + BigInt(i * 17));
    const filter = KeyFilter.buildFromU64(keys);
    expect(filter.kind).toBe(FILTER_KIND_BINARY_FUSE8);
    const wire = filter.encode();
    const bitsPerKey = (wire.byteLength * 8) / N;
    expect(bitsPerKey).toBeLessThan(11.0);

    const decoded = KeyFilter.decode(wire);
    let falseNeg = 0;
    for (const k of keys) {
      if (!decoded.mightContainU64(k)) falseNeg += 1;
    }
    expect(falseNeg).toBe(0);

    let falsePos = 0;
    for (let i = 0; i < N; i += 1) {
      if (decoded.mightContainU64(0x992830828000000n + BigInt(i * 17 + 1))) {
        falsePos += 1;
      }
    }
    const fpRate = falsePos / N;
    expect(fpRate).toBeLessThan(0.008);
  });

  it("supports byte/string keys and rejects corrupt filter headers", () => {
    const keys = Array.from({ length: 500 }, (_, i) => enc.encode(`CA:coffee:${i.toString().padStart(5, "0")}`));
    const f = KeyFilter.decode(KeyFilter.buildFromBytes(keys).encode());
    for (const k of keys) expect(f.mightContainBytes(k)).toBe(true);

    expect(() => KeyFilter.decode(new Uint8Array([99, 0, 0, 0, 0]))).toThrow(InvalidPackError);
    expect(() => KeyFilter.decode(new Uint8Array(3))).toThrow(InvalidPackError);
  });
});

describe("HPK2: uint64 & bytes archives, 2-level directories, scanPrefix, tombstones, and 0-GET filter misses", () => {
  it("encodes and reads Mode 0, 1-level Mode 1, and 2-level Mode 1 bytes archives with scanPrefix and 0-GET Binary Fuse8 rejection", async () => {
    // 1. Mode 0 bytes pack
    const small = await encodePackV2(
      [
        { key: "CA:starbucks", value: enc.encode("sbux-ca") },
        { key: "CA:start", value: enc.encode("start-ca") },
        { key: "NY:starbucks", value: enc.encode("sbux-ny") },
        { key: "CA:empty", value: new Uint8Array(0) },
      ],
      { keyMode: "bytes", metadata: { region: "us", v: 2 } },
    );
    const hdrSmall = decodeHeaderV2(small);
    expect(hdrSmall.magic).toBe(ARCHIVE_V2_MAGIC);
    expect(hdrSmall.headerBytes).toBe(HEADER_V2_BYTES);
    expect(hdrSmall.mode).toBe(0);
    expect(hdrSmall.keyMode).toBe("bytes");
    expect(hdrSmall.hasFilter).toBe(true);

    const rSmall = HexPackV2Reader.fromBuffer(small);
    expect(await rSmall.getMetadata()).toEqual({ region: "us", v: 2 });
    expect(dec.decode((await rSmall.getBytes("CA:starbucks")).value!)).toBe("sbux-ca");
    expect((await rSmall.getBytes("CA:empty")).value?.byteLength).toBe(0);
    expect((await rSmall.getBytes("CA:empty")).tombstone).toBe(false);
    const scanSmall = await rSmall.scanPrefix("CA:star");
    expect(scanSmall.entries.map((e) => e.keyString)).toEqual(["CA:starbucks", "CA:start"]);

    // 2. 2-level Mode 1 bytes pack (3,500 keys across CA, NY, TX -> forces multiple leaf directories)
    const entries: Array<{ key: string; value: Uint8Array }> = [];
    for (const st of ["CA", "NY", "TX"]) {
      for (let i = 0; i < 1200; i += 1) {
        const tag = i < 40 ? `starb_${i.toString().padStart(3, "0")}` : `place_${i.toString().padStart(4, "0")}`;
        entries.push({ key: `${st}:${tag}`, value: enc.encode(`${st}-val-${i}`) });
      }
    }
    const archive = await encodePackV2(entries, {
      keyMode: "bytes",
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 1024,
      leafTargetEntries: 150,
      enableFilter: true,
    });
    const hdr = decodeHeaderV2(archive);
    expect(hdr.mode).toBe(1);
    expect(hdr.hasLeafDirs).toBe(true);
    expect(hdr.hasFilter).toBe(true);

    const cs = countingSource(archive);
    const reader = new HexPackV2Reader(cs.source, {
      prefetchBytes: hdr.rootDirOffset + hdr.rootDirLength,
    });

    // Warm open once
    const hit = await reader.getBytes("NY:starb_015");
    expect(dec.decode(hit.value!)).toBe("NY-val-15");
    expect(hit.filterRejected).toBe(false);

    // Proof: 200 absent keys rejected by Binary Fuse8 with 0 Leaf/Data GETs (>= 98% rejected!)
    cs.reset();
    let rejected = 0;
    for (let i = 0; i < 200; i += 1) {
      const miss = await reader.getBytes(`ZZ:missing_${i}`);
      expect(miss.value).toBeNull();
      if (miss.filterRejected) rejected += 1;
    }
    expect(rejected).toBeGreaterThanOrEqual(195);
    expect(cs.reads.length).toBeLessThanOrEqual(5); // ONLY rare ~0.39% FP checks touch a leaf!

    // scanPrefix("NY:starb_") touches ONLY overlapping NY leaf(s), NOT CA or TX leaves!
    cs.reset();
    const prefixRes = await reader.scanPrefix("NY:starb_", { limit: 15 });
    expect(prefixRes.entries).toHaveLength(15);
    expect(prefixRes.entries[0]!.keyString).toBe("NY:starb_000");
    expect(prefixRes.entries[14]!.keyString).toBe("NY:starb_014");
    expect(dec.decode(prefixRes.entries[14]!.value)).toBe("NY-val-14");
    expect(cs.reads.length).toBeLessThanOrEqual(4);

    // getManyBytes batch
    const batch = await reader.getManyBytes(["CA:starb_001", "TX:place_0500", "NOPE:absent"]);
    expect(dec.decode(batch.results[0]!.value!)).toBe("CA-val-1");
    expect(dec.decode(batch.results[1]!.value!)).toBe("TX-val-500");
    expect(batch.results[2]!.value).toBeNull();

    const verify = await reader.verify({ deep: true });
    expect(verify.valid).toBe(true);
    expect(verify.verifiedEntries).toBe(entries.length);
    expect(verify.leafDirectoryCount).toBeGreaterThan(10);
  }, 30_000);

  it("handles pure-tombstone delta packs and empty 0-byte values without ambiguity", async () => {
    const pureTomb = await encodePackV2(
      [
        { key: 10n, tombstone: true },
        { key: 20n, tombstone: true },
        { key: 30n, tombstone: true },
      ],
      { keyMode: "uint64", wholePackMaxBytes: 0, payloadCompression: "gzip" },
    );
    const h = decodeHeaderV2(pureTomb);
    expect(h.hasTombstones).toBe(true);
    expect(h.tombstoneCount).toBe(3);
    expect(h.uniquePayloadCount).toBe(0);

    const reader = HexPackV2Reader.fromBuffer(pureTomb);
    const r20 = await reader.get(20n);
    expect(r20.value).toBeNull();
    expect(r20.tombstone).toBe(true);
    expect(await reader.has(20n)).toBe(false);
    const r99 = await reader.get(99n);
    expect(r99.value).toBeNull();
    expect(r99.tombstone).toBe(false);
  });

  it("reads legacy HPK1 archives seamlessly via HexPackV2Reader", async () => {
    const v1 = await encodePack(
      [
        { key: 100n, value: enc.encode("legacy-100") },
        { key: 200n, value: enc.encode("legacy-200") },
      ],
      { wholePackMaxBytes: 0, metadata: { from: "v1" } },
    );
    expect(decodeAnyHeader(v1).magic).toBe("HPK1");
    const reader = HexPackV2Reader.fromBuffer(v1);
    expect((await reader.getHeader()).version).toBe(1);
    expect(dec.decode((await reader.get(100n)).value!)).toBe("legacy-100");
    expect(await reader.getMetadata()).toEqual({ from: "v1" });
    expect((await reader.verify({ deep: true })).valid).toBe(true);
  });
});

describe("HPK2: Stateless Base + Delta Overlay (openLayeredPack)", () => {
  it("layers HPK2 deltas with tombstones and Binary Fuse8 filters over an existing HPK1 base with 0-GET delta skips", async () => {
    // Base is HPK1 (like Kviria's live 4.77 GiB CONUS pack!)
    const baseEntries = Array.from({ length: 600 }, (_, i) => ({
      key: BigInt(1000 + i),
      value: enc.encode(`base-${i}`),
    }));
    const baseV1 = await encodePack(baseEntries, {
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 512,
      leafTargetEntries: 80,
    });

    // Delta 1 (HPK2): updates 1005, deletes 1010 & 1015, adds 5000
    const delta1 = await encodePackV2(
      [
        { key: 1005n, value: enc.encode("d1-1005") },
        { key: 1010n, tombstone: true },
        { key: 1015n, tombstone: true },
        { key: 5000n, value: enc.encode("d1-5000") },
      ],
      { keyMode: "uint64", wholePackMaxBytes: 0, enableFilter: true },
    );

    // Delta 2 (HPK2, newest): re-updates 1005, resurrects 1015, deletes 1020
    const delta2 = await encodePackV2(
      [
        { key: 1005n, value: enc.encode("d2-1005") },
        { key: 1015n, value: enc.encode("d2-resurrected-1015") },
        { key: 1020n, tombstone: true },
      ],
      { keyMode: "uint64", wholePackMaxBytes: 0, enableFilter: true },
    );

    const d2Cs = countingSource(delta2);
    const d1Cs = countingSource(delta1);
    const baseCs = countingSource(baseV1);
    const layered = openLayeredPack([d2Cs.source, d1Cs.source, baseCs.source]);

    // Warm headers/filters
    expect(dec.decode((await layered.get(1005n)).value!)).toBe("d2-1005");
    expect((await layered.get(1005n)).layerIndex).toBe(0);

    // Deleted in delta1 -> stays deleted
    const r1010 = await layered.get(1010n);
    expect(r1010.value).toBeNull();
    expect(r1010.deleted).toBe(true);
    expect(r1010.layerIndex).toBe(1);

    // Deleted in delta1, resurrected in delta2 -> returns resurrected value!
    const r1015 = await layered.get(1015n);
    expect(dec.decode(r1015.value!)).toBe("d2-resurrected-1015");
    expect(r1015.deleted).toBe(false);
    expect(r1015.layerIndex).toBe(0);

    // Untouched base key -> 0 delta HTTP reads thanks to embedded filters!
    d2Cs.reset();
    d1Cs.reset();
    const r1200 = await layered.get(1200n);
    expect(dec.decode(r1200.value!)).toBe("base-200");
    expect(r1200.layerIndex).toBe(2);
    expect(d2Cs.reads).toHaveLength(0);
    expect(d1Cs.reads).toHaveLength(0);
    expect(r1200.stats.filterRejections).toBe(2);

    // Batch getMany + getRange merge
    const batch = await layered.getMany([1005n, 1010n, 1015n, 1020n, 1200n, 5000n, 99999n]);
    expect(dec.decode(batch.values.get(1005n)!)).toBe("d2-1005");
    expect(batch.values.get(1010n)).toBeNull();
    expect(batch.deletedKeys.has(1010n)).toBe(true);
    expect(dec.decode(batch.values.get(1015n)!)).toBe("d2-resurrected-1015");
    expect(batch.deletedKeys.has(1020n)).toBe(true);
    expect(dec.decode(batch.values.get(1200n)!)).toBe("base-200");
    expect(dec.decode(batch.values.get(5000n)!)).toBe("d1-5000");
    expect(batch.values.get(99999n)).toBeNull();

    const range = await layered.getRange(1004n, 1021n);
    const keys = range.entries.map((e) => e.key);
    expect(keys).not.toContain(1010n);
    expect(keys).not.toContain(1020n);
    expect(keys).toContain(1015n);
    expect(dec.decode(range.entries.find((e) => e.key === 1005n)!.value)).toBe("d2-1005");
  });

  it("merges scanPrefix cleanly across layered bytes archives with overrides, deletions, and resurrections", async () => {
    const base = await encodePackV2(
      [
        { key: "CA:alpha", value: enc.encode("b-alpha") },
        { key: "CA:beta", value: enc.encode("b-beta") },
        { key: "CA:gamma", value: enc.encode("b-gamma") },
        { key: "NY:alpha", value: enc.encode("b-ny") },
      ],
      { keyMode: "bytes", wholePackMaxBytes: 0 },
    );
    const d1 = await encodePackV2(
      [
        { key: "CA:beta", tombstone: true },
        { key: "CA:delta", value: enc.encode("d1-delta") },
      ],
      { keyMode: "bytes", wholePackMaxBytes: 0 },
    );
    const d2 = await encodePackV2(
      [
        { key: "CA:alpha", value: enc.encode("d2-alpha") },
        { key: "CA:gamma", tombstone: true },
      ],
      { keyMode: "bytes", wholePackMaxBytes: 0 },
    );

    const layered = openLayeredPack([d2, d1, base]);
    const scan = await layered.scanPrefix("CA:");
    expect(scan.entries.map((e) => [e.keyString, dec.decode(e.value)])).toEqual([
      ["CA:alpha", "d2-alpha"],
      ["CA:delta", "d1-delta"],
    ]);

    const limited = await layered.scanPrefix("CA:", { limit: 1 });
    expect(limited.entries.map((e) => e.keyString)).toEqual(["CA:alpha"]);
  });
});

describe("HPK2: Zero-Recompress splicePack() & Node File Helpers", () => {
  it("splices HPK1 -> HPK2 and HPK2 bytes archives with zero recompression of untouched blobs", async () => {
    // 1. HPK1 base -> HPK2 spliced
    const baseV1 = await encodePack(
      Array.from({ length: 200 }, (_, i) => ({
        key: BigInt(i + 1),
        value: enc.encode(`payload-${i + 1}-`.repeat(10)),
      })),
      { wholePackMaxBytes: 0, payloadCompression: "gzip" },
    );

    const spliced = await splicePack({
      base: baseV1,
      upserts: [
        { key: 5n, value: enc.encode("updated-5") },
        { key: 999n, value: enc.encode("brand-new-999") },
      ],
      deletes: [10n, 20n, 30n],
      targetFormat: "hpk2",
    });

    expect(spliced.stats.zeroRecompress).toBe(true);
    expect(spliced.stats.reusedEntries).toBe(196);
    expect(spliced.stats.upsertedEntries).toBe(2);
    expect(spliced.stats.deletedEntries).toBe(3);
    expect(spliced.stats.totalEntries).toBe(198);
    expect(spliced.header.magic).toBe("HPK2");

    const r = HexPackV2Reader.fromBuffer(spliced.bytes);
    expect(dec.decode((await r.get(1n)).value!)).toBe("payload-1-".repeat(10));
    expect(dec.decode((await r.get(5n)).value!)).toBe("updated-5");
    expect((await r.get(10n)).value).toBeNull();
    expect(dec.decode((await r.get(999n)).value!)).toBe("brand-new-999");
    expect((await r.verify({ deep: true })).valid).toBe(true);

    // 2. HPK2 bytes base -> spliced bytes pack + Node writePackV2File / splicePackFile
    const dir = await mkdtemp(join(tmpdir(), "hexpack-v2-test-"));
    try {
      const basePath = join(dir, "base.hpk");
      const outPath = join(dir, "spliced.hpk");
      const bytesEntries = Array.from({ length: 120 }, (_, i) => ({
        key: `US:place:${i.toString().padStart(4, "0")}`,
        value: enc.encode(`record-${i}`),
      }));
      const memBytes = await encodePackV2(bytesEntries, {
        keyMode: "bytes",
        wholePackMaxBytes: 0,
        payloadCompression: "deflate-raw",
      });
      const fileHeader = await writePackV2File(basePath, bytesEntries, {
        keyMode: "bytes",
        wholePackMaxBytes: 0,
        payloadCompression: "deflate-raw",
      });
      expect(fileHeader.totalArchiveBytes).toBe(memBytes.byteLength);

      const spRes = await splicePackFile(basePath, outPath, {
        upserts: [{ key: "US:place:0010", value: enc.encode("updated-10") }],
        deletes: ["US:place:0020"],
      });
      expect(spRes.stats.zeroRecompress).toBe(true);
      expect(spRes.stats.reusedEntries).toBe(118);

      const fsSrc = fileSource(outPath);
      const fr = new HexPackV2Reader(fsSrc);
      try {
        expect(dec.decode((await fr.getBytes("US:place:0010")).value!)).toBe("updated-10");
        expect((await fr.getBytes("US:place:0020")).value).toBeNull();
        expect(dec.decode((await fr.getBytes("US:place:0119")).value!)).toBe("record-119");
        expect((await fr.verify({ deep: true })).valid).toBe(true);
      } finally {
        await fsSrc.close();
      }

      // CLI inspect & verify on HPK2 bytes archive
      const cli = resolve("bin/hexpack.mjs");
      const insp = execFileSync(process.execPath, [cli, "inspect", outPath], { encoding: "utf8" });
      expect(insp).toContain("HPK2 v2");
      expect(insp).toContain("HAS_FILTER");
      expect(insp).toContain("Key mode:     bytes");
      const ver = execFileSync(process.execPath, [cli, "verify", outPath, "--deep"], { encoding: "utf8" });
      expect(ver).toContain("[PASS]");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("HPK2: Serverless Quantized Vector & IVF Search", () => {
  it("achieves high Recall@10 in <=3 warm Range GETs with bitflag pre-filtering for both int8 and 256-bit binary IVF", async () => {
    const DIM = 64;
    const N = 2400;
    const CLUSTERS = 24;
    const rng = mulberry32(20261229);

    // Generate 16 realistic semantic topic centers + noisy cluster items
    const centers: Float32Array[] = [];
    for (let c = 0; c < 16; c += 1) {
      const v = new Float32Array(DIM);
      for (let d = 0; d < DIM; d += 1) v[d] = rng() * 2 - 1;
      centers.push(v);
    }

    const items = Array.from({ length: N }, (_, i) => {
      const center = centers[i % 16]!;
      const raw = new Float32Array(DIM);
      for (let d = 0; d < DIM; d += 1) raw[d] = center[d]! + (rng() * 0.5 - 0.25);
      const q = quantizeFloat32ToInt8(raw);
      const attrFlags = (i % 3 === 0 ? 1n : 0n) | (i % 5 === 0 ? 2n : 0n);
      return {
        id: BigInt(i + 1),
        vector: q,
        attrFlags,
        payload: enc.encode(`p${i}`),
      };
    });

    // 1. Int8 IVF
    const { bytes: int8Pack } = await encodeIVFPack(items, {
      dim: DIM,
      clusters: CLUSTERS,
      quantization: "int8",
    });
    const cs = countingSource(int8Pack);
    const reader = new HexPackV2Reader(cs.source, { prefetchBytes: 64 * 1024 });

    // Warm IVF header + root dir
    const warm = await searchIVF(reader, items[0]!.vector, { k: 5, nprobe: 3 });
    expect(warm.hits[0]!.id).toBe(1n);
    expect(warm.hits[0]!.score).toBeGreaterThan(0.99);

    // Measure Recall@10 & Range GETs across 10 queries
    let recallSum = 0;
    for (let qi = 0; qi < 10; qi += 1) {
      const qVec = items[qi * 73]!.vector;
      const exact = items
        .map((it) => ({ id: it.id, s: cosineInt8(qVec, it.vector) }))
        .sort((a, b) => b.s - a.s)
        .slice(0, 10);
      const exactSet = new Set(exact.map((x) => x.id));

      cs.reset();
      const res = await searchIVF(reader, qVec, { k: 10, nprobe: 3 });
      expect(res.stats.httpRequests).toBeLessThanOrEqual(3);
      let hits = 0;
      for (const h of res.hits) if (exactSet.has(h.id)) hits += 1;
      recallSum += hits / 10;
    }
    expect(recallSum / 10).toBeGreaterThanOrEqual(0.85);

    // Filtered vector search: require attrFlags bits 0 and 1 (`mask = 3n`)
    const filtered = await searchIVF(reader, items[0]!.vector, {
      k: 10,
      nprobe: 4,
      filterMask: 3n,
      filterMatch: 3n,
    });
    expect(filtered.hits.length).toBeGreaterThan(0);
    for (const h of filtered.hits) {
      expect((h.attrFlags & 3n) === 3n).toBe(true);
      expect(dec.decode(h.payload)).toMatch(/^p\d+$/);
    }

    // 2. 256-bit Binary IVF + math kernel sanity
    const hp = createBinaryHyperplanes(256, DIM, 7);
    const b0 = projectToBinary(items[0]!.vector, hp, 256);
    expect(b0.byteLength).toBe(32);
    expect(hammingDistance(b0, b0)).toBe(0);
    expect(hammingSimilarity(b0, b0)).toBe(1);
    expect(dotInt8(items[0]!.vector, items[0]!.vector)).toBeGreaterThan(10_000);

    const { bytes: binPack } = await encodeIVFPack(items, {
      dim: DIM,
      clusters: CLUSTERS,
      quantization: "binary",
      binaryBits: 256,
    });
    expect(binPack.byteLength).toBeLessThan(int8Pack.byteLength);
    const binReader = HexPackV2Reader.fromBuffer(binPack);
    const binRes = await searchIVF(binReader, items[0]!.vector, { k: 5, nprobe: 3 });
    expect(binRes.hits[0]!.id).toBe(1n);
    expect(binRes.hits[0]!.score).toBe(1);
  });
});

describe("HPK2: Security & Corruption Fuzzing", () => {
  it("never crashes or hangs on 300 deterministic byte-mutation & truncation cases across HPK2 Mode 0, 2-level uint64, 2-level bytes, and IVF1", async () => {
    const rng = mulberry32(0xbadc0de);
    const corpus: Uint8Array[] = [
      await encodePackV2(
        [
          { key: 1n, value: enc.encode("a") },
          { key: 2n, tombstone: true },
        ],
        { keyMode: "uint64", enableFilter: true },
      ),
      await encodePackV2(
        Array.from({ length: 300 }, (_, i) => ({
          key: BigInt(i * 3),
          value: i % 10 === 0 ? undefined : enc.encode(`v-${i}`),
          tombstone: i % 10 === 0,
        })),
        { keyMode: "uint64", wholePackMaxBytes: 0, rootDirBudgetBytes: 256, leafTargetEntries: 40, enableFilter: true },
      ),
      await encodePackV2(
        Array.from({ length: 300 }, (_, i) => ({
          key: `prefix:${i.toString().padStart(4, "0")}`,
          value: i % 11 === 0 ? undefined : enc.encode(`bv-${i}`),
          tombstone: i % 11 === 0,
        })),
        { keyMode: "bytes", wholePackMaxBytes: 0, rootDirBudgetBytes: 256, leafTargetEntries: 40, enableFilter: true },
      ),
      (
        await encodeIVFPack(
          Array.from({ length: 40 }, (_, i) => ({
            id: BigInt(i + 1),
            vector: Float32Array.from({ length: 16 }, (_, d) => Math.sin(i + d + 1)),
            attrFlags: BigInt(i & 7),
            payload: enc.encode(`ivf-${i}`),
          })),
          { dim: 16, clusters: 4, quantization: "int8" },
        )
      ).bytes,
    ];

    let rejectedCount = 0;
    for (let iter = 0; iter < 300; iter += 1) {
      const orig = corpus[iter % corpus.length]!;
      let mutated: Uint8Array;
      const mode = iter % 3;
      if (mode === 0) {
        // Truncate
        const cut = Math.floor(rng() * orig.byteLength);
        mutated = orig.slice(0, cut);
      } else if (mode === 1) {
        // Flip 1-3 random bytes
        mutated = orig.slice();
        const flips = 1 + Math.floor(rng() * 3);
        for (let f = 0; f < flips; f += 1) {
          const pos = Math.floor(rng() * mutated.byteLength);
          mutated[pos] = mutated[pos]! ^ (1 << Math.floor(rng() * 8));
        }
      } else {
        // Corrupt header/filter/root region specifically
        mutated = orig.slice();
        const pos = Math.floor(rng() * Math.min(mutated.byteLength, 400));
        mutated[pos] = (mutated[pos]! + 0x5a) & 0xff;
      }

      try {
        const reader = HexPackV2Reader.fromBuffer(mutated, { maxDecompressedBytes: 1024 * 1024 });
        const rep = await reader.verify({ deep: true });
        if (!rep.valid) rejectedCount += 1;
      } catch (err) {
        expect(err).toBeInstanceOf(HexPackError);
        rejectedCount += 1;
      }
    }
    expect(rejectedCount).toBeGreaterThan(250);
  }, 30_000);

  it("closes Phase 5 review regressions: shared-cache ETag stale retry, TOCTOU LRU getMany, mutation isolation, single-layer tombstone limits, IVF edge cases, and CLI HPK2 diff", async () => {
    // 1. Shared HexPackCache strict ETag consistency + automatic retryOnStale
    const shared = new HexPackCache(2 * 1024 * 1024);
    const v1 = await encodePackV2(
      Array.from({ length: 120 }, (_, i) => ({ key: BigInt(i + 1), value: enc.encode(`v1-${i}`) })),
      { keyMode: "uint64", wholePackMaxBytes: 0, enableFilter: true },
    );
    const v2 = await encodePackV2(
      Array.from({ length: 120 }, (_, i) => ({ key: BigInt(i + 1), value: enc.encode(`v2-updated-${i}`) })),
      { keyMode: "uint64", wholePackMaxBytes: 0, enableFilter: true },
    );
    let activeBuf = v1;
    let activeEtag = '"etag-v1"';
    const dynamicSrc: ByteSource = {
      async read(offset, length) {
        return {
          bytes: activeBuf.subarray(offset, Math.min(activeBuf.byteLength, offset + length)),
          totalLength: activeBuf.byteLength,
          etag: activeEtag,
          fullArchive: false,
        };
      },
    };
    const r1 = new HexPackV2Reader(dynamicSrc, { cache: shared, cacheKey: "rot.hpk", prefetchBytes: 256 });
    expect(dec.decode((await r1.get(100n)).value!)).toBe("v1-99");

    // Swap archive on R2 without clearing shared cache
    activeBuf = v2;
    activeEtag = '"etag-v2"';
    const rStrict = new HexPackV2Reader(dynamicSrc, { cache: shared, cacheKey: "rot.hpk", prefetchBytes: 256 });
    await expect(rStrict.get(100n)).rejects.toThrow(StalePackError);

    let staleSeen = 0;
    const rRetry = new HexPackV2Reader(dynamicSrc, {
      cache: shared,
      cacheKey: "rot.hpk",
      prefetchBytes: 256,
      retryOnStale: true,
      onStale: () => {
        staleSeen += 1;
      },
    });
    expect(dec.decode((await rRetry.get(100n)).value!)).toBe("v2-updated-99");
    expect(staleSeen).toBe(1);

    // 2. TOCTOU bounded-LRU getMany (must never crash when leaf 1 evicts leaf 0)
    const twoLevelU64 = await encodePackV2(
      Array.from({ length: 120 }, (_, i) => ({ key: BigInt(i * 10 + 1), value: enc.encode(`val-${i}`) })),
      { keyMode: "uint64", wholePackMaxBytes: 0, rootDirBudgetBytes: 64, leafTargetEntries: 10 },
    );
    const tinyCacheU64 = new HexPackV2Reader(bufferSource(twoLevelU64), { cacheMaxBytes: 500 });
    await tinyCacheU64.get(1n);
    const gm = await tinyCacheU64.getMany([1101n, 1n]);
    expect(dec.decode(gm.values.get(1n)!)).toBe("val-0");
    expect(dec.decode(gm.values.get(1101n)!)).toBe("val-110");

    // 3. Mutation isolation on Mode 1 deduplicated batches
    const dedup = await encodePackV2(
      [
        { key: 1n, value: enc.encode("immutable") },
        { key: 2n, value: enc.encode("immutable") },
      ],
      { keyMode: "uint64", wholePackMaxBytes: 0 },
    );
    const rDedup = HexPackV2Reader.fromBuffer(dedup);
    const batch = await rDedup.getMany([1n, 2n]);
    batch.values.get(1n)![0] = 0x58;
    expect(dec.decode(batch.values.get(2n)!)).toBe("immutable");

    // 4. Single-layer tombstone + finite limit (must not return [] when tombstones precede live keys)
    const singleTomb = await encodePackV2(
      [
        { key: "CA:a", tombstone: true },
        { key: "CA:b", tombstone: true },
        { key: "CA:c", value: enc.encode("live-c") },
        { key: "CA:d", value: enc.encode("live-d") },
      ],
      { keyMode: "bytes", wholePackMaxBytes: 0 },
    );
    const scanRes = await openLayeredPack([singleTomb]).scanPrefix("CA:", { limit: 2 });
    expect(scanRes.entries.map((e) => e.keyString)).toEqual(["CA:c", "CA:d"]);
    expect(await openLayeredPack([singleTomb]).hasBytes("CA:c")).toBe(true);
    expect(await openLayeredPack([singleTomb]).hasBytes("CA:a")).toBe(false);

    // 5. splicePack preserves tombstones when requested + invalid precompressed rejected
    await expect(
      encodePackV2([{ key: 1n, value: new Uint8Array(0), precompressed: true }], {
        keyMode: "uint64",
        payloadCompression: "gzip",
      }),
    ).rejects.toThrow(HexPackError);
    const splicedKeep = await splicePack({
      base: singleTomb,
      upserts: [{ key: "CA:e", value: enc.encode("live-e") }],
      preserveTombstones: true,
    });
    const rKeep = HexPackV2Reader.fromBuffer(splicedKeep.bytes);
    expect((await rKeep.getBytes("CA:a")).tombstone).toBe(true);
    expect(dec.decode((await rKeep.getBytes("CA:e")).value!)).toBe("live-e");

    // 6. IVF edge cases: n=0, empty clusters compacted, k<0 throws, NaN throws, zero vector -> all 0 bits
    const emptyIvf = await encodeIVFPack([], { dim: 8, clusters: 4 });
    expect(emptyIvf.ivfHeader.clusters).toBe(0);
    const emptySearch = await searchIVF(HexPackV2Reader.fromBuffer(emptyIvf.bytes), new Float32Array(8), { k: 5 });
    expect(emptySearch.hits).toEqual([]);
    expect(emptySearch.clustersProbed).toBe(0);

    await expect(
      searchIVF(HexPackV2Reader.fromBuffer(emptyIvf.bytes), new Float32Array(8), { k: -1 }),
    ).rejects.toThrow(HexPackError);
    expect(() => quantizeFloat32ToInt8([Number.NaN, 1, 0, 0])).toThrow(HexPackError);
    const hp = new Int8Array(8 * 4).fill(1);
    expect(Array.from(projectToBinary(new Int8Array(4), hp, 8))).toEqual([0]);
    expect(() => decodeIVFHeaderBlob(new Uint8Array(19))).toThrow(InvalidPackError);

    // 7. CLI `hexpack diff` works on HPK2 bytes archives
    const dir = await mkdtemp(join(tmpdir(), "hpk2-diff-"));
    try {
      const pA = join(dir, "a.hpk");
      const pB = join(dir, "b.hpk");
      await writePackV2File(pA, [{ key: "k1", value: enc.encode("one") }], { keyMode: "bytes", wholePackMaxBytes: 0 });
      await writePackV2File(
        pB,
        [
          { key: "k1", value: enc.encode("one-changed") },
          { key: "k2", value: enc.encode("two") },
        ],
        { keyMode: "bytes", wholePackMaxBytes: 0 },
      );
      const cli = resolve("bin/hexpack.mjs");
      const stdout = execFileSync(process.execPath, [cli, "diff", "--content", "--json", pA, pB], { encoding: "utf8" });
      const diffJson = JSON.parse(stdout) as { identical: boolean; keys: { added: number; modified: number } };
      expect(diffJson.keys.added).toBe(1);
      expect(diffJson.keys.modified).toBe(1);
      expect(diffJson.identical).toBe(false);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
