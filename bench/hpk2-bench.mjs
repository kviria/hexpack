/**
 * Reproducible HPK2 benchmark suite measuring all 5 new HPK2 primitives:
 *   1. Binary Fuse8 filter (100,000 keys: build ms, bits/key, FP/FN rates, lookup throughput)
 *   2. Prefix-compressed HPK2 bytes/string archive (50,000 keys: compression, 0-GET miss reject, scanPrefix)
 *   3. Layered Base + Delta overlay (20,000 HPK1 base + 500 HPK2 delta: filter skip rate & latency)
 *   4. Zero-recompress splicePack() vs full re-encode (10,000 gzipped blobs, 2% dirty)
 *   5. Serverless IVF vector search (20,000 x 128-d int8 & 256-bit binary, K=64, nprobe=3)
 */
import {
  bufferSource,
  cosineInt8,
  encodeIVFPack,
  encodePack,
  encodePackV2,
  HexPackV2Reader,
  KeyFilter,
  openLayeredPack,
  quantizeFloat32ToInt8,
  searchIVF,
  splicePack,
} from "../dist/esm/index.js";

const enc = new TextEncoder();

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function countingSource(buf) {
  const base = bufferSource(buf);
  let reads = 0;
  let bytes = 0;
  return {
    get reads() { return reads; },
    get bytes() { return bytes; },
    reset() { reads = 0; bytes = 0; },
    source: {
      async read(offset, length, opts) {
        reads += 1;
        const r = await base.read(offset, length, opts);
        bytes += r.bytes.byteLength;
        return r;
      },
      size: () => Promise.resolve(buf.byteLength),
    },
  };
}

async function main() {
  console.log("=== @kviria/hexpack HPK2 Reproducible Benchmark Suite ===\n");

  // 1. Binary Fuse8 on 100,000 keys
  {
    const N = 100_000;
    const keys = Array.from({ length: N }, (_, i) => 0x892830828000000n + BigInt(i * 13));
    const t0 = performance.now();
    const filter = KeyFilter.buildFromU64(keys);
    const buildMs = performance.now() - t0;
    const wire = filter.encode();
    const decoded = KeyFilter.decode(wire);
    const t1 = performance.now();
    let fn = 0;
    for (let i = 0; i < N; i += 1) if (!decoded.mightContainU64(keys[i])) fn += 1;
    let fp = 0;
    for (let i = 0; i < N; i += 1) {
      if (decoded.mightContainU64(0x992830828000000n + BigInt(i * 13 + 1))) fp += 1;
    }
    const queryMs = performance.now() - t1;
    console.log("1. Binary Fuse8 (100,000 u64 keys):", {
      buildMs: Number(buildMs.toFixed(1)),
      wireKiB: Number((wire.byteLength / 1024).toFixed(1)),
      bitsPerKey: Number(((wire.byteLength * 8) / N).toFixed(2)),
      falseNegatives: fn,
      falsePositivePct: Number(((fp / N) * 100).toFixed(3)),
      lookupsPerSec: Math.round((N * 2) / (queryMs / 1000)),
    });
  }

  // 2. Prefix-compressed HPK2 bytes archive (50,000 string keys)
  {
    const states = ["CA", "NY", "TX", "FL", "IL", "WA", "MA", "CO", "PA", "GA"];
    const entries = [];
    for (let i = 0; i < 50_000; i += 1) {
      const st = states[i % states.length];
      const stem = i % 100 < 5 ? "starbucks_coffee" : `local_bistro_${(i % 400).toString().padStart(3, "0")}`;
      entries.push({
        key: `${st}:${stem}:${i.toString().padStart(6, "0")}`,
        value: enc.encode(`{"id":${i},"st":"${st}"}`),
      });
    }
    const t0 = performance.now();
    const archive = await encodePackV2(entries, {
      keyMode: "bytes",
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 16 * 1024,
      leafTargetEntries: 1024,
      enableFilter: true,
    });
    const encodeMs = performance.now() - t0;
    const cs = countingSource(archive);
    const reader = new HexPackV2Reader(cs.source);
    const hdr = await reader.getHeader();
    // Warm open
    await reader.getBytes("CA:starbucks_coffee:000000");

    cs.reset();
    let filterRejected = 0;
    for (let i = 0; i < 1000; i += 1) {
      const m = await reader.getBytes(`ZZ:absent_${i}`);
      if (m.filterRejected) filterRejected += 1;
    }
    const missReads = cs.reads;

    cs.reset();
    const tScan = performance.now();
    const scan = await reader.scanPrefix("CA:starbucks_coffee:", { limit: 20 });
    const scanMs = performance.now() - tScan;
    console.log("2. HPK2 Bytes/String Archive (50,000 keys):", {
      encodeMs: Number(encodeMs.toFixed(1)),
      archiveKiB: Number((archive.byteLength / 1024).toFixed(1)),
      rootDirKiB: Number((hdr.rootDirLength / 1024).toFixed(1)),
      filterKiB: Number((hdr.filterLength / 1024).toFixed(1)),
      missFilterRejectRatePct: Number(((filterRejected / 1000) * 100).toFixed(2)),
      missReadsOutOf1000: missReads,
      scanPrefix20Hits: scan.entries.length,
      scanPrefixRangeReads: cs.reads,
      scanPrefixMs: Number(scanMs.toFixed(2)),
    });
  }

  // 3. Layered HPK2 Delta over HPK1 Base (20,000 base + 500 delta)
  {
    const baseEntries = Array.from({ length: 20_000 }, (_, i) => ({
      key: BigInt(i + 1),
      value: enc.encode(`base-tile-${i}`),
    }));
    const baseV1 = await encodePack(baseEntries, { wholePackMaxBytes: 0, payloadCompression: "gzip" });
    const deltaV2 = await encodePackV2(
      Array.from({ length: 500 }, (_, i) => ({
        key: BigInt((i + 1) * 40),
        value: i % 5 === 0 ? undefined : enc.encode(`delta-tile-${i}`),
        tombstone: i % 5 === 0,
      })),
      { keyMode: "uint64", wholePackMaxBytes: 0, enableFilter: true },
    );
    const dCs = countingSource(deltaV2);
    const bCs = countingSource(baseV1);
    const layered = openLayeredPack([dCs.source, bCs.source]);
    await layered.get(40n); // warm

    dCs.reset();
    bCs.reset();
    let deltaFilterSkips = 0;
    for (let i = 1; i <= 200; i += 1) {
      const k = BigInt(i * 40 + 7); // untouched base key
      const r = await layered.get(k);
      deltaFilterSkips += r.stats.filterRejections;
    }
    console.log("3. Layered Overlay (500 HPK2 delta over 20,000 HPK1 base, 200 base lookups):", {
      deltaKiB: Number((deltaV2.byteLength / 1024).toFixed(1)),
      deltaFilterSkipsOutOf200: deltaFilterSkips,
      deltaReadsOutOf200: dCs.reads,
    });
  }

  // 4. Zero-Recompress splicePack() vs Full Re-Encode (10,000 gzipped 512B blobs, 2% dirty)
  {
    const N = 10_000;
    const baseEntries = Array.from({ length: N }, (_, i) => ({
      key: BigInt(i + 1),
      value: enc.encode(`tile-${i}:` + "abcdefghij0123456789".repeat(25)),
    }));
    const tFull0 = performance.now();
    const baseV1 = await encodePack(baseEntries, { wholePackMaxBytes: 0, payloadCompression: "gzip" });
    const fullEncodeMs = performance.now() - tFull0;

    const upserts = Array.from({ length: 200 }, (_, i) => ({
      key: BigInt((i + 1) * 50),
      value: enc.encode(`updated-tile-${i}:` + "zyxwvutsrq9876543210".repeat(25)),
    }));
    const tSp0 = performance.now();
    const spliced = await splicePack({ base: baseV1, upserts, targetFormat: "hpk2" });
    const spliceMs = performance.now() - tSp0;
    console.log("4. Zero-Recompress splicePack (10,000 gzipped blobs, 2% dirty):", {
      fullEncodeMs: Number(fullEncodeMs.toFixed(1)),
      spliceMs: Number(spliceMs.toFixed(1)),
      speedupX: Number((fullEncodeMs / Math.max(0.1, spliceMs)).toFixed(2)),
      reusedEntries: spliced.stats.reusedEntries,
      zeroRecompress: spliced.stats.zeroRecompress,
    });
  }

  // 5. Serverless IVF Vector Search (20,000 x 128-d, K=64, nprobe=3)
  {
    const N = 20_000;
    const DIM = 128;
    const K = 64;
    const rng = mulberry32(42);
    const topics = Array.from({ length: 32 }, () => {
      const v = new Float32Array(DIM);
      for (let d = 0; d < DIM; d += 1) v[d] = rng() * 2 - 1;
      return v;
    });
    const items = Array.from({ length: N }, (_, i) => {
      const c = topics[i % topics.length];
      const v = new Float32Array(DIM);
      for (let d = 0; d < DIM; d += 1) v[d] = c[d] + (rng() * 0.6 - 0.3);
      return { id: BigInt(i + 1), vector: quantizeFloat32ToInt8(v), attrFlags: BigInt(i & 0xff) };
    });

    const tBuild = performance.now();
    const { bytes: ivfPack } = await encodeIVFPack(items, { dim: DIM, clusters: K, quantization: "int8" });
    const buildMs = performance.now() - tBuild;

    const cs = countingSource(ivfPack);
    const reader = new HexPackV2Reader(cs.source, { prefetchBytes: 64 * 1024 });
    await searchIVF(reader, items[0].vector, { k: 10, nprobe: 3 }); // warm

    let recallSum = 0;
    let totalRangeGets = 0;
    let totalIvfMs = 0;
    const Q = 15;
    for (let qi = 0; qi < Q; qi += 1) {
      const qv = items[qi * 503].vector;
      const exactTop10 = new Set(
        items
          .map((it) => ({ id: it.id, s: cosineInt8(qv, it.vector) }))
          .sort((a, b) => b.s - a.s)
          .slice(0, 10)
          .map((x) => x.id),
      );
      cs.reset();
      const tQ = performance.now();
      const res = await searchIVF(reader, qv, { k: 10, nprobe: 3 });
      totalIvfMs += performance.now() - tQ;
      totalRangeGets += cs.reads;
      let hit = 0;
      for (const h of res.hits) if (exactTop10.has(h.id)) hit += 1;
      recallSum += hit / 10;
    }
    const avgSearchMs = totalIvfMs / Q;
    console.log("5. Serverless IVF Vector Search (20,000 x 128-d int8, K=64, nprobe=3):", {
      buildMs: Number(buildMs.toFixed(0)),
      archiveMiB: Number((ivfPack.byteLength / 1048576).toFixed(2)),
      avgWarmRangeGets: Number((totalRangeGets / Q).toFixed(2)),
      recallAt10Pct: Number(((recallSum / Q) * 100).toFixed(1)),
      avgQueryMs: Number(avgSearchMs.toFixed(2)),
    });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
