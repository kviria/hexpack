import { cpus, platform, arch } from "node:os";
import {
  bufferSource,
  compressBytes,
  encodePack,
  HexPackReader,
  latLngToMorton,
  planRanges,
} from "../dist/esm/index.js";

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

function makePayload(seed, sizeBytes) {
  const buf = new Uint8Array(sizeBytes);
  let s = (seed + 1) * 2654435761;
  for (let i = 0; i < sizeBytes; i += 1) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    buf[i] = s >>> 24;
  }
  return buf;
}

/**
 * Counting range source that simulates HTTP 206 partial content reads (never returns fullArchive=true
 * unless the requested prefix covers the entire archive).
 */
function simulatedRangeSource(bytes) {
  const base = bufferSource(bytes, { etag: '"bench-v1"' });
  return {
    async read(offset, length, opts) {
      const res = await base.read(offset, length, opts);
      return {
        ...res,
        fullArchive: offset === 0 && offset + length >= bytes.byteLength,
      };
    },
    size: base.size,
  };
}

function buildSpatialGrid(gridSide, payloadBytes) {
  const cells = [];
  for (let y = 0; y < gridSide; y += 1) {
    for (let x = 0; x < gridSide; x += 1) {
      const idx = y * gridSide + x;
      // Pseudo-scattered uint64 key (simulates real hierarchical spatial IDs like H3)
      const hash = BigInt((((idx * 2654435761) >>> 0) ^ (y * 2246822519)) >>> 0);
      const key = 0x892830000000000n | (hash << 12n) | BigInt(idx & 0xfff);
      const lat = 37.7 + y * 0.0015;
      const lng = -122.5 + x * 0.0015;
      cells.push({
        x,
        y,
        key,
        coord: [lat, lng],
        value: makePayload(idx, payloadBytes),
      });
    }
  }
  return cells;
}

async function benchLocality() {
  const side = 64; // 4,096 spatial cells
  const payloadBytes = 1024; // ~4 MiB raw Mode 1 archive
  const cells = buildSpatialGrid(side, payloadBytes);
  const gridMap = new Map(cells.map((c) => [`${c.x},${c.y}`, c]));

  // Build 150 5x5 neighborhood queries (25 adjacent cells each).
  const queries = [];
  for (let q = 0; q < 150; q += 1) {
    const cx = 3 + ((q * 13) % (side - 6));
    const cy = 3 + ((q * 29) % (side - 6));
    const keys = [];
    for (let dy = -2; dy <= 2; dy += 1) {
      for (let dx = -2; dx <= 2; dx += 1) {
        keys.push(gridMap.get(`${cx + dx},${cy + dy}`).key);
      }
    }
    queries.push(keys);
  }

  // 1. Hilbert-clustered (native encodePack with coords)
  const hilbertArchive = await encodePack(
    cells.map((c) => ({ key: c.key, value: c.value, coord: c.coord })),
    { wholePackMaxBytes: 0, internalCompression: "gzip", payloadCompression: "none" },
  );

  // 2. Morton (Z-order) physical layout benchmark (compute spans sorted by Morton index)
  const mortonOrdered = [...cells].sort(
    (a, b) =>
      latLngToMorton(a.coord[0], a.coord[1], 16) - latLngToMorton(b.coord[0], b.coord[1], 16),
  );
  const mortonOffsets = new Map();
  let mOff = 0;
  for (const c of mortonOrdered) {
    mortonOffsets.set(c.key, { offset: mOff, length: c.value.byteLength });
    mOff += c.value.byteLength;
  }

  // 3. Key-order (unclustered scattered uint64 keys)
  const keyOrderArchive = await encodePack(
    cells.map((c) => ({ key: c.key, value: c.value })),
    { wholePackMaxBytes: 0, internalCompression: "gzip", payloadCompression: "none" },
  );

  const measureReader = async (archiveBytes) => {
    const reader = HexPackReader.fromSource(simulatedRangeSource(archiveBytes), {
      prefetchBytes: 64 * 1024,
    });
    await reader.getHeader(); // warm directory (isolate/edge cache)

    const gets = [];
    const fetched = [];
    const amp = [];
    const times = [];
    for (const qKeys of queries) {
      const res = await reader.getMany(qKeys, { maxGapBytes: 16 * 1024, maxRequests: 4 });
      gets.push(res.stats.httpRequests);
      fetched.push(res.stats.bytesFetched);
      amp.push(res.stats.readAmplification);
      times.push(res.stats.durationMs);
    }
    gets.sort((a, b) => a - b);
    fetched.sort((a, b) => a - b);
    amp.sort((a, b) => a - b);
    times.sort((a, b) => a - b);
    return {
      archiveKiB: (archiveBytes.byteLength / 1024).toFixed(1),
      getsP50: percentile(gets, 50),
      getsP95: percentile(gets, 95),
      fetchedKiBP50: (percentile(fetched, 50) / 1024).toFixed(1),
      ampP50: percentile(amp, 50).toFixed(2),
      ampP95: percentile(amp, 95).toFixed(2),
      msP50: percentile(times, 50).toFixed(2),
    };
  };

  const measureMorton = () => {
    const gets = [];
    const fetched = [];
    const amp = [];
    for (const qKeys of queries) {
      const spans = qKeys.map((k) => mortonOffsets.get(k));
      const useful = spans.reduce((acc, s) => acc + s.length, 0);
      const planned = planRanges(spans, { maxGapBytes: 16 * 1024, maxRequests: 4 });
      const totalFetched = planned.reduce((acc, s) => acc + s.length, 0);
      gets.push(planned.length);
      fetched.push(totalFetched);
      amp.push(totalFetched / useful);
    }
    gets.sort((a, b) => a - b);
    fetched.sort((a, b) => a - b);
    amp.sort((a, b) => a - b);
    return {
      getsP50: percentile(gets, 50),
      getsP95: percentile(gets, 95),
      fetchedKiBP50: (percentile(fetched, 50) / 1024).toFixed(1),
      ampP50: percentile(amp, 50).toFixed(2),
      ampP95: percentile(amp, 95).toFixed(2),
    };
  };

  const hilbertRes = await measureReader(hilbertArchive);
  const mortonRes = measureMorton();
  const keyOrderRes = await measureReader(keyOrderArchive);

  console.log("=== Locality Benchmark (4,096 cells x 1 KiB, 150 x 25-cell 5x5 neighborhood queries) ===");
  console.log(
    `Hilbert 2D (clustered):  p50=${hilbertRes.getsP50} GETs (p95=${hilbertRes.getsP95}) | p50 fetched=${hilbertRes.fetchedKiBP50} KiB | readAmp p50=${hilbertRes.ampP50}x (p95=${hilbertRes.ampP95}x) | warm lookup p50=${hilbertRes.msP50} ms`,
  );
  console.log(
    `Morton (Z-order):        p50=${mortonRes.getsP50} GETs (p95=${mortonRes.getsP95}) | p50 fetched=${mortonRes.fetchedKiBP50} KiB | readAmp p50=${mortonRes.ampP50}x (p95=${mortonRes.ampP95}x)`,
  );
  console.log(
    `Unclustered (key order): p50=${keyOrderRes.getsP50} GETs (p95=${keyOrderRes.getsP95}) | p50 fetched=${keyOrderRes.fetchedKiBP50} KiB | readAmp p50=${keyOrderRes.ampP50}x (p95=${keyOrderRes.ampP95}x) | warm lookup p50=${keyOrderRes.msP50} ms`,
  );
}

async function benchScaling() {
  const enc = new TextEncoder();

  // 1. Mode 0 (200 entries, compressible JSON-like cells -> <= 128 KiB -> 1 cold GET)
  const mode0Entries = Array.from({ length: 200 }, (_, i) => ({
    key: 0x892830828000000n + BigInt(i * 17),
    value: enc.encode(JSON.stringify({ id: i, kind: "cafe", score: (i % 100) / 100, open: true })),
  }));
  const t0 = performance.now();
  const mode0Bytes = await encodePack(mode0Entries, { keyKind: "h3" });
  const mode0EncodeMs = performance.now() - t0;

  const mode0Times = [];
  let mode0ColdGets = 0;
  for (let i = 0; i < 40; i += 1) {
    const r = HexPackReader.fromSource(simulatedRangeSource(mode0Bytes));
    const res = await r.getMany(mode0Entries.slice(0, 19).map((e) => e.key));
    mode0ColdGets = res.stats.httpRequests;
    mode0Times.push(res.stats.durationMs);
  }
  mode0Times.sort((a, b) => a - b);

  // 2. Mode 1 2-level archive (25,000 entries, rootDirBudgetBytes = 16 KiB)
  const bigCount = 25000;
  const bigEntries = Array.from({ length: bigCount }, (_, i) => ({
    key: 0x892830000000000n + BigInt(i * 31 + 3),
    value: enc.encode(`cell-${i}-payload-${(i % 25).toString(36).repeat(12)}`),
    coord: [37.0 + (i % 160) * 0.005, -122.5 + Math.floor(i / 160) * 0.005],
  }));

  const t1 = performance.now();
  const bigBytes = await encodePack(bigEntries, {
    wholePackMaxBytes: 0,
    rootDirBudgetBytes: 16 * 1024,
    leafTargetEntries: 1024,
    internalCompression: "gzip",
    payloadCompression: "none",
    keyKind: "h3",
  });
  const bigEncodeMs = performance.now() - t1;

  const coldReader = HexPackReader.fromSource(simulatedRangeSource(bigBytes), {
    prefetchBytes: 32 * 1024,
  });
  const header = await coldReader.getHeader();
  const coldSingle = await coldReader.get(bigEntries[20000].key);

  const warmTimes = [];
  for (let i = 0; i < 200; i += 1) {
    const res = await coldReader.get(bigEntries[(i * 97) % bigCount].key);
    warmTimes.push(res.stats.durationMs);
  }
  warmTimes.sort((a, b) => a - b);

  // 3. Precompressed passthrough vs per-entry gzip compression (5,000 entries)
  const preCount = 5000;
  const rawEntries = Array.from({ length: preCount }, (_, i) => ({
    key: 0x862830000000000n + BigInt(i * 41 + 1),
    value: enc.encode(
      JSON.stringify({ id: i, cell: i.toString(16), score: (i % 100) / 100, tags: ["a", "b", "c"] }),
    ),
    coord: [37.0 + (i % 80) * 0.01, -122.5 + Math.floor(i / 80) * 0.01],
  }));
  const preEntries = await Promise.all(
    rawEntries.map(async (e) => ({
      key: e.key,
      coord: e.coord,
      value: await compressBytes(e.value, "gzip"),
      precompressed: true,
    })),
  );

  const tRaw = performance.now();
  await encodePack(rawEntries, { wholePackMaxBytes: 0, payloadCompression: "gzip" });
  const rawGzipMs = performance.now() - tRaw;

  const tPre = performance.now();
  const preBytes = await encodePack(preEntries, { wholePackMaxBytes: 0, payloadCompression: "gzip" });
  const preGzipMs = performance.now() - tPre;

  console.log("\n=== Mode Scaling & Throughput ===");
  console.log(
    `Mode 0 (200 entries):          size=${(mode0Bytes.byteLength / 1024).toFixed(2)} KiB | encode=${mode0EncodeMs.toFixed(1)} ms | cold 19-cell=${mode0ColdGets} GET, p50=${percentile(mode0Times, 50).toFixed(2)} ms (p95=${percentile(mode0Times, 95).toFixed(2)} ms)`,
  );
  console.log(
    `Mode 1 2-level (25k entries):  size=${(bigBytes.byteLength / 1024).toFixed(1)} KiB | rootDir=${(header.rootDirLength / 1024).toFixed(2)} KiB | leafDirs=${(header.leafDirsLength / 1024).toFixed(1)} KiB | encode=${bigEncodeMs.toFixed(1)} ms | cold lookup=${1 + coldSingle.stats.httpRequests} GETs total | warm lookup p50=${percentile(warmTimes, 50).toFixed(3)} ms (p95=${percentile(warmTimes, 95).toFixed(3)} ms)`,
  );
  console.log(
    `Precompressed gzip (5k cells): size=${(preBytes.byteLength / 1024).toFixed(1)} KiB | raw encode=${rawGzipMs.toFixed(1)} ms | precompressed=${preGzipMs.toFixed(1)} ms (${(rawGzipMs / Math.max(0.1, preGzipMs)).toFixed(1)}x faster)`,
  );
}

console.log(
  `@kviria/hexpack benchmark — Node ${process.version} (${platform()} ${arch()}, ${cpus()[0]?.model ?? "unknown CPU"})`,
);
await benchLocality();
await benchScaling();
