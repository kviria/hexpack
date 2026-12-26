import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { arch, cpus, platform, tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import {
  compressBytes,
  encodePack,
  HexPackCache,
  HexPackReader,
  latLngToMorton,
  planRanges,
} from "../dist/esm/index.js";
import { fileSource, writePackFile } from "../dist/esm/node.js";
import {
  assertBytesEqual,
  buildSyntheticGrid,
  controlledRangeSource,
  cpuUsageDeltaMs,
  createPrng,
  DEFAULT_SEED,
  makePayload,
  makeStructuredPayload,
  meteredLocalBufferSource,
  summarizeSamples,
} from "./lib.mjs";

function parseArgs(argv) {
  const opts = {
    seed: DEFAULT_SEED,
    json: false,
    quick: false,
    outPath: null,
  };
  for (const arg of argv) {
    if (arg === "--json") opts.json = true;
    else if (arg === "--quick") opts.quick = true;
    else if (arg.startsWith("--seed=")) {
      const n = Number(arg.slice("--seed=".length));
      if (!Number.isInteger(n) || n < 0) throw new Error(`Invalid --seed value: ${arg}`);
      opts.seed = n >>> 0;
    } else if (arg.startsWith("--out=")) {
      opts.outPath = path.resolve(arg.slice("--out=".length));
    } else {
      throw new Error(`Unknown benchmark option: ${arg}`);
    }
  }
  return opts;
}

function digestEntries(pairs) {
  const h = createHash("sha256");
  for (const { key, value } of pairs) {
    h.update(key.toString(16));
    h.update(":");
    if (value === null) {
      h.update("null");
    } else {
      h.update(value);
    }
    h.update("\n");
  }
  return h.digest("hex");
}

function directoryDiskBytes(dirPath) {
  let total = 0;
  try {
    for (const name of readdirSync(dirPath)) {
      try {
        const st = statSync(path.join(dirPath, name));
        if (st.isFile()) total += st.size;
      } catch {
        // Transient spool file may be unlinked mid-sample.
      }
    }
  } catch {
    return 0;
  }
  return total;
}

/**
 * Workload 1: Random and nearby keys across uniform/skewed payload sizes,
 * 1-level vs 2-level directories, Hilbert/Morton/key-order layouts,
 * 3 byte-source models, and 4 cache regimes.
 */
async function benchRandomAndNearby(seed, quick) {
  const layoutSide = quick ? 24 : 48;
  const layoutQueryCount = quick ? 30 : 120;
  const layoutCells = buildSyntheticGrid(layoutSide, {
    sizeMode: "uniform",
    uniformBytes: 1024,
    seed,
  });
  const layoutByXY = new Map(layoutCells.map((c) => [`${c.x},${c.y}`, c]));
  const layoutExpected = new Map(layoutCells.map((c) => [c.key, c.value]));

  const layoutQueries = [];
  for (let q = 0; q < layoutQueryCount; q += 1) {
    const cx = 2 + ((q * 11) % (layoutSide - 4));
    const cy = 2 + ((q * 19) % (layoutSide - 4));
    const keys = [];
    for (let dy = -2; dy <= 2; dy += 1) {
      for (let dx = -2; dx <= 2; dx += 1) {
        keys.push(layoutByXY.get(`${cx + dx},${cy + dy}`).key);
      }
    }
    layoutQueries.push(keys);
  }

  const hilbertBytes = await encodePack(
    layoutCells.map((c) => ({ key: c.key, value: c.value, coord: c.coord })),
    { wholePackMaxBytes: 0, internalCompression: "gzip", payloadCompression: "none" },
  );
  const keyOrderBytes = await encodePack(
    layoutCells.map((c) => ({ key: c.key, value: c.value })),
    { wholePackMaxBytes: 0, internalCompression: "gzip", payloadCompression: "none" },
  );

  // Morton reference offsets for planner-only layout comparison under identical payloads.
  const mortonOrdered = [...layoutCells].sort(
    (a, b) =>
      latLngToMorton(a.coord[0], a.coord[1], 16) - latLngToMorton(b.coord[0], b.coord[1], 16),
  );
  const mortonOffsets = new Map();
  let mOff = 0;
  for (const c of mortonOrdered) {
    mortonOffsets.set(c.key, { offset: mOff, length: c.value.byteLength });
    mOff += c.value.byteLength;
  }

  const measureLayoutArchive = async (name, archiveBytes) => {
    const ctl = controlledRangeSource(archiveBytes, { etag: `"${name}-v1"` });
    const reader = HexPackReader.fromSource(ctl.source, { prefetchBytes: 64 * 1024 });
    await reader.getHeader();
    ctl.reset();

    const gets = [];
    const fetched = [];
    const useful = [];
    const amp = [];
    const times = [];
    for (const qKeys of layoutQueries) {
      const t0 = performance.now();
      const res = await reader.getMany(qKeys, { maxGapBytes: 16 * 1024, maxRequests: 4 });
      times.push(performance.now() - t0);
      for (const k of qKeys) {
        assertBytesEqual(res.values.get(k), layoutExpected.get(k), `${name}:${k.toString(16)}`);
      }
      gets.push(res.stats.httpRequests);
      fetched.push(res.stats.bytesFetched);
      useful.push(res.stats.usefulBytes);
      amp.push(res.stats.readAmplification);
    }
    const totalFetched = fetched.reduce((a, b) => a + b, 0);
    const totalUseful = useful.reduce((a, b) => a + b, 0);
    return {
      layout: name,
      archiveBytes: archiveBytes.byteLength,
      queries: layoutQueries.length,
      totalRequests: ctl.stats.reads,
      totalFetchedBytes: totalFetched,
      totalUsefulBytes: totalUseful,
      aggregateReadAmp: Number((totalFetched / Math.max(1, totalUseful)).toFixed(4)),
      gets: summarizeSamples(gets, 2),
      readAmp: summarizeSamples(amp, 3),
      latencyMs: summarizeSamples(times, 3),
    };
  };

  const mortonGets = [];
  const mortonFetched = [];
  const mortonUseful = [];
  const mortonAmp = [];
  for (const qKeys of layoutQueries) {
    const spans = qKeys.map((k) => mortonOffsets.get(k));
    const u = spans.reduce((acc, s) => acc + s.length, 0);
    const planned = planRanges(spans, { maxGapBytes: 16 * 1024, maxRequests: 4 });
    const f = planned.reduce((acc, s) => acc + s.length, 0);
    mortonGets.push(planned.length);
    mortonFetched.push(f);
    mortonUseful.push(u);
    mortonAmp.push(f / Math.max(1, u));
  }
  const mortonTotalFetched = mortonFetched.reduce((a, b) => a + b, 0);
  const mortonTotalUseful = mortonUseful.reduce((a, b) => a + b, 0);

  const layoutComparison = [
    await measureLayoutArchive("hilbert_2d", hilbertBytes),
    {
      layout: "morton_zorder_planner",
      archiveBytes: null,
      queries: layoutQueries.length,
      totalRequests: mortonGets.reduce((a, b) => a + b, 0),
      totalFetchedBytes: mortonTotalFetched,
      totalUsefulBytes: mortonTotalUseful,
      aggregateReadAmp: Number((mortonTotalFetched / Math.max(1, mortonTotalUseful)).toFixed(4)),
      gets: summarizeSamples(mortonGets, 2),
      readAmp: summarizeSamples(mortonAmp, 3),
      latencyMs: null,
    },
    await measureLayoutArchive("key_order", keyOrderBytes),
  ];

  // Matrix: uniform vs skewed x 1-level vs 2-level directory x cache regimes x source models.
  const matrixConfigs = [
    { name: "uniform_1level", side: quick ? 16 : 32, sizeMode: "uniform", twoLevel: false },
    { name: "skewed_1level", side: quick ? 16 : 32, sizeMode: "skewed", twoLevel: false },
    { name: "uniform_2level", side: quick ? 20 : 36, sizeMode: "uniform", twoLevel: true },
    { name: "skewed_2level", side: quick ? 20 : 36, sizeMode: "skewed", twoLevel: true },
  ];

  const matrixResults = [];
  const sampleQueries = quick ? 12 : 40;
  const coldSamples = quick ? 6 : 16;
  const netSamples = quick ? 6 : 16;

  for (let cfgIdx = 0; cfgIdx < matrixConfigs.length; cfgIdx += 1) {
    const cfg = matrixConfigs[cfgIdx];
    const rand = createPrng(seed + 1000 + cfgIdx * 97);
    const cells = buildSyntheticGrid(cfg.side, {
      sizeMode: cfg.sizeMode,
      uniformBytes: 512,
      seed: seed + 2000 + cfgIdx * 131,
    });
    const byXY = new Map(cells.map((c) => [`${c.x},${c.y}`, c]));
    const expected = new Map(cells.map((c) => [c.key, c.value]));

    const archiveBytes = await encodePack(
      cells.map((c) => ({ key: c.key, value: c.value, coord: c.coord })),
      {
        wholePackMaxBytes: 0,
        internalCompression: "gzip",
        payloadCompression: "none",
        rootDirBudgetBytes: cfg.twoLevel ? 2048 : 128 * 1024,
        leafTargetEntries: cfg.twoLevel ? 64 : 2048,
      },
    );

    const inspectReader = HexPackReader.fromBytes(archiveBytes);
    const header = await inspectReader.getHeader();
    if (cfg.twoLevel && !header.hasLeafDirs) {
      throw new Error(`Expected 2-level directory for ${cfg.name}, got 1-level`);
    }
    if (!cfg.twoLevel && header.hasLeafDirs) {
      throw new Error(`Expected 1-level directory for ${cfg.name}, got 2-level`);
    }

    // Build deterministic random single-key and 3x3 nearby-key workloads.
    const randomKeys = [];
    for (let i = 0; i < sampleQueries; i += 1) {
      randomKeys.push(cells[Math.floor(rand() * cells.length)].key);
    }
    const nearbyKeyGroups = [];
    for (let i = 0; i < sampleQueries; i += 1) {
      const cx = 1 + Math.floor(rand() * (cfg.side - 2));
      const cy = 1 + Math.floor(rand() * (cfg.side - 2));
      const keys = [];
      for (let dy = -1; dy <= 1; dy += 1) {
        for (let dx = -1; dx <= 1; dx += 1) {
          keys.push(byXY.get(`${cx + dx},${cy + dy}`).key);
        }
      }
      nearbyKeyGroups.push(keys);
    }

    // Locate keys physically inside the first 64 KiB prefix for the prefix-hit regime.
    const prefixBudget = 64 * 1024;
    const prefixCoveredKeys = [];
    for (const c of cells) {
      const { location } = await inspectReader.locate(c.key);
      if (
        location &&
        location.offset !== null &&
        header.dataOffset + location.offset + location.length <= prefixBudget
      ) {
        prefixCoveredKeys.push(c.key);
      }
      if (prefixCoveredKeys.length >= sampleQueries) break;
    }

    // 1. Cold open (fresh reader + empty cache, controlled range source)
    const coldRange = controlledRangeSource(archiveBytes, { etag: `"${cfg.name}-cold"` });
    const coldTimes = [];
    let coldUseful = 0;
    for (let i = 0; i < coldSamples; i += 1) {
      const k = randomKeys[i % randomKeys.length];
      const r = HexPackReader.fromSource(coldRange.source, { prefetchBytes: 16 * 1024 });
      const t0 = performance.now();
      const res = await r.get(k);
      coldTimes.push(performance.now() - t0);
      assertBytesEqual(res.value, expected.get(k), `${cfg.name}:cold:${k.toString(16)}`);
      coldUseful += res.stats.usefulBytes;
    }

    // 2. Directory-only warm (shared HexPackCache, cachePrefix: false, controlled range)
    const dirCache = new HexPackCache(4 * 1024 * 1024);
    const dirRange = controlledRangeSource(archiveBytes, { etag: `"${cfg.name}-dir"` });
    const primer = HexPackReader.fromSource(dirRange.source, {
      cache: dirCache,
      cacheKey: cfg.name,
      cachePrefix: false,
      prefetchBytes: 16 * 1024,
    });
    await primer.locateMany(cells.map((c) => c.key));
    dirRange.reset();

    const dirRandomTimes = [];
    let dirRandomUseful = 0;
    for (const k of randomKeys) {
      const r = HexPackReader.fromSource(dirRange.source, {
        cache: dirCache,
        cacheKey: cfg.name,
        cachePrefix: false,
        prefetchBytes: 16 * 1024,
      });
      const t0 = performance.now();
      const res = await r.get(k);
      dirRandomTimes.push(performance.now() - t0);
      assertBytesEqual(res.value, expected.get(k), `${cfg.name}:dir-random:${k.toString(16)}`);
      dirRandomUseful += res.stats.usefulBytes;
    }
    const dirRandomReads = dirRange.stats.reads;
    const dirRandomBytes = dirRange.stats.bytesReturned;

    dirRange.reset();
    const dirNearbyTimes = [];
    let dirNearbyUseful = 0;
    for (const group of nearbyKeyGroups) {
      const r = HexPackReader.fromSource(dirRange.source, {
        cache: dirCache,
        cacheKey: cfg.name,
        cachePrefix: false,
        prefetchBytes: 16 * 1024,
      });
      const t0 = performance.now();
      const res = await r.getMany(group, { maxGapBytes: 16 * 1024, maxRequests: 4 });
      dirNearbyTimes.push(performance.now() - t0);
      for (const k of group) {
        assertBytesEqual(res.values.get(k), expected.get(k), `${cfg.name}:dir-nearby:${k.toString(16)}`);
      }
      dirNearbyUseful += res.stats.usefulBytes;
    }
    const dirNearbyReads = dirRange.stats.reads;
    const dirNearbyBytes = dirRange.stats.bytesReturned;

    // 3. Prefix hit regime (shared HexPackCache with cachePrefix: true)
    const prefixCache = new HexPackCache(4 * 1024 * 1024);
    const prefixRange = controlledRangeSource(archiveBytes, { etag: `"${cfg.name}-prefix"` });
    const prefixPrimer = HexPackReader.fromSource(prefixRange.source, {
      cache: prefixCache,
      cacheKey: `${cfg.name}-p`,
      cachePrefix: true,
      prefetchBytes: prefixBudget,
    });
    await prefixPrimer.locateMany(prefixCoveredKeys);
    prefixRange.reset();

    const prefixTimes = [];
    let prefixUseful = 0;
    for (const k of prefixCoveredKeys) {
      const r = HexPackReader.fromSource(prefixRange.source, {
        cache: prefixCache,
        cacheKey: `${cfg.name}-p`,
        cachePrefix: true,
        prefetchBytes: prefixBudget,
      });
      const t0 = performance.now();
      const res = await r.get(k);
      prefixTimes.push(performance.now() - t0);
      assertBytesEqual(res.value, expected.get(k), `${cfg.name}:prefix:${k.toString(16)}`);
      prefixUseful += res.stats.usefulBytes;
    }

    // 4. Fully warm local buffer (`bufferSource`, `fullArchive: true`, 0 reads after open)
    const localSrc = meteredLocalBufferSource(archiveBytes, `"${cfg.name}-local"`);
    const localReader = HexPackReader.fromSource(localSrc.source, {
      prefetchBytes: Math.max(128 * 1024, archiveBytes.byteLength),
    });
    await localReader.getHeader();
    localSrc.reset();
    const warmTimes = [];
    let warmUseful = 0;
    for (const group of nearbyKeyGroups) {
      const t0 = performance.now();
      const res = await localReader.getMany(group);
      warmTimes.push(performance.now() - t0);
      for (const k of group) {
        assertBytesEqual(res.values.get(k), expected.get(k), `${cfg.name}:warm:${k.toString(16)}`);
      }
      warmUseful += res.stats.usefulBytes;
    }

    // 5. Simulated network (directory-warm nearby queries with modeled RTT + bandwidth)
    const simNet = controlledRangeSource(archiveBytes, {
      etag: `"${cfg.name}-dir"`,
      rttMs: 2,
      bandwidthMBps: 100,
    });
    const simNetTimes = [];
    let simNetUseful = 0;
    for (let i = 0; i < netSamples; i += 1) {
      const group = nearbyKeyGroups[i % nearbyKeyGroups.length];
      const r = HexPackReader.fromSource(simNet.source, {
        cache: dirCache,
        cacheKey: cfg.name,
        cachePrefix: false,
        prefetchBytes: 16 * 1024,
      });
      const t0 = performance.now();
      const res = await r.getMany(group, { maxGapBytes: 16 * 1024, maxRequests: 4 });
      simNetTimes.push(performance.now() - t0);
      for (const k of group) {
        assertBytesEqual(res.values.get(k), expected.get(k), `${cfg.name}:simnet:${k.toString(16)}`);
      }
      simNetUseful += res.stats.usefulBytes;
    }

    matrixResults.push({
      dataset: cfg.name,
      entries: cells.length,
      sizeMode: cfg.sizeMode,
      directoryLevels: header.hasLeafDirs ? 2 : 1,
      archiveBytes: archiveBytes.byteLength,
      directoryEndOffset: header.directoryEndOffset,
      regimes: {
        cold_open_random: {
          source: "controlled_range",
          requests: coldRange.stats.reads,
          fetchedBytes: coldRange.stats.bytesReturned,
          usefulBytes: coldUseful,
          latencyMs: summarizeSamples(coldTimes, 3),
        },
        dir_warm_random: {
          source: "controlled_range",
          requests: dirRandomReads,
          fetchedBytes: dirRandomBytes,
          usefulBytes: dirRandomUseful,
          readAmp: Number((dirRandomBytes / Math.max(1, dirRandomUseful)).toFixed(4)),
          latencyMs: summarizeSamples(dirRandomTimes, 3),
        },
        dir_warm_nearby: {
          source: "controlled_range",
          requests: dirNearbyReads,
          fetchedBytes: dirNearbyBytes,
          usefulBytes: dirNearbyUseful,
          readAmp: Number((dirNearbyBytes / Math.max(1, dirNearbyUseful)).toFixed(4)),
          latencyMs: summarizeSamples(dirNearbyTimes, 3),
        },
        prefix_hit_random: {
          source: "controlled_range_cached_prefix",
          requests: prefixRange.stats.reads,
          fetchedBytes: prefixRange.stats.bytesReturned,
          usefulBytes: prefixUseful,
          latencyMs: summarizeSamples(prefixTimes, 3),
        },
        fully_warm_nearby: {
          source: "local_buffer",
          requests: localSrc.stats.reads,
          fetchedBytes: localSrc.stats.bytesReturned,
          usefulBytes: warmUseful,
          latencyMs: summarizeSamples(warmTimes, 3),
        },
        simulated_network_nearby: {
          source: "simulated_network_2ms_100MBps",
          requests: simNet.stats.reads,
          fetchedBytes: simNet.stats.bytesReturned,
          usefulBytes: simNetUseful,
          readAmp: Number((simNet.stats.bytesReturned / Math.max(1, simNetUseful)).toFixed(4)),
          latencyMs: summarizeSamples(simNetTimes, 3),
        },
      },
    });
  }

  return { layoutComparison, matrix: matrixResults };
}

/**
 * Workload 2: Disjoint subranges via `getSliceMany` and `getSuffixMany`.
 * Covers overlaps, duplicates, gaps, shuffled slices, footers, and missing keys.
 */
async function benchDisjointSubranges(seed, quick) {
  const entryCount = quick ? 16 : 32;
  const entries = [];
  const expected = new Map();
  for (let i = 0; i < entryCount; i += 1) {
    const key = 0x200000000000000n + BigInt(i * 19 + 3);
    const size = 64 * 1024 + (i % 4) * 48 * 1024; // 64..208 KiB uncompressed entries
    const value = makePayload(seed + 5000 + i, size);
    entries.push({ key, value, coord: [10.0 + (i % 8) * 0.01, 20.0 + Math.floor(i / 8) * 0.01] });
    expected.set(key, value);
  }
  const missingKeyA = 0x2ffffffffffff01n;
  const missingKeyB = 0x2ffffffffffff02n;

  const archiveBytes = await encodePack(entries, {
    wholePackMaxBytes: 0,
    internalCompression: "gzip",
    payloadCompression: "none",
    deduplicate: false,
  });

  const heavyEntry = entries[3];
  const secondEntry = entries[7];
  const smallEntry = entries[0];

  const verifySliceResult = (requests, slices, label) => {
    if (slices.length !== requests.length) {
      throw new Error(`Slice count mismatch in ${label}: ${slices.length} !== ${requests.length}`);
    }
    for (let i = 0; i < requests.length; i += 1) {
      const req = requests[i];
      const got = slices[i];
      if (got.key !== req.key) {
        throw new Error(`Order mismatch in ${label} slot ${i}`);
      }
      const src = expected.get(req.key);
      if (!src) {
        if (got.value !== null || got.entryLength !== null || got.sliceOffset !== null) {
          throw new Error(`Expected null slice for missing key in ${label} slot ${i}`);
        }
        continue;
      }
      const start =
        req.offset < 0 ? Math.max(0, src.byteLength + req.offset) : Math.min(src.byteLength, req.offset);
      const end = Math.min(src.byteLength, start + req.length);
      const expSlice = src.subarray(start, end);
      if (got.entryLength !== src.byteLength || got.sliceOffset !== start) {
        throw new Error(`Metadata mismatch in ${label} slot ${i}`);
      }
      assertBytesEqual(got.value, expSlice, `${label}:slot${i}`);
    }
  };

  const cases = [
    {
      name: "overlaps",
      plan: { maxGapBytes: 16 * 1024, maxRequests: 4 },
      requests: [
        { key: heavyEntry.key, offset: 4096, length: 8192 },
        { key: heavyEntry.key, offset: 8192, length: 8192 },
        { key: heavyEntry.key, offset: 14000, length: 4096 },
        { key: heavyEntry.key, offset: 6000, length: 2048 },
      ],
    },
    {
      name: "duplicates",
      plan: { maxGapBytes: 16 * 1024, maxRequests: 4 },
      requests: [
        { key: heavyEntry.key, offset: 12000, length: 4096 },
        { key: heavyEntry.key, offset: 12000, length: 4096 },
        { key: secondEntry.key, offset: 32000, length: 4096 },
        { key: heavyEntry.key, offset: 12000, length: 4096 },
      ],
    },
    {
      name: "sparse_gaps_coalesced",
      plan: { maxGapBytes: 32 * 1024, maxRequests: 2 },
      requests: [
        { key: heavyEntry.key, offset: 1024, length: 2048 },
        { key: heavyEntry.key, offset: 48 * 1024, length: 2048 },
        { key: heavyEntry.key, offset: 96 * 1024, length: 2048 },
        { key: heavyEntry.key, offset: 144 * 1024, length: 2048 },
        { key: heavyEntry.key, offset: 192 * 1024, length: 2048 },
      ],
    },
    {
      name: "sparse_gaps_split",
      plan: { maxGapBytes: 0, maxRequests: 5 },
      requests: [
        { key: heavyEntry.key, offset: 1024, length: 2048 },
        { key: heavyEntry.key, offset: 48 * 1024, length: 2048 },
        { key: heavyEntry.key, offset: 96 * 1024, length: 2048 },
        { key: heavyEntry.key, offset: 144 * 1024, length: 2048 },
        { key: heavyEntry.key, offset: 192 * 1024, length: 2048 },
      ],
    },
    {
      name: "shuffled_with_missing",
      plan: { maxGapBytes: 8 * 1024, maxRequests: 4 },
      requests: [
        { key: secondEntry.key, offset: 150000, length: 3000 },
        { key: missingKeyA, offset: 0, length: 1024 },
        { key: smallEntry.key, offset: 50000, length: 2048 },
        { key: heavyEntry.key, offset: 90000, length: 4096 },
        { key: missingKeyB, offset: -512, length: 512 },
        { key: secondEntry.key, offset: 1000, length: 2048 },
        { key: heavyEntry.key, offset: 180000, length: 4096 },
      ],
    },
    {
      name: "footers_negative_offset",
      plan: { maxGapBytes: 16 * 1024, maxRequests: 4 },
      requests: [
        { key: entries[1].key, offset: -4096, length: 4096 },
        { key: entries[3].key, offset: -4096, length: 4096 },
        { key: missingKeyA, offset: -4096, length: 4096 },
        { key: entries[5].key, offset: -4096, length: 4096 },
        { key: entries[7].key, offset: -4096, length: 4096 },
      ],
    },
  ];

  const iterations = quick ? 8 : 25;
  const results = [];

  for (const c of cases) {
    const ctl = controlledRangeSource(archiveBytes, { etag: `"slice-${c.name}"` });
    const reader = HexPackReader.fromSource(ctl.source, { prefetchBytes: 16 * 1024 });
    await reader.getHeader();
    ctl.reset();

    const times = [];
    let perCallReads = 0;
    let perCallFetched = 0;
    let perCallUseful = 0;
    let perCallAmp = 0;
    let orderDigest = "";

    for (let it = 0; it < iterations; it += 1) {
      ctl.reset();
      const t0 = performance.now();
      const res = await reader.getSliceMany(c.requests, c.plan);
      times.push(performance.now() - t0);
      verifySliceResult(c.requests, res.slices, c.name);
      if (it === 0 && c.name === "duplicates") {
        const before = res.slices[1].value[0];
        res.slices[0].value[0] = (before ^ 0xff) & 0xff;
        if (res.slices[1].value[0] !== before) {
          throw new Error("Duplicate slice buffer isolation violated");
        }
      }
      if (it === 0) {
        perCallReads = ctl.stats.reads;
        perCallFetched = ctl.stats.bytesReturned;
        perCallUseful = res.stats.usefulBytes;
        perCallAmp = Number((perCallFetched / Math.max(1, perCallUseful)).toFixed(4));
        orderDigest = digestEntries(res.slices.map((s) => ({ key: s.key, value: s.value })));
      }
    }

    results.push({
      case: c.name,
      sliceRequests: c.requests.length,
      rangeReadsPerCall: perCallReads,
      fetchedBytesPerCall: perCallFetched,
      usefulBytesPerCall: perCallUseful,
      readAmplification: perCallAmp,
      contentDigest: orderDigest,
      latencyMs: summarizeSamples(times, 3),
    });
  }

  const suffixKeys = [entries[2].key, entries[4].key, missingKeyA, entries[6].key, entries[8].key];
  const suffixCtl = controlledRangeSource(archiveBytes, { etag: '"slice-suffix-many"' });
  const suffixReader = HexPackReader.fromSource(suffixCtl.source, { prefetchBytes: 16 * 1024 });
  await suffixReader.getHeader();
  const suffixTimes = [];
  let suffixReads = 0;
  let suffixFetched = 0;
  let suffixUseful = 0;
  let suffixDigest = "";
  for (let it = 0; it < iterations; it += 1) {
    suffixCtl.reset();
    const t0 = performance.now();
    const res = await suffixReader.getSuffixMany(suffixKeys, 8192, {
      maxGapBytes: 16 * 1024,
      maxRequests: 4,
    });
    suffixTimes.push(performance.now() - t0);
    verifySliceResult(
      suffixKeys.map((key) => ({ key, offset: -8192, length: 8192 })),
      res.slices,
      "getSuffixMany",
    );
    if (it === 0) {
      suffixReads = suffixCtl.stats.reads;
      suffixFetched = suffixCtl.stats.bytesReturned;
      suffixUseful = res.stats.usefulBytes;
      suffixDigest = digestEntries(res.slices.map((s) => ({ key: s.key, value: s.value })));
    }
  }
  results.push({
    case: "getSuffixMany_8KiB",
    sliceRequests: suffixKeys.length,
    rangeReadsPerCall: suffixReads,
    fetchedBytesPerCall: suffixFetched,
    usefulBytesPerCall: suffixUseful,
    readAmplification: Number((suffixFetched / Math.max(1, suffixUseful)).toFixed(4)),
    contentDigest: suffixDigest,
    latencyMs: summarizeSamples(suffixTimes, 3),
  });

  return { archiveBytes: archiveBytes.byteLength, cases: results };
}

/**
 * Workload 3: Ordered key-range scans (`getRange`) covering clusters, 2-level leaf
 * boundaries, sequential sweeps, and repeated queries under cache eviction pressure.
 */
async function benchScans(seed, quick) {
  const clusterCount = quick ? 16 : 32;
  const perCluster = quick ? 48 : 80;
  const entries = [];
  for (let c = 0; c < clusterCount; c += 1) {
    const baseKey = 0x300000000000000n + (BigInt(c) << 20n);
    for (let j = 0; j < perCluster; j += 1) {
      const key = baseKey + BigInt(j * 4);
      entries.push({
        key,
        value: makeStructuredPayload(seed + 8000 + c * 1000 + j, 512),
      });
    }
  }
  entries.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));

  const archiveBytes = await encodePack(entries, {
    wholePackMaxBytes: 0,
    internalCompression: "gzip",
    payloadCompression: "gzip",
    rootDirBudgetBytes: 256,
    leafTargetEntries: 48,
    deduplicate: false,
  });

  const inspect = HexPackReader.fromBytes(archiveBytes);
  const header = await inspect.getHeader();
  if (!header.hasLeafDirs) {
    throw new Error("Scan workload requires a 2-level directory archive");
  }

  const verifyRange = (gotEntries, startKey, endKey, limit, label) => {
    const expectedSlice = entries
      .filter((e) => e.key >= startKey && e.key <= endKey)
      .slice(0, limit ?? Infinity);
    if (gotEntries.length !== expectedSlice.length) {
      throw new Error(`Scan count mismatch (${label}): ${gotEntries.length} !== ${expectedSlice.length}`);
    }
    for (let i = 0; i < expectedSlice.length; i += 1) {
      if (gotEntries[i].key !== expectedSlice[i].key) {
        throw new Error(`Scan key order mismatch (${label}) at ${i}`);
      }
      assertBytesEqual(gotEntries[i].value, expectedSlice[i].value, `${label}:${i}`);
    }
  };

  // 1. Single-cluster scan
  const clusterCtl = controlledRangeSource(archiveBytes, { etag: '"scan-cluster"' });
  const clusterCache = new HexPackCache(2 * 1024 * 1024);
  const clusterReader = HexPackReader.fromSource(clusterCtl.source, {
    cache: clusterCache,
    cacheKey: "scan-cluster",
    prefetchBytes: 16 * 1024,
  });
  await clusterReader.getHeader();
  clusterCtl.reset();
  const clusterStart = entries[perCluster * 2].key;
  const clusterEnd = entries[perCluster * 3 - 1].key;
  const clusterTimes = [];
  const clusterCpu0 = process.cpuUsage();
  const clusterIters = quick ? 8 : 24;
  let clusterEntriesRead = 0;
  let clusterDecodedBytes = 0;
  for (let i = 0; i < clusterIters; i += 1) {
    const t0 = performance.now();
    const res = await clusterReader.getRange(clusterStart, clusterEnd);
    clusterTimes.push(performance.now() - t0);
    verifyRange(res.entries, clusterStart, clusterEnd, undefined, "cluster_scan");
    clusterEntriesRead += res.entries.length;
    clusterDecodedBytes += res.entries.reduce((s, e) => s + e.value.byteLength, 0);
  }
  const clusterCpuMs = cpuUsageDeltaMs(clusterCpu0);
  const clusterWallMs = clusterTimes.reduce((a, b) => a + b, 0);

  // 2. Multi-leaf boundary scan + limit + empty gap check
  const boundaryCtl = controlledRangeSource(archiveBytes, { etag: '"scan-boundary"' });
  const boundaryReader = HexPackReader.fromSource(boundaryCtl.source, { prefetchBytes: 16 * 1024 });
  await boundaryReader.getHeader();
  boundaryCtl.reset();
  const bStart = entries[50].key;
  const bEnd = entries[Math.min(entries.length - 1, 260)].key;
  const boundaryTimes = [];
  const boundaryIters = quick ? 6 : 16;
  for (let i = 0; i < boundaryIters; i += 1) {
    const t0 = performance.now();
    const res = await boundaryReader.getRange(bStart, bEnd, { limit: 150 });
    boundaryTimes.push(performance.now() - t0);
    verifyRange(res.entries, bStart, bEnd, 150, "leaf_boundary_scan");
  }
  const emptyRes = await boundaryReader.getRange(
    entries[perCluster - 1].key + 1n,
    entries[perCluster].key - 1n,
  );
  if (emptyRes.entries.length !== 0) {
    throw new Error(`Expected 0 entries in empty gap scan, got ${emptyRes.entries.length}`);
  }

  // 3. Sequential full sweep (windowed) measuring throughput, CPU, and heap delta
  const seqCtl = controlledRangeSource(archiveBytes, { etag: '"scan-seq"' });
  const seqReader = HexPackReader.fromSource(seqCtl.source, { prefetchBytes: 16 * 1024 });
  await seqReader.getHeader();
  seqCtl.reset();
  const windowSize = 64;
  const seqHeap0 = process.memoryUsage().heapUsed;
  const seqCpu0 = process.cpuUsage();
  const seqTimes = [];
  let seqEntries = 0;
  let seqDecodedBytes = 0;
  for (let start = 0; start < entries.length; start += windowSize) {
    const end = Math.min(entries.length - 1, start + windowSize - 1);
    const t0 = performance.now();
    const res = await seqReader.getRange(entries[start].key, entries[end].key);
    seqTimes.push(performance.now() - t0);
    verifyRange(res.entries, entries[start].key, entries[end].key, undefined, `seq_${start}`);
    seqEntries += res.entries.length;
    seqDecodedBytes += res.entries.reduce((s, e) => s + e.value.byteLength, 0);
  }
  const seqCpuMs = cpuUsageDeltaMs(seqCpu0);
  const seqWallMs = seqTimes.reduce((a, b) => a + b, 0);
  const seqHeapDeltaBytes = process.memoryUsage().heapUsed - seqHeap0;

  // 4. Repeated alternating queries under tight HexPackCache budget (forces leaf evictions)
  const tightCache = new HexPackCache(6 * 1024);
  const evictCtl = controlledRangeSource(archiveBytes, { etag: '"scan-evict"' });
  const evictTimes = [];
  const evictCpu0 = process.cpuUsage();
  const evictRounds = quick ? 2 : 4;
  for (let round = 0; round < evictRounds; round += 1) {
    for (let c = 0; c < clusterCount; c += 2) {
      const sKey = entries[c * perCluster].key;
      const eKey = entries[c * perCluster + 15].key;
      const r = HexPackReader.fromSource(evictCtl.source, {
        cache: tightCache,
        cacheKey: "scan-evict",
        prefetchBytes: 16 * 1024,
      });
      const t0 = performance.now();
      const res = await r.getRange(sKey, eKey);
      evictTimes.push(performance.now() - t0);
      verifyRange(res.entries, sKey, eKey, undefined, `evict_${round}_${c}`);
    }
  }
  const evictCpuMs = cpuUsageDeltaMs(evictCpu0);
  const evictStats = tightCache.stats();
  if (evictStats.evictions === 0) {
    throw new Error("Expected tight cache scan workload to observe > 0 evictions");
  }

  return {
    archiveBytes: archiveBytes.byteLength,
    totalEntries: entries.length,
    directoryLevels: 2,
    clusterScan: {
      requests: clusterCtl.stats.reads,
      fetchedBytes: clusterCtl.stats.bytesReturned,
      entriesRead: clusterEntriesRead,
      throughputMBps: Number(
        (clusterDecodedBytes / (1024 * 1024) / Math.max(0.001, clusterWallMs / 1000)).toFixed(2),
      ),
      cpuMs: clusterCpuMs,
      latencyMs: summarizeSamples(clusterTimes, 3),
    },
    leafBoundaryScan: {
      requests: boundaryCtl.stats.reads,
      fetchedBytes: boundaryCtl.stats.bytesReturned,
      emptyGapCount: emptyRes.entries.length,
      latencyMs: summarizeSamples(boundaryTimes, 3),
    },
    sequentialSweep: {
      windows: seqTimes.length,
      entriesRead: seqEntries,
      requests: seqCtl.stats.reads,
      fetchedBytes: seqCtl.stats.bytesReturned,
      decodedBytes: seqDecodedBytes,
      throughputMBps: Number(
        (seqDecodedBytes / (1024 * 1024) / Math.max(0.001, seqWallMs / 1000)).toFixed(2),
      ),
      entriesPerSec: Math.round(seqEntries / Math.max(0.001, seqWallMs / 1000)),
      cpuMs: seqCpuMs,
      heapDeltaBytes: seqHeapDeltaBytes,
      latencyMs: summarizeSamples(seqTimes, 3),
    },
    repeatedEvictionPressure: {
      cacheMaxBytes: tightCache.maxBytes,
      requests: evictCtl.stats.reads,
      fetchedBytes: evictCtl.stats.bytesReturned,
      cacheStats: evictStats,
      cpuMs: evictCpuMs,
      latencyMs: summarizeSamples(evictTimes, 3),
    },
  };
}

/**
 * Workload 4: Concurrent reads — shared reader in-flight coalescing, independent readers
 * with shared pure-data cache, mid-flight AbortSignal cancellation, and ETag stale retry.
 */
async function benchConcurrency(seed, quick) {
  const entryCount = quick ? 256 : 512;
  const gen1Entries = [];
  const gen2Entries = [];
  const gen1Expected = new Map();
  const gen2Expected = new Map();

  for (let i = 0; i < entryCount; i += 1) {
    const key = 0x400000000000000n + BigInt(i * 13 + 5);
    const v1 = makePayload(seed + 12000 + i, 2048);
    const v2 = makePayload(seed + 24000 + i, 2048);
    const coord = [10.0 + (i % 16) * 0.01, 20.0 + Math.floor(i / 16) * 0.01];
    gen1Entries.push({ key, value: v1, coord });
    gen2Entries.push({ key, value: v2, coord });
    gen1Expected.set(key, v1);
    gen2Expected.set(key, v2);
  }

  const gen1Bytes = await encodePack(gen1Entries, {
    wholePackMaxBytes: 0,
    internalCompression: "gzip",
    payloadCompression: "none",
    rootDirBudgetBytes: 512,
    leafTargetEntries: 32,
  });
  const gen2Bytes = await encodePack(gen2Entries, {
    wholePackMaxBytes: 0,
    internalCompression: "gzip",
    payloadCompression: "none",
    rootDirBudgetBytes: 512,
    leafTargetEntries: 32,
  });

  const concurrency = quick ? 8 : 16;
  const hotKeys = [
    gen1Entries[10].key,
    gen1Entries[75].key,
    gen1Entries[140].key,
    gen1Entries[210].key,
  ];

  // 1. Shared reader (`deduplicateInFlight: true`)
  const sharedCtl = controlledRangeSource(gen1Bytes, {
    etag: '"conc-gen1"',
    rttMs: 3,
    bandwidthMBps: 100,
  });
  const sharedReader = HexPackReader.fromSource(sharedCtl.source, {
    prefetchBytes: 4096,
    deduplicateInFlight: true,
  });
  const sharedLatencies = [];
  const sharedOutputs = await Promise.all(
    Array.from({ length: concurrency }, async (_, idx) => {
      const targetKey = hotKeys[idx % hotKeys.length];
      const t0 = performance.now();
      const res = await sharedReader.get(targetKey);
      sharedLatencies.push(performance.now() - t0);
      assertBytesEqual(res.value, gen1Expected.get(targetKey), `shared:${idx}`);
      return { key: targetKey, value: res.value };
    }),
  );
  const pairA = sharedOutputs[0];
  const pairB = sharedOutputs[hotKeys.length];
  if (pairA && pairB && pairA.key === pairB.key) {
    const origByte = pairB.value[0];
    pairA.value[0] = (origByte ^ 0xff) & 0xff;
    if (pairB.value[0] !== origByte) {
      throw new Error("Shared reader violated buffer isolation across concurrent callers");
    }
  }

  // 2. Independent readers (`deduplicateInFlight: false`, shared pure-data `HexPackCache`)
  const indepCache = new HexPackCache(4 * 1024 * 1024);
  const indepCtl = controlledRangeSource(gen1Bytes, {
    etag: '"conc-indep"',
    rttMs: 3,
    bandwidthMBps: 100,
  });
  const indepColdLatencies = [];
  await Promise.all(
    Array.from({ length: concurrency }, async (_, idx) => {
      const targetKey = hotKeys[idx % hotKeys.length];
      const r = HexPackReader.fromSource(indepCtl.source, {
        cache: indepCache,
        cacheKey: "conc-indep",
        prefetchBytes: 4096,
        deduplicateInFlight: false,
      });
      const t0 = performance.now();
      const res = await r.get(targetKey);
      indepColdLatencies.push(performance.now() - t0);
      assertBytesEqual(res.value, gen1Expected.get(targetKey), `indep-cold:${idx}`);
    }),
  );
  const indepColdReads = indepCtl.stats.reads;

  indepCtl.reset();
  const indepWarmLatencies = [];
  await Promise.all(
    Array.from({ length: concurrency }, async (_, idx) => {
      const targetKey = hotKeys[idx % hotKeys.length];
      const r = HexPackReader.fromSource(indepCtl.source, {
        cache: indepCache,
        cacheKey: "conc-indep",
        prefetchBytes: 4096,
        deduplicateInFlight: false,
      });
      const t0 = performance.now();
      const res = await r.get(targetKey);
      indepWarmLatencies.push(performance.now() - t0);
      assertBytesEqual(res.value, gen1Expected.get(targetKey), `indep-warm:${idx}`);
    }),
  );
  const indepWarmReads = indepCtl.stats.reads;

  // 3. Mid-flight cancellation isolation
  const cancelCtl = controlledRangeSource(gen1Bytes, {
    etag: '"conc-cancel"',
    rttMs: 12,
    bandwidthMBps: 100,
  });
  const cancelReader = HexPackReader.fromSource(cancelCtl.source, {
    prefetchBytes: 4096,
    deduplicateInFlight: true,
  });
  const AbortCtrl = globalThis.AbortController;
  const controllers = Array.from({ length: 8 }, () => new AbortCtrl());
  const cancelTimer = delay(3).then(() => {
    for (let i = 0; i < 4; i += 1) controllers[i].abort(new Error("caller-cancelled"));
  });
  const cancelSettled = await Promise.allSettled(
    controllers.map(async (ctrl, idx) => {
      const k = hotKeys[idx % hotKeys.length];
      const res = await cancelReader.get(k, { signal: ctrl.signal });
      assertBytesEqual(res.value, gen1Expected.get(k), `cancel-live:${idx}`);
      return res;
    }),
  );
  await cancelTimer;
  const abortedRejected = cancelSettled.slice(0, 4).filter((r) => r.status === "rejected").length;
  const liveSucceeded = cancelSettled.slice(4).filter((r) => r.status === "fulfilled").length;
  if (abortedRejected !== 4 || liveSucceeded !== 4) {
    throw new Error(
      `Cancellation isolation failure: abortedRejected=${abortedRejected}/4, liveSucceeded=${liveSucceeded}/4`,
    );
  }

  // 4. Mid-flight ETag change with `retryOnStale: true`
  let staleCallbacks = 0;
  const staleCtl = controlledRangeSource(gen1Bytes, {
    etag: '"conc-etag-v1"',
    rttMs: 2,
    bandwidthMBps: 100,
  });
  const staleReader = HexPackReader.fromSource(staleCtl.source, {
    prefetchBytes: 4096,
    etagValidation: "strict",
    retryOnStale: true,
    onStale() {
      staleCallbacks += 1;
    },
  });
  await staleReader.getHeader();
  staleCtl.swap(gen2Bytes, '"conc-etag-v2"');
  staleCtl.reset();
  const staleLatencies = [];
  await Promise.all(
    Array.from({ length: 6 }, async (_, idx) => {
      const k = gen2Entries[20 + idx * 17].key;
      const t0 = performance.now();
      const res = await staleReader.get(k);
      staleLatencies.push(performance.now() - t0);
      assertBytesEqual(res.value, gen2Expected.get(k), `stale-gen2:${idx}`);
    }),
  );
  if (staleCallbacks < 1 || staleCtl.stats.bypassReads < 1) {
    throw new Error(
      `Expected stale retry recovery (staleCallbacks=${staleCallbacks}, bypassReads=${staleCtl.stats.bypassReads})`,
    );
  }

  return {
    concurrency,
    sharedReader: {
      requests: sharedCtl.stats.reads,
      fetchedBytes: sharedCtl.stats.bytesReturned,
      bufferIsolationPassed: true,
      latencyMs: summarizeSamples(sharedLatencies, 3),
    },
    independentReaders: {
      coldWaveRequests: indepColdReads,
      warmWaveRequests: indepWarmReads,
      inFlightReadsSavedBySharedReader: indepColdReads - sharedCtl.stats.reads,
      coldLatencyMs: summarizeSamples(indepColdLatencies, 3),
      warmLatencyMs: summarizeSamples(indepWarmLatencies, 3),
    },
    cancellation: {
      abortedRejected,
      liveSucceeded,
      requests: cancelCtl.stats.reads,
      isolationPassed: true,
    },
    etagRotationRetry: {
      staleCallbacks,
      bypassReads: staleCtl.stats.bypassReads,
      totalRequestsAfterSwap: staleCtl.stats.reads,
      gen2ParityPassed: true,
      latencyMs: summarizeSamples(staleLatencies, 3),
    },
  };
}

/**
 * Workload 5: Archive builds — whole (Mode 0), indexed (Mode 1, 2-level),
 * precompressed passthrough vs raw gzip, and disk-spooled file writes with
 * peak RSS, peak temporary disk space, cleanup verification, and read-back integrity.
 */
async function benchArchiveBuilds(seed, quick) {
  const enc = new TextEncoder();
  const buildIters = quick ? 3 : 6;

  // 1. Mode 0 whole archive
  const mode0Entries = Array.from({ length: 200 }, (_, i) => ({
    key: 0x500000000000000n + BigInt(i * 17),
    value: enc.encode(JSON.stringify({ id: i, kind: "item", bucket: i % 16, active: true })),
  }));
  const mode0Times = [];
  let mode0Bytes = new Uint8Array(0);
  for (let i = 0; i < buildIters; i += 1) {
    const t0 = performance.now();
    mode0Bytes = await encodePack(mode0Entries, { keyKind: "uint64" });
    mode0Times.push(performance.now() - t0);
  }
  const mode0Verify = await HexPackReader.fromBytes(mode0Bytes).verify({ deep: true });
  if (!mode0Verify.valid || mode0Verify.header.mode !== 0) {
    throw new Error("Mode 0 build read-back verification failed");
  }

  // 2. Mode 1 indexed 2-level archive (Hilbert clustered)
  const indexedCount = quick ? 1200 : 3600;
  const indexedEntries = Array.from({ length: indexedCount }, (_, i) => ({
    key: 0x510000000000000n + BigInt(i * 31 + 7),
    value: makeStructuredPayload(seed + 30000 + i, 512),
    coord: [10.0 + (i % 60) * 0.005, 20.0 + Math.floor(i / 60) * 0.005],
  }));
  const indexedTimes = [];
  let indexedBytes = new Uint8Array(0);
  let indexedPeakRss = process.memoryUsage().rss;
  for (let i = 0; i < buildIters; i += 1) {
    const t0 = performance.now();
    indexedBytes = await encodePack(indexedEntries, {
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 1024,
      leafTargetEntries: 128,
      internalCompression: "gzip",
      payloadCompression: "gzip",
      keyKind: "uint64",
    });
    indexedTimes.push(performance.now() - t0);
    indexedPeakRss = Math.max(indexedPeakRss, process.memoryUsage().rss);
  }
  const indexedVerify = await HexPackReader.fromBytes(indexedBytes).verify({ deep: true });
  if (!indexedVerify.valid || indexedVerify.header.mode !== 1 || !indexedVerify.header.hasLeafDirs) {
    throw new Error("Mode 1 indexed 2-level build read-back verification failed");
  }

  // 3. Precompressed passthrough vs raw gzip encoding
  const preCount = quick ? 600 : 2000;
  const rawEntries = Array.from({ length: preCount }, (_, i) => ({
    key: 0x520000000000000n + BigInt(i * 41 + 1),
    value: enc.encode(
      JSON.stringify({ id: i, seq: (i * 7) % 997, flags: [i % 2, i % 3, i % 5] }),
    ),
    coord: [10.0 + (i % 40) * 0.01, 20.0 + Math.floor(i / 40) * 0.01],
  }));
  const preEntries = await Promise.all(
    rawEntries.map(async (e) => ({
      key: e.key,
      coord: e.coord,
      value: await compressBytes(e.value, "gzip"),
      precompressed: true,
    })),
  );
  const rawTimes = [];
  const preTimes = [];
  let rawBytes = new Uint8Array(0);
  let preBytes = new Uint8Array(0);
  for (let i = 0; i < buildIters; i += 1) {
    const tRaw = performance.now();
    rawBytes = await encodePack(rawEntries, { wholePackMaxBytes: 0, payloadCompression: "gzip" });
    rawTimes.push(performance.now() - tRaw);

    const tPre = performance.now();
    preBytes = await encodePack(preEntries, { wholePackMaxBytes: 0, payloadCompression: "gzip" });
    preTimes.push(performance.now() - tPre);
  }
  const preVerify = await HexPackReader.fromBytes(preBytes).verify({ deep: true });
  if (!preVerify.valid) throw new Error("Precompressed build read-back verification failed");
  const preReader = HexPackReader.fromBytes(preBytes);
  const sampleCheckKeys = [
    rawEntries[0].key,
    rawEntries[Math.floor(preCount / 2)].key,
    rawEntries[preCount - 1].key,
  ];
  const preReadBack = await preReader.getMany(sampleCheckKeys);
  const rawExpected = new Map(rawEntries.map((e) => [e.key, e.value]));
  for (const k of sampleCheckKeys) {
    assertBytesEqual(preReadBack.values.get(k), rawExpected.get(k), `precompressed:${k.toString(16)}`);
  }

  // 4. Disk-spooled write via `writePackFile`
  const benchDir = mkdtempSync(path.join(tmpdir(), "hexpack-bench-build-"));
  const tempSpoolDir = mkdtempSync(path.join(benchDir, "spool-"));
  const outArchivePath = path.join(benchDir, "spooled.hpk");

  const spoolCount = quick ? 200 : 600;
  const spoolEntrySize = 4096;
  const spoolEntries = Array.from({ length: spoolCount }, (_, i) => ({
    key: 0x530000000000000n + BigInt(i * 29 + 3),
    value: makePayload(seed + 45000 + i, spoolEntrySize),
    coord: [10.0 + (i % 25) * 0.01, 20.0 + Math.floor(i / 25) * 0.01],
  }));

  let peakSpoolBytes = 0;
  let peakSpoolRss = process.memoryUsage().rss;
  const spoolTimes = [];
  let spoolHeader = null;
  let leftoverSpoolFiles;

  try {
    for (let i = 0; i < buildIters; i += 1) {
      let running = true;
      const sampler = (async () => {
        while (running) {
          peakSpoolBytes = Math.max(peakSpoolBytes, directoryDiskBytes(tempSpoolDir));
          peakSpoolRss = Math.max(peakSpoolRss, process.memoryUsage().rss);
          await delay(2);
        }
      })();
      const t0 = performance.now();
      spoolHeader = await writePackFile(outArchivePath, spoolEntries, {
        wholePackMaxBytes: 0,
        internalCompression: "gzip",
        payloadCompression: "none",
        deduplicate: false,
        spoolThresholdBytes: 256 * 1024,
        tempDir: tempSpoolDir,
      });
      spoolTimes.push(performance.now() - t0);
      running = false;
      await sampler;
      peakSpoolRss = Math.max(peakSpoolRss, process.memoryUsage().rss);
    }

    leftoverSpoolFiles = readdirSync(tempSpoolDir).length;
    if (leftoverSpoolFiles !== 0) {
      throw new Error(`Disk spool cleanup left ${leftoverSpoolFiles} temp file(s) behind`);
    }

    const fSrc = fileSource(outArchivePath, { etag: '"spooled-v1"' });
    try {
      const fReader = HexPackReader.fromSource(fSrc, { prefetchBytes: 32 * 1024 });
      const report = await fReader.verify({ deep: true });
      if (!report.valid || report.verifiedEntries !== spoolEntries.length) {
        throw new Error(`Spooled archive verify failed: ${report.issues.join("; ")}`);
      }
      const checkIndices = [0, 1, Math.floor(spoolEntries.length / 2), spoolEntries.length - 1];
      const checkKeys = checkIndices.map((idx) => spoolEntries[idx].key);
      const fetched = await fReader.getMany(checkKeys);
      for (const idx of checkIndices) {
        const entry = spoolEntries[idx];
        assertBytesEqual(fetched.values.get(entry.key), entry.value, `spool-readback:${idx}`);
      }
    } finally {
      await fSrc.close();
    }
  } finally {
    rmSync(benchDir, { recursive: true, force: true });
  }

  return {
    mode0Whole: {
      entries: mode0Entries.length,
      archiveBytes: mode0Bytes.byteLength,
      readBackValid: mode0Verify.valid,
      buildMs: summarizeSamples(mode0Times, 3),
    },
    mode1Indexed2Level: {
      entries: indexedEntries.length,
      archiveBytes: indexedBytes.byteLength,
      leafDirsLength: indexedVerify.header.leafDirsLength,
      peakRssBytes: indexedPeakRss,
      readBackValid: indexedVerify.valid,
      buildMs: summarizeSamples(indexedTimes, 3),
    },
    precompressedVsRaw: {
      entries: preCount,
      rawArchiveBytes: rawBytes.byteLength,
      precompressedArchiveBytes: preBytes.byteLength,
      rawBuildMs: summarizeSamples(rawTimes, 3),
      precompressedBuildMs: summarizeSamples(preTimes, 3),
      readBackValid: preVerify.valid,
    },
    diskSpooledWrite: {
      entries: spoolEntries.length,
      rawPayloadBytes: spoolEntries.length * spoolEntrySize,
      archiveBytes: spoolHeader.totalArchiveBytes,
      spoolThresholdBytes: 256 * 1024,
      peakTempDiskBytes: peakSpoolBytes,
      peakRssBytes: peakSpoolRss,
      leftoverTempFiles: leftoverSpoolFiles,
      readBackValid: true,
      buildMs: summarizeSamples(spoolTimes, 3),
    },
  };
}

function printHumanSummary(report) {
  const { meta, workloads } = report;
  console.log(
    `@kviria/hexpack synthetic benchmark — Node ${meta.nodeVersion} (${meta.platform} ${meta.arch}, ${meta.cpuModel}) | seed=0x${meta.seed.toString(16)}`,
  );

  console.log("\n=== 1. Random & Nearby Keys — Layout Comparison (5x5 neighborhood) ===");
  for (const row of workloads.randomAndNearby.layoutComparison) {
    const lat = row.latencyMs
      ? ` | p50=${row.latencyMs.p50}ms (mean=${row.latencyMs.mean}±${row.latencyMs.ci95}ms, n=${row.latencyMs.n})`
      : "";
    console.log(
      `  ${row.layout.padEnd(22)} reqs=${String(row.totalRequests).padStart(4)} | fetched=${(row.totalFetchedBytes / 1024).toFixed(1)} KiB | useful=${(row.totalUsefulBytes / 1024).toFixed(1)} KiB | amp=${row.aggregateReadAmp}x${lat}`,
    );
  }

  console.log("\n=== 1b. Random & Nearby Keys — Size x Directory Levels x Cache Regimes ===");
  for (const ds of workloads.randomAndNearby.matrix) {
    const r = ds.regimes;
    console.log(
      `  ${ds.dataset} (${ds.directoryLevels}L, ${(ds.archiveBytes / 1024).toFixed(1)} KiB, dirEnd=${ds.directoryEndOffset} B):`,
    );
    console.log(
      `    cold_open(random):  reqs=${r.cold_open_random.requests} | fetched=${(r.cold_open_random.fetchedBytes / 1024).toFixed(1)} KiB | p50=${r.cold_open_random.latencyMs.p50}ms (mean=${r.cold_open_random.latencyMs.mean}±${r.cold_open_random.latencyMs.ci95}ms, n=${r.cold_open_random.latencyMs.n})`,
    );
    console.log(
      `    dir_warm(random):   reqs=${r.dir_warm_random.requests} | amp=${r.dir_warm_random.readAmp}x | p50=${r.dir_warm_random.latencyMs.p50}ms (n=${r.dir_warm_random.latencyMs.n})`,
    );
    console.log(
      `    dir_warm(nearby):   reqs=${r.dir_warm_nearby.requests} | amp=${r.dir_warm_nearby.readAmp}x | p50=${r.dir_warm_nearby.latencyMs.p50}ms (n=${r.dir_warm_nearby.latencyMs.n})`,
    );
    console.log(
      `    prefix_hit(random): reqs=${r.prefix_hit_random.requests} | fetched=${r.prefix_hit_random.fetchedBytes} B | p50=${r.prefix_hit_random.latencyMs.p50}ms (n=${r.prefix_hit_random.latencyMs.n})`,
    );
    console.log(
      `    fully_warm(nearby): reqs=${r.fully_warm_nearby.requests} | p50=${r.fully_warm_nearby.latencyMs.p50}ms (n=${r.fully_warm_nearby.latencyMs.n})`,
    );
    console.log(
      `    sim_net(nearby):    reqs=${r.simulated_network_nearby.requests} | p50=${r.simulated_network_nearby.latencyMs.p50}ms p95=${r.simulated_network_nearby.latencyMs.p95}ms (mean=${r.simulated_network_nearby.latencyMs.mean}±${r.simulated_network_nearby.latencyMs.ci95}ms, n=${r.simulated_network_nearby.latencyMs.n})`,
    );
  }

  console.log("\n=== 2. Disjoint Subranges (getSliceMany / getSuffixMany) ===");
  for (const c of workloads.disjointSubranges.cases) {
    console.log(
      `  ${c.case.padEnd(24)} slices=${c.sliceRequests} | reqs/call=${c.rangeReadsPerCall} | fetched=${c.fetchedBytesPerCall} B | useful=${c.usefulBytesPerCall} B | amp=${c.readAmplification}x | p50=${c.latencyMs.p50}ms (mean=${c.latencyMs.mean}±${c.latencyMs.ci95}ms, n=${c.latencyMs.n})`,
    );
  }

  console.log("\n=== 3. Scans (getRange, 2-Level Directory) ===");
  const sc = workloads.scans;
  console.log(
    `  cluster_scan:     reqs=${sc.clusterScan.requests} | ${sc.clusterScan.throughputMBps} MB/s | cpu=${sc.clusterScan.cpuMs}ms | p50=${sc.clusterScan.latencyMs.p50}ms (n=${sc.clusterScan.latencyMs.n})`,
  );
  console.log(
    `  leaf_boundary:    reqs=${sc.leafBoundaryScan.requests} | emptyGap=${sc.leafBoundaryScan.emptyGapCount} | p50=${sc.leafBoundaryScan.latencyMs.p50}ms (n=${sc.leafBoundaryScan.latencyMs.n})`,
  );
  console.log(
    `  sequential_sweep: windows=${sc.sequentialSweep.windows} | reqs=${sc.sequentialSweep.requests} | ${sc.sequentialSweep.throughputMBps} MB/s (${sc.sequentialSweep.entriesPerSec} entries/s) | cpu=${sc.sequentialSweep.cpuMs}ms | heapDelta=${(sc.sequentialSweep.heapDeltaBytes / 1024).toFixed(1)} KiB`,
  );
  console.log(
    `  eviction_press:   reqs=${sc.repeatedEvictionPressure.requests} | hits=${sc.repeatedEvictionPressure.cacheStats.hits} misses=${sc.repeatedEvictionPressure.cacheStats.misses} evictions=${sc.repeatedEvictionPressure.cacheStats.evictions} | cpu=${sc.repeatedEvictionPressure.cpuMs}ms`,
  );

  console.log("\n=== 4. Concurrent Reads (Shared, Independent, Cancellation, ETag Retry) ===");
  const cc = workloads.concurrentReads;
  console.log(
    `  shared_reader (c=${cc.concurrency}):   reqs=${cc.sharedReader.requests} | saved=${cc.independentReaders.inFlightReadsSavedBySharedReader} reqs vs cold independent | p50=${cc.sharedReader.latencyMs.p50}ms p95=${cc.sharedReader.latencyMs.p95}ms (n=${cc.sharedReader.latencyMs.n}) | isolation=PASS`,
  );
  console.log(
    `  independent (c=${cc.concurrency}):     coldReqs=${cc.independentReaders.coldWaveRequests} warmReqs=${cc.independentReaders.warmWaveRequests} | warm p50=${cc.independentReaders.warmLatencyMs.p50}ms p95=${cc.independentReaders.warmLatencyMs.p95}ms`,
  );
  console.log(
    `  cancellation:          abortedRejected=${cc.cancellation.abortedRejected}/4 | liveSucceeded=${cc.cancellation.liveSucceeded}/4 | isolation=PASS`,
  );
  console.log(
    `  etag_rotation_retry:   staleCallbacks=${cc.etagRotationRetry.staleCallbacks} | bypassReads=${cc.etagRotationRetry.bypassReads} | reqsAfterSwap=${cc.etagRotationRetry.totalRequestsAfterSwap} | gen2Parity=PASS`,
  );

  console.log("\n=== 5. Archive Builds (Whole, Indexed 2L, Precompressed, Disk Spooling) ===");
  const ab = workloads.archiveBuilds;
  console.log(
    `  mode0_whole:           size=${(ab.mode0Whole.archiveBytes / 1024).toFixed(2)} KiB | p50=${ab.mode0Whole.buildMs.p50}ms (mean=${ab.mode0Whole.buildMs.mean}±${ab.mode0Whole.buildMs.ci95}ms, n=${ab.mode0Whole.buildMs.n}) | verify=PASS`,
  );
  console.log(
    `  mode1_indexed_2level:  size=${(ab.mode1Indexed2Level.archiveBytes / 1024).toFixed(1)} KiB | leafDirs=${(ab.mode1Indexed2Level.leafDirsLength / 1024).toFixed(1)} KiB | peakRSS=${(ab.mode1Indexed2Level.peakRssBytes / (1024 * 1024)).toFixed(1)} MiB | p50=${ab.mode1Indexed2Level.buildMs.p50}ms (n=${ab.mode1Indexed2Level.buildMs.n}) | verify=PASS`,
  );
  console.log(
    `  precompressed_vs_raw:  raw p50=${ab.precompressedVsRaw.rawBuildMs.p50}ms vs precompressed p50=${ab.precompressedVsRaw.precompressedBuildMs.p50}ms (n=${ab.precompressedVsRaw.precompressedBuildMs.n}) | verify=PASS`,
  );
  console.log(
    `  disk_spooled_write:    size=${(ab.diskSpooledWrite.archiveBytes / 1024).toFixed(1)} KiB | peakTemp=${(ab.diskSpooledWrite.peakTempDiskBytes / 1024).toFixed(1)} KiB | peakRSS=${(ab.diskSpooledWrite.peakRssBytes / (1024 * 1024)).toFixed(1)} MiB | leftover=${ab.diskSpooledWrite.leftoverTempFiles} | p50=${ab.diskSpooledWrite.buildMs.p50}ms (n=${ab.diskSpooledWrite.buildMs.n}) | verify=PASS`,
  );
  console.log(`\nParity check across all 5 workloads: ${report.parityPassed ? "PASS" : "FAIL"}`);
}

async function main() {
  const cli = parseArgs(process.argv.slice(2));
  const tStart = performance.now();

  const randomAndNearby = await benchRandomAndNearby(cli.seed, cli.quick);
  const disjointSubranges = await benchDisjointSubranges(cli.seed, cli.quick);
  const scans = await benchScans(cli.seed, cli.quick);
  const concurrentReads = await benchConcurrency(cli.seed, cli.quick);
  const archiveBuilds = await benchArchiveBuilds(cli.seed, cli.quick);

  const report = {
    schema: "hexpack-bench/2",
    parityPassed: true,
    meta: {
      generatedAt: new Date().toISOString(),
      seed: cli.seed,
      quick: cli.quick,
      nodeVersion: process.version,
      platform: platform(),
      arch: arch(),
      cpuModel: cpus()[0]?.model ?? "unknown CPU",
      totalDurationMs: Number((performance.now() - tStart).toFixed(1)),
    },
    workloads: {
      randomAndNearby,
      disjointSubranges,
      scans,
      concurrentReads,
      archiveBuilds,
    },
  };

  if (cli.outPath) {
    writeFileSync(cli.outPath, `${JSON.stringify(report, null, 2)}\n`);
  }
  if (cli.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printHumanSummary(report);
  }
}

await main();
