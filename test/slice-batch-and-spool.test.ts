import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { open } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

import {
  compressBytes,
  encodePack,
  fetchSource,
  HexPackCache,
  HexPackError,
  HexPackReader,
  MODE_INDEXED,
  MODE_WHOLE,
  NetworkError,
  StalePackError,
  type ByteRangeReadOptions,
  type ByteRangeResponse,
  type ByteSource,
  type PackEntryInput,
} from "../src/index.js";
import { fileSource, writePackFile, writePackHandle } from "../src/node.js";

const enc = new TextEncoder();
const dec = new TextDecoder();
const CLI_PATH = resolve("bin/hexpack.mjs");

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
  bypassCache?: boolean | undefined;
}

function makeMeteredSource(
  getState: () => { bytes: Uint8Array; etag?: string },
): { source: ByteSource; calls: MeteredCall[] } {
  const calls: MeteredCall[] = [];
  const source: ByteSource = {
    async read(
      offset: number,
      length: number,
      opts?: ByteRangeReadOptions,
    ): Promise<ByteRangeResponse> {
      calls.push({ offset, length, bypassCache: opts?.bypassCache });
      const { bytes, etag } = getState();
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

describe("fetchSource bypassCache and edge-runtime fallback", () => {
  it("sets RequestInit.cache='reload' on bypassCache without extra CORS headers and heals via retryOnStale", async () => {
    const v1 = await encodePack(
      [
        { key: 1n, value: makePatternBytes(4096, 1) },
        { key: 2n, value: makePatternBytes(4096, 2) },
      ],
      { wholePackMaxBytes: 0, payloadCompression: "none" },
    );
    const v2 = await encodePack(
      [
        { key: 1n, value: makePatternBytes(4096, 11) },
        { key: 2n, value: makePatternBytes(4096, 22) },
      ],
      { wholePackMaxBytes: 0, payloadCompression: "none" },
    );

    let active = { bytes: v1, etag: '"http-v1"' };
    const seenInits: Array<{ cache?: RequestCache | undefined; hasCacheControlHeader: boolean }> = [];

    const mockFetch: typeof globalThis.fetch = async (_input, init) => {
      const headers = new Headers(init?.headers);
      seenInits.push({
        cache: init?.cache,
        hasCacheControlHeader: headers.has("cache-control"),
      });
      const range = headers.get("range")!;
      const m = /^bytes=(\d+)-(\d+)$/.exec(range)!;
      const start = Number(m[1]);
      const end = Math.min(active.bytes.byteLength - 1, Number(m[2]));
      const slice = active.bytes.subarray(start, end + 1);
      return new Response(slice.slice(), {
        status: 206,
        headers: {
          "Content-Range": `bytes ${start}-${end}/${active.bytes.byteLength}`,
          ETag: active.etag,
        },
      });
    };

    const reader = HexPackReader.fromUrl("https://cdn.example.test/tiles.hpk", {
      fetch: mockFetch,
      prefetchBytes: 256,
      retryOnStale: true,
    });

    const r1 = await reader.get(1n);
    expect(r1.value).toEqual(makePatternBytes(4096, 1));
    expect(seenInits.every((i) => i.cache === undefined)).toBe(true);

    active = { bytes: v2, etag: '"http-v2"' };
    const beforeSwap = seenInits.length;
    const r2 = await reader.get(2n);
    expect(r2.value).toEqual(makePatternBytes(4096, 22));
    expect(reader.currentEtag).toBe('"http-v2"');

    const retryCalls = seenInits.slice(beforeSwap).filter((i) => i.cache === "reload");
    expect(retryCalls.length).toBeGreaterThanOrEqual(2);
    expect(seenInits.every((i) => !i.hasCacheControlHeader)).toBe(true);
  });

  it("falls back cleanly when a runtime rejects RequestInit.cache but never double-fetches network TypeErrors", async () => {
    const payload = makePatternBytes(128, 7);
    let calls = 0;
    const workerLikeFetch: typeof globalThis.fetch = async (_input, init) => {
      calls += 1;
      if (init?.cache === "reload") {
        throw new TypeError("Unsupported cache mode: reload");
      }
      return new Response(payload.slice(), {
        status: 206,
        headers: {
          "Content-Range": `bytes 0-${payload.byteLength - 1}/${payload.byteLength}`,
          ETag: '"w1"',
        },
      });
    };

    const src = fetchSource("https://edge.example.test/a.hpk", { fetch: workerLikeFetch });
    const res = await src.read(0, 128, { bypassCache: true });
    expect(res.bytes).toEqual(payload);
    expect(calls).toBe(2);

    // Genuine network failure must NOT double-fetch.
    let netCalls = 0;
    const brokenFetch: typeof globalThis.fetch = async () => {
      netCalls += 1;
      throw new TypeError("fetch failed");
    };
    const netSrc = fetchSource("https://down.example.test/a.hpk", { fetch: brokenFetch });
    await expect(netSrc.read(0, 128, { bypassCache: true })).rejects.toThrow(NetworkError);
    expect(netCalls).toBe(1);
  });
});

describe("keys() and streamMany() retryOnStale self-healing", () => {
  it("recovers keys() and streamMany() in 1 shot when stale cache is detected before first yield", async () => {
    const mkEntries = (prefix: string, count: number): PackEntryInput[] =>
      Array.from({ length: count }, (_, i) => ({
        key: 0x892830000000000n + BigInt(i * 131 + ((i * 37) % 97)),
        value: enc.encode(`${prefix}-${i}-${"x".repeat(80 + ((i * 29) % 140))}`),
      }));

    const opts = {
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 128,
      leafTargetEntries: 32,
      payloadCompression: "none" as const,
    };
    const v1 = await encodePack(mkEntries("v1", 260), opts);
    const v2 = await encodePack(mkEntries("v2", 260), opts);

    let active = { bytes: v1, etag: '"g1"' };
    const sharedCache = new HexPackCache(4 * 1024 * 1024);
    const { source, calls } = makeMeteredSource(() => active);

    // Warm root directory under v1 (small prefetch leaves leaf dirs & payloads remote).
    const warmReader = HexPackReader.fromSource(source, {
      cache: sharedCache,
      cacheKey: "gen.hpk",
      prefetchBytes: 256,
    });
    const h = await warmReader.getHeader();
    expect(h.hasLeafDirs).toBe(true);

    // Hot-swap remote archive to v2 before keys() runs.
    active = { bytes: v2, etag: '"g2"' };
    const staleEvents: unknown[] = [];
    const keysReader = HexPackReader.fromSource(source, {
      cache: sharedCache,
      cacheKey: "gen.hpk",
      prefetchBytes: 256,
      retryOnStale: true,
      onStale: (err) => {
        staleEvents.push(err);
      },
    });
    const enumerated: bigint[] = [];
    for await (const k of keysReader.keys()) {
      enumerated.push(k);
    }
    expect(enumerated.length).toBe(260);
    expect(enumerated[0]).toBe(0x892830000000000n);
    const lastKey = enumerated[259]!;
    expect(keysReader.currentEtag).toBe('"g2"');
    expect(staleEvents.length).toBe(1);

    // Now test streamMany() with a mixed [missingKey, presentKey1, presentKey2] batch across hot-swap to v3!
    const v3 = await encodePack(mkEntries("v3", 260), opts);
    active = { bytes: v3, etag: '"g3"' };
    const callsBeforeStream = calls.length;
    const streamReader = HexPackReader.fromSource(source, {
      cache: sharedCache,
      cacheKey: "gen.hpk",
      prefetchBytes: 256,
      retryOnStale: true,
      onStale: (err) => {
        staleEvents.push(err);
      },
    });
    const streamed = new Map<bigint, string | null>();
    for await (const item of streamReader.streamMany([999999n, 0x892830000000000n, lastKey])) {
      expect(streamed.has(item.key)).toBe(false);
      streamed.set(item.key, item.value ? dec.decode(item.value) : null);
    }
    expect(streamed.get(999999n)).toBeNull();
    expect(streamed.get(0x892830000000000n)).toContain("v3-0-");
    expect(streamed.get(lastKey)).toContain("v3-259-");
    expect(streamReader.currentEtag).toBe('"g3"');
    expect(staleEvents.length).toBe(2);
    expect(calls.slice(callsBeforeStream).some((c) => c.bypassCache === true)).toBe(true);
  });

  it("throws StalePackError without mixing versions if archive swaps mid-stream after yielding", async () => {
    const mk = (tag: string) =>
      encodePack(
        Array.from({ length: 40 }, (_, i) => ({
          key: BigInt(i),
          value: enc.encode(`${tag}-${i}-${"a".repeat(2000)}`),
        })),
        { wholePackMaxBytes: 0, payloadCompression: "none" },
      );
    const v1 = await mk("v1");
    const v2 = await mk("v2");
    let active = { bytes: v1, etag: '"m1"' };
    const { source } = makeMeteredSource(() => active);

    const reader = HexPackReader.fromSource(source, {
      prefetchBytes: 256,
      retryOnStale: true,
      rangePlan: { maxGapBytes: 0, maxSpanBytes: 2500, maxRequests: 10 },
    });

    const seen: bigint[] = [];
    await expect(async () => {
      for await (const item of reader.streamMany([0n, 39n])) {
        seen.push(item.key);
        // Hot-swap AFTER first span has already been yielded -> must NOT silently mix v1 + v2!
        active = { bytes: v2, etag: '"m2"' };
      }
    }).rejects.toThrow(StalePackError);
    expect(seen).toEqual([0n]);
  });
});

describe("getSliceMany() and getSuffixMany() batched sub-range reads", () => {
  it("coalesces multi-key and multi-slice requests identically across Mode 0 and Mode 1 with isolation and stale healing", async () => {
    const p1 = makePatternBytes(8_000, 101);
    const p2 = makePatternBytes(8_000, 202);
    const p3 = makePatternBytes(120, 303);

    const entries: PackEntryInput[] = [
      { key: 10n, value: p1, coord: [37.78, -122.41] },
      { key: 20n, value: p2, coord: [37.7801, -122.4101] },
      { key: 30n, value: p3, coord: [37.7802, -122.4102] },
    ];

    const m0 = await encodePack(entries, {
      wholePackMaxBytes: 128 * 1024,
      payloadCompression: "none",
    });
    const m1 = await encodePack(entries, {
      wholePackMaxBytes: 0,
      payloadCompression: "none",
    });

    for (const [label, archive] of [
      ["Mode 0", m0],
      ["Mode 1", m1],
    ] as const) {
      const { source, calls } = makeMeteredSource(() => ({ bytes: archive, etag: '"s1"' }));
      const reader = HexPackReader.fromSource(source, { prefetchBytes: 256 });
      await reader.getHeader();
      const callsAfterOpen = calls.length;

      // Batch: two disjoint slices of key 10, duplicate slice of key 10, suffix of key 20,
      // clamped suffix of key 30, zero-length slice, and absent key 999.
      const batch = await reader.getSliceMany(
        [
          { key: 10n, offset: 100, length: 64 },
          { key: 10n, offset: -48, length: 48 },
          { key: 10n, offset: 100, length: 64 }, // duplicate span
          { key: 20n, offset: -32, length: 32 },
          { key: 30n, offset: -500, length: 500 }, // clamped to full 120B
          { key: 30n, offset: 10, length: 0 },
          { key: 999n, offset: 0, length: 16 },
        ],
        { maxGapBytes: 32 * 1024, maxRequests: 4 },
      );

      expect(batch.slices.length, label).toBe(7);
      expect(batch.slices[0]!.value, label).toEqual(p1.subarray(100, 164));
      expect(batch.slices[0]!.sliceOffset, label).toBe(100);
      expect(batch.slices[0]!.entryLength, label).toBe(8_000);
      expect(batch.slices[1]!.value, label).toEqual(p1.subarray(8_000 - 48));
      expect(batch.slices[2]!.value, label).toEqual(p1.subarray(100, 164));
      expect(batch.slices[3]!.value, label).toEqual(p2.subarray(8_000 - 32));
      expect(batch.slices[4]!.value, label).toEqual(p3);
      expect(batch.slices[4]!.sliceOffset, label).toBe(0);
      expect(batch.slices[5]!.value, label).toEqual(new Uint8Array(0));
      expect(batch.slices[6]!.value, label).toBeNull();
      expect(batch.slices[6]!.entryLength, label).toBeNull();

      // Caller mutation isolation across deduplicated slices [0] and [2]
      const slice0 = batch.slices[0]!.value!;
      slice0[0] = (slice0[0]! ^ 0xff) & 0xff;
      expect(batch.slices[2]!.value![0]).toBe(p1[100]);

      if (label === "Mode 1") {
        // Coalesced all 4 remote slices across 3 keys into a single HTTP Range GET!
        expect(calls.length - callsAfterOpen).toBe(1);
        expect(batch.stats.httpRequests).toBe(1);
        expect(batch.stats.spansRequested).toBe(1);
      }

      // getSuffixMany convenience wrapper
      const suffixes = await reader.getSuffixMany([10n, 20n, 30n, 999n], 64);
      expect(suffixes.slices.map((s) => s.key)).toEqual([10n, 20n, 30n, 999n]);
      expect(suffixes.slices[0]!.value).toEqual(p1.subarray(8_000 - 64));
      expect(suffixes.slices[1]!.value).toEqual(p2.subarray(8_000 - 64));
      expect(suffixes.slices[2]!.value).toEqual(p3.subarray(120 - 64));
      expect(suffixes.slices[3]!.value).toBeNull();
    }

    // Rejects compressed Mode 1 archives and invalid arguments
    const gzArchive = await encodePack([{ key: 1n, value: enc.encode("hello") }], {
      wholePackMaxBytes: 0,
      payloadCompression: "gzip",
    });
    const gzReader = HexPackReader.fromBytes(gzArchive);
    await expect(gzReader.getSliceMany([{ key: 1n, offset: 0, length: 4 }])).rejects.toThrow(
      HexPackError,
    );
    await expect(gzReader.getSuffixMany([1n], -1)).rejects.toThrow(HexPackError);
  });
});

describe("header.directoryEndOffset and CLI inspect display", () => {
  it("reports exact directoryEndOffset across Mode 0, 1-level Mode 1, and 2-level Mode 1 for 1-GET prefetch", async () => {
    const m0 = await encodePack([{ key: 1n, value: enc.encode("m0") }], {
      metadata: { kind: "m0" },
    });
    const m0Header = await HexPackReader.fromBytes(m0).getHeader();
    expect(m0Header.directoryEndOffset).toBe(m0Header.totalArchiveBytes);

    const m1OneLevel = await encodePack(
      Array.from({ length: 30 }, (_, i) => ({
        key: BigInt(i),
        value: makePatternBytes(512, i),
      })),
      { wholePackMaxBytes: 0, metadata: { kind: "1L" } },
    );
    const h1 = await HexPackReader.fromBytes(m1OneLevel).getHeader();
    expect(h1.hasLeafDirs).toBe(false);
    expect(h1.directoryEndOffset).toBe(h1.rootDirOffset + h1.rootDirLength);
    expect(h1.directoryEndOffset).toBe(h1.dataOffset);

    const m1TwoLevelEntries = Array.from({ length: 400 }, (_, i) => ({
      key: 0x892830000000000n + BigInt(i * 193 + ((i * 53) % 127)),
      value: makePatternBytes(120 + ((i * 73) % 300), i),
    }));
    const m1TwoLevel = await encodePack(m1TwoLevelEntries, {
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 128,
      leafTargetEntries: 40,
    });
    const h2 = await HexPackReader.fromBytes(m1TwoLevel).getHeader();
    expect(h2.hasLeafDirs).toBe(true);
    expect(h2.directoryEndOffset).toBe(h2.leafDirsOffset + h2.leafDirsLength);
    expect(h2.directoryEndOffset).toBe(h2.dataOffset);

    // Using prefetchBytes = directoryEndOffset guarantees strictly 1 cold GET for directory lookups across all leaves!
    const { source, calls } = makeMeteredSource(() => ({ bytes: m1TwoLevel, etag: '"d1"' }));
    const reader = HexPackReader.fromSource(source, { prefetchBytes: h2.directoryEndOffset });
    const firstK = m1TwoLevelEntries[0]!.key;
    const midK = m1TwoLevelEntries[200]!.key;
    const lastK = m1TwoLevelEntries[399]!.key;
    const loc = await reader.locateMany([firstK, midK, lastK]);
    expect(loc.locations.get(lastK)).not.toBeNull();
    expect(calls.length).toBe(1);

    // CLI inspect displays directoryEndOffset in text and JSON
    const dir = mkdtempSync(join(tmpdir(), "hexpack-dir-end-"));
    try {
      const p = join(dir, "two.hpk");
      writeFileSync(p, m1TwoLevel);
      const out = execFileSync(process.execPath, [CLI_PATH, "inspect", p], { encoding: "utf8" });
      expect(out).toContain("Dir prefetch:");
      const json = JSON.parse(
        execFileSync(process.execPath, [CLI_PATH, "inspect", p, "--json"], { encoding: "utf8" }),
      );
      expect(json.header.directoryEndOffset).toBe(h2.directoryEndOffset);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Node disk-spooled low-RAM writer (writePackFile / writePackHandle)", () => {
  it("produces bit-for-bit identical archives to encodePack across Hilbert 2-level, unclustered, dedup, non-dedup, precompressed, and >1 MiB blobs", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hexpack-spool-"));
    const spoolSubDir = mkdtempSync(join(dir, "tmp-"));

    try {
      // 1) Hilbert-clustered 2-level Mode 1 with dedup, consecutive RLE runs, metadata, >1 MiB blob, shuffled AsyncIterable
      const shared = makePatternBytes(400, 999);
      const bigBlob = makePatternBytes(1_150_000, 555);
      const hilbertEntries: PackEntryInput[] = [
        { key: 500n, value: shared, coord: [37.75, -122.45] },
        { key: 501n, value: shared, coord: [37.7501, -122.4501] },
        { key: 502n, value: shared, coord: [37.7502, -122.4502] },
        { key: 10n, value: bigBlob, coord: [37.71, -122.49] },
        { key: 15n, value: new Uint8Array(0), coord: [37.72, -122.48] },
        ...Array.from({ length: 140 }, (_, i) => ({
          key: 2000n + BigInt(((i * 37) % 140) * 13),
          value: makePatternBytes(300, i),
          coord: [37.7 + (i % 12) * 0.01, -122.4 + Math.floor(i / 12) * 0.01] as const,
        })),
      ];
      // Deliberately reverse input order to prove order-independence vs encodePack()
      const shuffledHilbert = [...hilbertEntries].reverse();
      const hilbertOpts = {
        wholePackMaxBytes: 0,
        rootDirBudgetBytes: 128,
        leafTargetEntries: 28,
        internalCompression: "gzip" as const,
        payloadCompression: "none" as const,
        metadata: { dataset: "spooled-hilbert", v: 1 },
      };

      const expectedHilbert = await encodePack(shuffledHilbert, hilbertOpts);
      async function* streamHilbert(): AsyncGenerator<PackEntryInput> {
        for (const e of shuffledHilbert) yield e;
      }

      const hilbertPath = join(dir, "hilbert-spooled.hpk");
      const hHeader = await writePackFile(hilbertPath, streamHilbert(), {
        ...hilbertOpts,
        spoolThresholdBytes: 1024,
        tempDir: spoolSubDir,
      });
      const actualHilbert = readFileSync(hilbertPath);
      expect(Buffer.compare(actualHilbert, Buffer.from(expectedHilbert))).toBe(0);
      expect(hHeader.hasLeafDirs).toBe(true);
      expect(hHeader.mode).toBe(MODE_INDEXED);
      expect(readdirSync(spoolSubDir)).toEqual([]);

      // Deep verify via fileSource
      const src = fileSource(hilbertPath);
      try {
        const rep = await HexPackReader.fromSource(src).verify({ deep: true });
        expect(rep.valid).toBe(true);
        expect(rep.verifiedEntries).toBe(hilbertEntries.length);
      } finally {
        await src.close();
      }

      // 2) Unclustered (no coords) gzip-compressed Mode 1 with deduplicate: true AND deduplicate: false
      const unclustered: PackEntryInput[] = [
        { key: 300n, value: enc.encode("repeat-payload-".repeat(20)) },
        { key: 100n, value: enc.encode("repeat-payload-".repeat(20)) },
        { key: 200n, value: enc.encode("unique-b-".repeat(25)) },
        { key: 50n, value: enc.encode("unique-a-".repeat(25)) },
      ];
      for (const deduplicate of [true, false]) {
        const opts = {
          wholePackMaxBytes: 0,
          internalCompression: "gzip" as const,
          payloadCompression: "gzip" as const,
          deduplicate,
        };
        const expected = await encodePack(unclustered, opts);
        const outPath = join(dir, `unclustered-${String(deduplicate)}.hpk`);
        await writePackFile(outPath, unclustered, {
          ...opts,
          spoolThresholdBytes: 128,
          tempDir: spoolSubDir,
        });
        expect(Buffer.compare(readFileSync(outPath), Buffer.from(expected))).toBe(0);
        expect(readdirSync(spoolSubDir)).toEqual([]);
      }

      // 3) Mixed precompressed + raw entries (same bytes with different precompressed flags must NOT cross-dedup)
      const rawA = enc.encode("precompressed-spooled-".repeat(15));
      const gzA = await compressBytes(rawA, "gzip");
      const mixed: PackEntryInput[] = [
        { key: 20n, value: gzA, precompressed: true },
        { key: 10n, value: gzA, precompressed: false },
        { key: 30n, value: enc.encode("other-raw-".repeat(20)), precompressed: false },
      ];
      const expectedMixed = await encodePack(mixed, { payloadCompression: "gzip" });
      const mixedPath = join(dir, "mixed-spooled.hpk");
      const fh = await open(mixedPath, "w");
      try {
        await writePackHandle(fh, mixed, {
          payloadCompression: "gzip",
          spoolThresholdBytes: 32,
          tempDir: spoolSubDir,
        });
      } finally {
        await fh.close();
      }
      expect(Buffer.compare(readFileSync(mixedPath), Buffer.from(expectedMixed))).toBe(0);
      expect(readdirSync(spoolSubDir)).toEqual([]);

      // 4) Mode 0 is preserved even when spoolThresholdBytes is tiny
      const tinyPath = join(dir, "tiny-m0.hpk");
      const tinyHeader = await writePackFile(
        tinyPath,
        [
          { key: 1n, value: enc.encode("small-1") },
          { key: 2n, value: enc.encode("small-2") },
        ],
        { wholePackMaxBytes: 128 * 1024, spoolThresholdBytes: 4, tempDir: spoolSubDir },
      );
      expect(tinyHeader.mode).toBe(MODE_WHOLE);
      expect(readdirSync(spoolSubDir)).toEqual([]);

      // 5) Fail-safe: duplicate key detected AFTER spooling activates must clean up temp file AND preserve target!
      const guardPath = join(dir, "guard.hpk");
      const sentinel = Buffer.from("KEEP-ME-INTACT");
      writeFileSync(guardPath, sentinel);
      await expect(
        writePackFile(
          guardPath,
          [
            { key: 1n, value: makePatternBytes(2048, 1) },
            { key: 2n, value: makePatternBytes(2048, 2) },
            { key: 1n, value: makePatternBytes(2048, 3) }, // duplicate key after spool activation
          ],
          { wholePackMaxBytes: 0, spoolThresholdBytes: 512, tempDir: spoolSubDir },
        ),
      ).rejects.toThrow(HexPackError);
      expect(readFileSync(guardPath)).toEqual(sentinel);
      expect(readdirSync(spoolSubDir)).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
