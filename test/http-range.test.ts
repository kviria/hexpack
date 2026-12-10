import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  encodePack,
  fetchSource,
  HexPackReader,
  InvalidPackError,
  NetworkError,
  StalePackError,
  type PackEntryInput,
} from "../src/index.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

interface ServerState {
  files: Map<string, { bytes: Uint8Array; etag: string }>;
  force200: boolean;
  delayMs: number;
  requestCount: number;
  rangeHeaders: string[];
}

function createRangeTestServer() {
  const state: ServerState = {
    files: new Map(),
    force200: false,
    delayMs: 0,
    requestCount: 0,
    rangeHeaders: [],
  };

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const respond = () => {
      state.requestCount += 1;
      const path = (req.url ?? "/").split("?")[0]!;
      const file = state.files.get(path);
      if (!file) {
        res.writeHead(404);
        res.end("Not Found");
        return;
      }

      const ifMatch = req.headers["if-match"];
      if (typeof ifMatch === "string" && ifMatch !== file.etag) {
        res.writeHead(412, { ETag: file.etag });
        res.end();
        return;
      }

      const rangeHeader = req.headers.range;
      if (typeof rangeHeader === "string") {
        state.rangeHeaders.push(rangeHeader);
      }

      if (state.force200 || typeof rangeHeader !== "string") {
        res.writeHead(200, {
          "Content-Length": String(file.bytes.byteLength),
          ETag: file.etag,
        });
        res.end(Buffer.from(file.bytes));
        return;
      }

      const match = /^bytes=(\d+)-(\d+)$/.exec(rangeHeader);
      if (!match || !match[1] || !match[2]) {
        res.writeHead(416);
        res.end();
        return;
      }

      const start = Number(match[1]);
      const requestedEnd = Number(match[2]);
      if (start >= file.bytes.byteLength) {
        res.writeHead(416, { "Content-Range": `bytes */${file.bytes.byteLength}` });
        res.end();
        return;
      }

      const end = Math.min(file.bytes.byteLength - 1, requestedEnd);
      const slice = file.bytes.subarray(start, end + 1);
      res.writeHead(206, {
        "Content-Range": `bytes ${start}-${end}/${file.bytes.byteLength}`,
        "Content-Length": String(slice.byteLength),
        ETag: file.etag,
        "Accept-Ranges": "bytes",
      });
      res.end(Buffer.from(slice));
    };

    if (state.delayMs > 0) {
      setTimeout(respond, state.delayMs);
    } else {
      respond();
    }
  });

  return { server, state };
}

describe("Real HTTP Range integration (RFC 9110)", () => {
  const { server, state } = createRangeTestServer();
  let baseUrl = "";
  let mode0Bytes: Uint8Array;
  let mode1Bytes: Uint8Array;
  let mode1V2Bytes: Uint8Array;
  let twoLevelBytes: Uint8Array;

  beforeAll(async () => {
    // Mode 0 small pack (< 128 KiB)
    mode0Bytes = await encodePack(
      Array.from({ length: 20 }, (_, i) => ({
        key: 1000n + BigInt(i),
        value: enc.encode(`mode0-value-${i}`),
      })),
    );

    // Mode 1 dense urban Hilbert-clustered pack (> 128 KiB)
    const denseEntries: PackEntryInput[] = [];
    for (let y = 0; y < 20; y += 1) {
      for (let x = 0; x < 20; x += 1) {
        const idx = y * 20 + x;
        // Deterministic pseudo-random incompressible payload ~600B each so total > 240 KiB
        const payload = new Uint8Array(600);
        let seed = (idx + 1) * 2654435761;
        for (let b = 0; b < payload.length; b += 1) {
          seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
          payload[b] = seed >>> 24;
        }
        denseEntries.push({
          key: 0x892830828000000n + BigInt(idx * 97),
          value: payload,
          coord: [37.75 + y * 0.001, -122.45 + x * 0.001],
        });
      }
    }
    mode1Bytes = await encodePack(denseEntries, {
      wholePackMaxBytes: 128 * 1024,
      internalCompression: "gzip",
      payloadCompression: "none",
    });

    // Replacement v2 archive for stale ETag test
    mode1V2Bytes = await encodePack(
      denseEntries.map((e, i) => ({
        ...e,
        value: enc.encode(`v2-replaced-${i}-${"z".repeat(450)}`),
      })),
      {
        wholePackMaxBytes: 128 * 1024,
        internalCompression: "gzip",
        payloadCompression: "none",
      },
    );

    // 2-level Root + Leaf Mode 1 archive
    const bigEntries: PackEntryInput[] = Array.from({ length: 1200 }, (_, i) => ({
      key: 0x892830000000000n + BigInt(i * 53),
      value: enc.encode(`leaf-val-${i}-${"q".repeat(160)}`),
      coord: [37.0 + (i % 40) * 0.005, -122.0 + Math.floor(i / 40) * 0.005],
    }));
    twoLevelBytes = await encodePack(bigEntries, {
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 512,
      leafTargetEntries: 128,
      internalCompression: "gzip",
      payloadCompression: "none",
    });

    state.files.set("/mode0.hpk", { bytes: mode0Bytes, etag: '"m0-v1"' });
    state.files.set("/mode1.hpk", { bytes: mode1Bytes, etag: '"m1-v1"' });
    state.files.set("/twolevel.hpk", { bytes: twoLevelBytes, etag: '"tl-v1"' });

    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  it("fetches Mode 0 archive in exactly 1 cold HTTP GET and 0 warm GETs", async () => {
    state.requestCount = 0;
    state.force200 = false;
    state.delayMs = 0;

    const reader = HexPackReader.fromUrl(`${baseUrl}/mode0.hpk`);
    const r1 = await reader.get(1005n);
    expect(dec.decode(r1.value!)).toBe("mode0-value-5");
    expect(r1.stats.httpRequests).toBe(1);
    expect(state.requestCount).toBe(1);

    const r2 = await reader.getMany([1000n, 1019n, 9999n]);
    expect(r2.stats.httpRequests).toBe(0);
    expect(state.requestCount).toBe(1);
    expect(dec.decode(r2.values.get(1019n)!)).toBe("mode0-value-19");
    expect(r2.values.get(9999n)).toBeNull();
  });

  it("fetches Mode 1 Hilbert-clustered neighborhood in <= 2 cold GETs and 1 warm GET", async () => {
    state.requestCount = 0;
    state.force200 = false;
    state.delayMs = 0;

    // Pick a tight 2x2 neighborhood deep in the archive (far past first 128 KiB prefetch).
    const keys = [
      0x892830828000000n + BigInt((15 * 20 + 15) * 97),
      0x892830828000000n + BigInt((15 * 20 + 16) * 97),
      0x892830828000000n + BigInt((16 * 20 + 15) * 97),
      0x892830828000000n + BigInt((16 * 20 + 16) * 97),
    ];

    const reader = HexPackReader.fromUrl(`${baseUrl}/mode1.hpk`, {
      prefetchBytes: 16 * 1024, // header + rootDir only, forces GET #2 for data
    });

    const cold = await reader.getMany(keys, { maxGapBytes: 8 * 1024, maxRequests: 1 });
    expect(cold.stats.mode).toBe(1);
    expect(cold.stats.httpRequests).toBe(2);
    expect(state.requestCount).toBe(2);
    for (const k of keys) {
      expect(cold.values.get(k)?.byteLength).toBe(600);
    }

    // Warm read for another neighborhood: 1 GET (rootDir already cached!)
    const warm = await reader.getMany(
      [
        0x892830828000000n + BigInt((18 * 20 + 18) * 97),
        0x892830828000000n + BigInt((18 * 20 + 19) * 97),
      ],
      { maxGapBytes: 8 * 1024, maxRequests: 1 },
    );
    expect(warm.stats.httpRequests).toBe(1);
    expect(state.requestCount).toBe(3);
  });

  it("fetches 2-level Root + Leaf Mode 1 archive in <= 3 cold GETs", async () => {
    state.requestCount = 0;
    state.force200 = false;
    state.delayMs = 0;

    const reader = HexPackReader.fromUrl(`${baseUrl}/twolevel.hpk`, {
      prefetchBytes: 1024, // only header + rootDir
    });
    const targetKey = 0x892830000000000n + BigInt(1150 * 53);
    const res = await reader.get(targetKey);
    expect(dec.decode(res.value!)).toContain("leaf-val-1150");
    expect(res.stats.httpRequests).toBeLessThanOrEqual(3);
  });

  it("falls back seamlessly when a static server ignores Range and responds 200 OK", async () => {
    state.requestCount = 0;
    state.force200 = true;
    state.delayMs = 0;

    const reader = HexPackReader.fromUrl(`${baseUrl}/mode1.hpk`, { prefetchBytes: 16 * 1024 });
    const k1 = 0x892830828000000n + BigInt(350 * 97);
    const k2 = 0x892830828000000n + BigInt(12 * 97);

    const r1 = await reader.get(k1);
    expect(r1.value?.byteLength).toBe(600);
    expect(state.requestCount).toBe(1);

    const r2 = await reader.get(k2);
    expect(r2.value?.byteLength).toBe(600);
    expect(state.requestCount).toBe(1); // served from cached 200 OK full buffer

    state.force200 = false;
  });

  it("detects mid-read ETag mismatch (206), shrunk file (416), and HTTP 412 with StalePackError and recovers after reset()", async () => {
    state.force200 = false;
    state.delayMs = 0;

    // 1. Replacement with equal/larger archive -> HTTP 206 with mismatched ETag -> StalePackError
    const mode1SameSizeV2 = mode1Bytes.slice();
    state.files.set("/swap.hpk", { bytes: mode1Bytes, etag: '"swap-v1"' });
    const reader206 = HexPackReader.fromUrl(`${baseUrl}/swap.hpk`, { prefetchBytes: 16 * 1024 });
    await reader206.getHeader();
    expect(reader206.currentEtag).toBe('"swap-v1"');

    state.files.set("/swap.hpk", { bytes: mode1SameSizeV2, etag: '"swap-v2-same"' });
    const probeKey = 0x892830828000000n + BigInt(380 * 97);
    await expect(reader206.get(probeKey)).rejects.toThrow(StalePackError);

    // 2. Replacement with smaller archive -> HTTP 416 past new EOF -> StalePackError -> reset() recovers
    state.files.set("/swap.hpk", { bytes: mode1Bytes, etag: '"swap-v1"' });
    const reader416 = HexPackReader.fromUrl(`${baseUrl}/swap.hpk`, { prefetchBytes: 16 * 1024 });
    await reader416.getHeader();
    state.files.set("/swap.hpk", { bytes: mode1V2Bytes, etag: '"swap-v2-smaller"' });
    await expect(reader416.get(probeKey)).rejects.toThrow(StalePackError);

    reader416.reset();
    const recovered = await reader416.get(probeKey);
    expect(dec.decode(recovered.value!)).toContain("v2-replaced-380");
    expect(reader416.currentEtag).toBe('"swap-v2-smaller"');

    // 3. Conditional If-Match -> HTTP 412 Precondition Failed -> StalePackError
    state.files.set("/swap.hpk", { bytes: mode1Bytes, etag: '"swap-v1"' });
    const condReader = HexPackReader.fromUrl(`${baseUrl}/swap.hpk`, {
      prefetchBytes: 16 * 1024,
      conditionalRequests: true,
    });
    await condReader.getHeader();
    state.files.set("/swap.hpk", { bytes: mode1V2Bytes, etag: '"swap-v2-smaller"' });
    await expect(condReader.get(probeKey)).rejects.toThrow(StalePackError);
  });

  it("shares in-flight GET #1 across concurrent callers and isolates per-caller AbortSignal", async () => {
    state.requestCount = 0;
    state.force200 = false;
    state.delayMs = 40;

    const reader = HexPackReader.fromUrl(`${baseUrl}/mode0.hpk`);
    const abortA = new AbortController();

    const pA = reader.get(1001n, { signal: abortA.signal });
    const parallelPromises = Array.from({ length: 10 }, (_, i) => reader.get(1002n + BigInt(i)));

    // Abort only Caller A while GET #1 is in flight.
    setTimeout(() => abortA.abort(), 10);

    await expect(pA).rejects.toThrow(/abort/i);
    const settled = await Promise.all(parallelPromises);
    for (let i = 0; i < settled.length; i += 1) {
      expect(dec.decode(settled[i]!.value!)).toBe(`mode0-value-${2 + i}`);
    }
    // Exactly 1 HTTP GET #1 was fired despite 11 concurrent callers!
    expect(state.requestCount).toBe(1);

    state.delayMs = 0;
  });

  it("aborts underlying fetch when ALL concurrent singleflight waiters abort, and covers 404/500/bad-206/etag-ignore", async () => {
    // 1. When ALL callers sharing an in-flight GET #1 abort, the underlying fetch signal aborts too.
    let underlyingAborted = false;
    const abortingFetch: typeof globalThis.fetch = (_url, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          underlyingAborted = true;
          const err = new Error("Aborted");
          err.name = "AbortError";
          reject(err);
        });
      });

    const slowReader = HexPackReader.fromUrl("http://abort.test/pack.hpk", { fetch: abortingFetch });
    const c1 = new AbortController();
    const c2 = new AbortController();
    const p1 = slowReader.get(1n, { signal: c1.signal });
    const p2 = slowReader.get(2n, { signal: c2.signal });

    c1.abort();
    await expect(p1).rejects.toThrow(/abort/i);
    expect(underlyingAborted).toBe(false); // Caller 2 is still waiting!

    c2.abort();
    await expect(p2).rejects.toThrow(/abort/i);
    expect(underlyingAborted).toBe(true); // Last waiter aborted -> underlying fetch cancelled!

    // 2. HTTP 404 -> NetworkError(404)
    const missingReader = HexPackReader.fromUrl(`${baseUrl}/does-not-exist.hpk`);
    await expect(missingReader.get(1n)).rejects.toMatchObject({
      name: "NetworkError",
      status: 404,
    });

    // 3. HTTP 500 -> NetworkError(500)
    const err500Src = fetchSource("http://err.test/fail.hpk", {
      fetch: async () => new Response("boom", { status: 500 }),
    });
    await expect(err500Src.read(0, 96)).rejects.toMatchObject({
      name: "NetworkError",
      status: 500,
    });

    // 4. HTTP 206 with mismatched Content-Range start -> InvalidPackError
    const wrongStartSrc = fetchSource("http://err.test/bad-range.hpk", {
      fetch: async () =>
        new Response(new Uint8Array(10), {
          status: 206,
          headers: { "Content-Range": "bytes 50-59/1000" },
        }),
    });
    await expect(wrongStartSrc.read(0, 10)).rejects.toThrow(InvalidPackError);

    // 5. etagValidation: "ignore" tolerates ETag changes on same-layout archive without throwing
    const copyV1 = mode1Bytes.slice();
    state.files.set("/ignore-etag.hpk", { bytes: mode1Bytes, etag: '"ig-v1"' });
    const ignoreReader = HexPackReader.fromUrl(`${baseUrl}/ignore-etag.hpk`, {
      prefetchBytes: 16 * 1024,
      etagValidation: "ignore",
    });
    await ignoreReader.getHeader();
    state.files.set("/ignore-etag.hpk", { bytes: copyV1, etag: '"ig-v2"' });
    const okRes = await ignoreReader.get(0x892830828000000n + BigInt(380 * 97));
    expect(okRes.value?.byteLength).toBe(600);
    expect(NetworkError).toBeDefined();
  });
});
