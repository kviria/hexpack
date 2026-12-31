# @kviria/hexpack

Zero-dependency single-file binary archive format (`HPK1` v1 + `HPK2` v2), encoder, HTTP Range reader, Hilbert solid-block packer, shared compression dictionary engine, layered overlay reader, zero-recompress splicer, serverless IVF vector index, and CLI inspector for discrete `uint64` (H3 / S2 / Quadkey) and UTF-8/byte string key-value lookups in TypeScript.

Built on pure Web Standards (`CompressionStream`, `DecompressionStream`, `fetch`, `Uint8Array`, `BigInt`) with zero external dependencies, zero native addons, and zero `node:*` imports in the core entrypoint — verified in **Node.js `>= 20`**, **modern browsers**, and **request-isolated edge workers**, with optional zero-dependency `node:zlib` Brotli / Deflate+Dict / Zstd+Dict codecs exported from `@kviria/hexpack/node`.

---

## Why `@kviria/hexpack`?

Static object storage (S3, GCS, CDNs, static HTTP servers) can serve massive spatial datasets with zero database servers using HTTP Range requests (`206 Partial Content`), but existing cloud-native geo formats each target a different access pattern:

| Format | Primary Access Pattern | Where `hexpack` differs |
|---|---|---|
| **PMTiles v3** | Slippy-map `Z/X/Y` raster/vector tiles | `hexpack` indexes arbitrary `uint64` keys (H3, S2, Quadkey), supports multi-key `getMany()` range coalescing, and auto-packs small archives into a single 1-GET whole stream (Mode 0). |
| **FlatGeobuf** | Bounding-box vector geometry streaming | FlatGeobuf stores uncompressed FlatBuffers traversed via an R-tree; `hexpack` compresses payloads per-cell (or whole-pack) and resolves direct key batches in `<= 2` GETs. |
| **GeoParquet (`hyparquet`)** | Columnar analytics & SQL scans | Parquet prunes at row-group granularity across column chunks; `hexpack` maps discrete cell IDs directly to arbitrary binary/JSON blobs with minimal cold latency. |
| **Zarr v3 Shards** | Dense N-dimensional scientific arrays | Zarr shards target regular dense grids; `hexpack` targets sparse discrete spatial indexes with Hilbert clustering and content deduplication. |

---

## Architecture (`HPK1` v1 — see [SPEC.md](./SPEC.md))

```text
Mode 0 — WHOLE (archive <= 128 KiB -> 1 cold HTTP GET)
┌──────────────┬──────────────┬────────────────────────────────────────┐
│ 96B Header   │ Metadata     │ Single Compressed Whole Body           │
└──────────────┴──────────────┴────────────────────────────────────────┘
◄─────────────────────── Range: bytes=0-131071 ────────────────────────►

Mode 1 — INDEXED (archive > 128 KiB -> <= 2 GETs 1-level, <= 3 GETs 2-level)
┌──────────────┬──────────┬──────────┬───────────┬─────────────────────┐
│ 96B Header   │ Metadata │ Root Dir │ Leaf Dirs │ Data Section        │
│ (+ CRC32)    │ (opt.)   │ (key-srt)│ (auto 2L) │ (Hilbert + deduped) │
└──────────────┴──────────┴──────────┴───────────┴─────────────────────┘
◄────── GET #1: bytes=0-131071 ──────►           ◄─ GET #2: Coalesced ─►
```

- **Prefix-first layout:** Works everywhere (`Range: bytes=0-N`), avoiding HTTP suffix-range quirks.
- **2D Hilbert clustering:** Directory stays key-sorted for `O(log N)` binary search while physical blobs in the Data Section follow a 2D Hilbert space-filling curve so multi-cell neighborhood queries coalesce into contiguous spans.
- **Automatic 1-level vs 2-level directory:** Small/regional archives stay 1-level (`<= 2` cold GETs); large archives automatically split into Root + Leaf directories so GET #1 stays tiny.
- **Production hardening built in:** IEEE CRC32 header/metadata/root verification, streaming `maxDecompressedBytes` decompression-bomb guard, `ETag` / `412` / `416` stale-archive detection (`StalePackError`), `200 OK` full-archive fallback, singleflight `SharedPromiseCache`, and per-caller `AbortSignal` isolation.

---

## Installation

```bash
npm install @kviria/hexpack
```

---

## Quick Start

### 1. Encode an Archive (Node, Browser, or Edge)

```ts
import { encodePack } from "@kviria/hexpack";

const enc = new TextEncoder();

const archiveBytes = await encodePack(
  [
    {
      key: "8928308280fffff", // H3 hex string, bigint, or safe integer
      coord: [37.7897, -122.4014], // enables 2D Hilbert physical clustering
      value: enc.encode(JSON.stringify({ places: 42 })),
    },
    {
      key: "8928308280bffff",
      coord: [37.7905, -122.4002],
      value: enc.encode(JSON.stringify({ places: 18 })),
    },
  ],
  {
    keyKind: "h3",
    wholePackMaxBytes: 128 * 1024, // <= 128 KiB -> Mode 0 (1 GET), else Mode 1
    internalCompression: "gzip",   // "none" | "gzip" | "deflate-raw" | "zstd"
    payloadCompression: "gzip",
    deduplicate: true,
    metadata: { dataset: "downtown-grid", resolution: 9 },
  },
);
```

### 2. Query Over HTTP Range Requests

```ts
import { HexPackReader, StalePackError } from "@kviria/hexpack";

const pack = HexPackReader.fromUrl("https://cdn.example.com/region.hpk", {
  prefetchBytes: 128 * 1024,
  cacheMaxBytes: 4 * 1024 * 1024,
  etagValidation: "strict",
  maxDecompressedBytes: 16 * 1024 * 1024,
});

// Single & batched uncompressed nested sub-range / footer reads (Mode 0 & Mode 1)
const { value, stats } = await pack.get("8928308280fffff");
const tail = await pack.getSuffix("8928308280fffff", 64);     // last 64 bytes (0 full-entry download)
const slice = await pack.getSlice("8928308280fffff", 128, 64); // [128, 192) with strict ETag check
const tails = await pack.getSuffixMany(["8928308280fffff", "8928308280bffff"], 64);
const slices = await pack.getSliceMany([
  { key: "8928308280fffff", offset: 0, length: 64 },
  { key: "8928308280fffff", offset: -64, length: 64 },
]);

// Directory-only existence checks, byte-span location & ordered key-range scans (0 Data Section reads)
const exists = await pack.has("8928308280fffff");
const presence = await pack.hasMany(["8928308280fffff", "8928308280bffff"]);
const { location } = await pack.locate("8928308280fffff"); // { offset, length, payloadCompression, etag }
const located = await pack.locateMany(["8928308280fffff", "8928308280bffff"]);
for await (const key of pack.keysInRange("892830828000000", "892830828ffffff", { limit: 100 })) {
  // O(log N) binary search over Root/Leaf directories; skips out-of-range leaves completely
}
const ranged = await pack.getRange("892830828000000", "892830828ffffff", { limit: 50 });

// Batched spatial neighborhood lookup (automatically coalesces nearby spans)
const batch = await pack.getMany(
  ["8928308280fffff", "8928308280bffff", "89283082807ffff"],
  { maxGapBytes: 16 * 1024, maxRequests: 4 },
);
console.log(batch.stats);
// { mode, httpRequests, bytesFetched, usefulBytes, readAmplification, cacheHits, durationMs }

// Incremental streaming for large key batches
for await (const { key, value: payload } of pack.streamMany(largeKeyList)) {
  if (payload) processCell(key, payload);
}

// Or enable automatic 1-shot recovery if the remote archive is hot-swapped mid-request:
const resilient = HexPackReader.fromUrl("https://cdn.example.com/region.hpk", {
  retryOnStale: true,
});
```

### 3. Local Files, Browser Blobs & Custom `ByteSource`

```ts
import { HexPackReader, type ByteSource } from "@kviria/hexpack";
import { fileSource, writePackFile } from "@kviria/hexpack/node";

// Stream large multi-GB archives directly to disk (spills payloads past 32 MiB to a temp spool file)
const header = await writePackFile("./region.hpk", entryStream, {
  keyKind: "h3",
  payloadCompression: "gzip",
});
// Exact byte size needed for 1-GET cold directory prefetch: header.directoryEndOffset

// Node.js positioned pread (never loads whole archive into RAM)
const src = fileSource("./region.hpk");
try {
  const reader = HexPackReader.fromSource(src);
  const report = await reader.verify({ deep: true });
  console.log(header.totalArchiveBytes, report.valid, report.verifiedEntries);
} finally {
  await src.close();
}

// Browser File / Blob
const browserReader = HexPackReader.fromBlob(fileInput.files[0]);

// Custom object-storage SDK adapter (5 lines)
const customSource: ByteSource = {
  async read(offset, length) {
    const chunk = await myBucket.getRange("region.hpk", offset, length);
    return { bytes: chunk.bytes, totalLength: chunk.size, etag: chunk.etag };
  },
};

// Request-isolated edge workers (Cloudflare Workers + R2): share pure-data directories &
// [0, prefetchBytes) prefix bytes across requests with zero shared I/O promises + 1-shot stale healing
import { HexPackCache } from "@kviria/hexpack";
const sharedDirCache = new HexPackCache(12 * 1024 * 1024);

export async function handleRequest(bucket: R2Bucket, key: string, cells: string[]) {
  const reader = HexPackReader.fromR2(bucket, key, {
    cache: sharedDirCache,
    cachePrefix: true,
    deduplicateInFlight: false,
    retryOnStale: true,
  });
  return reader.getMany(cells);
}
// Inspect cache hit/miss/eviction telemetry: sharedDirCache.stats()
```

### 4. CLI Inspector, Verifier & Diff

```bash
npx hexpack inspect ./region.hpk
npx hexpack verify  ./region.hpk --deep
npx hexpack diff    ./old.hpk ./new.hpk --content
```

---

## Benchmarks

Measured with `npm run bench` on **Node.js `v24.22.3`**.

### 2D Locality Comparison (`4,096` cells × `1 KiB`, `150` × `5×5` 25-cell neighborhood queries, `maxGapBytes = 16 KiB`, `maxRequests = 4`)

| Physical Data Layout | Warm Range GETs (`p50` / `p95`) | Fetched Bytes (`p50`) | Read Amplification (`p50` / `p95`) |
|---|---:|---:|---:|
| **2D Hilbert (default)** | **2 / 3** | **39.0 KiB** | **1.56× / 2.20×** |
| 2D Morton (Z-order) | 2 / 4 | 43.0 KiB | 1.72× / 2.64× |
| Unclustered (key order) | 4 / 4 | 2,490.0 KiB | 99.60× / 114.44× |

### Mode Scaling & Throughput

| Archive | On-Disk Size | Encode Time | Cold GETs | Lookup Latency (`p50` / `p95`) |
|---|---:|---:|---:|---:|
| **Mode 0** (`200` JSON cells) | `0.93 KiB` | `3.0 ms` | **1 GET** | `0.42 ms` / `1.09 ms` (cold 19-cell) |
| **Mode 1 2-Level** (`25,000` cells; Root `0.16 KiB`, Leaves `60.9 KiB`) | `807.1 KiB` | `112.9 ms` | **3 GETs** | `0.011 ms` / `0.630 ms` (warm) |
| **Precompressed gzip** (`5,000` cells, `precompressed: true`) | `382.2 KiB` | `19.2 ms` (`20.3×` vs raw `389.1 ms`) | **2 GETs** | — |

---

## `HPK2` v2 Engine (`v0.7.0+` / `v0.8.0` — 100% Backward Compatible with `HPK1`)

`HPK2` extends `HPK1` while keeping `HexPackV2Reader` 100% able to read existing `HPK1` archives automatically:

- **Hilbert Solid-Block Packing (`solidBlockTargetBytes`, `FLAG_SOLID_BLOCKS`):** Groups physically adjacent Mode-1 payloads along the 2D Hilbert curve into compressed solid blocks addressed by `(blockOffset, blockCompressedLength, itemIndex)` with zero prefix block table. Cuts small/medium archive size by **18–92%** while caching decoded solid blocks in a bounded LRU so subsequent neighborhood reads take **0 HTTP Range GETs**.
- **Archive-Level Shared Compression Dictionary (`dictionary`, `FLAG_HAS_DICT`):** Embeds a raw CRC32-verified dictionary in the initial prefix right after the Filter (`0` extra Range GETs) and passes it to `payloadCompression` codecs (`zstd`, `deflate-raw`, or custom codecs).
- **First-Class Brotli (`id = 4`) & Zero-Dependency Node.js Codecs (`@kviria/hexpack/node`):** Exports `nodeBrotliCodec`, `nodeDeflateDictCodec`, `nodeZstdCodec` (native Node.js `>= 22.15` `node:zlib` with dictionary support), and `nodeCodecs()`, wired automatically into `npx hexpack inspect | verify | diff`.
- **Embedded Binary Fuse8 Filter (`KeyFilter`):** Stored uncompressed right after Metadata (`~9.04 bits/key`, `0%` false negatives, `~0.39%` false positives) for `0`-GET negative misses on sparse archives and delta overlays.
- **Native Prefix-Compressed Byte / UTF-8 Keys (`keyMode: "bytes"`):** SSTable-style restart-interval directories with `getBytes()`, `getManyBytes()`, and ordered `scanPrefix()`.
- **Deletion Tombstones & Stateless Layered Overlays (`openLayeredPack([delta, base])`):** Apply monthly deltas and tombstones on top of immutable `HPK1` or `HPK2` base archives with zero rewrites.
- **Zero-Recompress Incremental Compaction (`splicePack` / `splicePackFile`):** Copy untouched per-entry compressed payload blobs verbatim (preserving dictionaries automatically) without decompression or recompression, and transparently repack solid-block archives when updated.
- **Serverless Filtered IVF Vector Search (`encodeIVFPack` / `searchIVF`):** Co-locate `int8` or SimHash binary vectors and 64-bit attribute bitflags inside `HPK2` for `1–3` Range GET vector + bitflag search on edge workers.

### Solid Blocks, Shared Dictionary & Built-in Node Codecs (`v0.8.0`)

```ts
import { encodePackV2, HexPackV2Reader } from "@kviria/hexpack";
import { nodeCodecs } from "@kviria/hexpack/node";

const codecs = nodeCodecs({ brotliQuality: 6, zstdLevel: 15, deflateLevel: 9 });

// Hilbert Solid-Block Packing + optional shared compression dictionary
const archive = await encodePackV2(entries, {
  keyMode: "uint64",
  keyKind: "h3",
  wholePackMaxBytes: 0,
  solidBlockTargetBytes: 96 * 1024, // group Hilbert-adjacent entries into ~96 KiB solid blocks
  payloadCompression: "zstd",       // "none" | "gzip" | "deflate-raw" | "zstd" | "brotli"
  dictionary: trainedDictBytes,     // embedded in prefix (0 extra GETs, CRC32-verified)
  codecs,
});

const reader = HexPackV2Reader.fromUrl("https://cdn.example.com/region.hpk", { codecs });
const batch = await reader.getMany(neighborCells); // coalesces shared solid blocks + caches decoded blocks
```

### `v0.8.0` Compression Comparison (`2,025`-Cell Spatial Grid, `673.4 KiB` raw JSON, 7-Cell Hilbert Neighborhoods, Node `v24`)

| Archive Mode (`HPK2`) | On-Disk Size | vs `gzip` Baseline | Prefix Open GETs | 7-Cell Query GETs (`p50`) | Read Latency (`p50`) |
|---|---:|---:|---:|---:|---:|
| Per-entry `gzip` (`v0.7` baseline) | `398.8 KiB` | `0.0%` | `1` | `1` (`2.9 KiB`) | `0.69 ms` |
| Per-entry `zstd-15` + shared dict | `198.4 KiB` | `-50.3%` | `1` | `1` (`1.9 KiB`) | `0.17 ms` |
| Solid-96K `gzip` | `45.7 KiB` | `-88.6%` | `1` | `1` (`5.8 KiB`) | `0.83 ms` |
| Solid-96K `zstd-15` | `35.5 KiB` | `-91.1%` | `1` | `1` (`4.3 KiB`) | `0.27 ms` |
| Solid-96K `brotli-6` | `35.5 KiB` | `-91.1%` | `1` | `1` (`4.4 KiB`) | `0.27 ms` |
| Solid-96K `brotli-11` | `29.6 KiB` | `-92.6%` | `1` | `1` (`3.5 KiB`) | `0.27 ms` |

On larger dense binary spatial tiles (`15–70 KiB` raw blobs), Solid-96K `zstd-15` + `64 KiB` trained dictionary cuts archive size by `9–14%` (with `1.5–2.4 ms` p50 7-cell reads) and Solid-96K `brotli-11` cuts archive size by `18–20%` while cutting cold 7-cell neighborhood GETs from `4` to `2–3`.

---

## Hosting & CORS Configuration (Browser Clients)

When browsers fetch `.hpk` archives cross-origin, your bucket or CDN must allow the `Range` request header and expose `ETag`, `Content-Range`, and `Content-Length`.

### S3-Compatible Object Storage CORS Rule

```json
[
  {
    "AllowedOrigins": ["https://your-app.example"],
    "AllowedMethods": ["GET", "HEAD"],
    "AllowedHeaders": ["Range", "If-Match"],
    "ExposeHeaders": ["ETag", "Content-Range", "Content-Length", "Accept-Ranges"],
    "MaxAgeSeconds": 86400
  }
]
```

### Nginx Static Hosting

```nginx
location ~* \.hpk$ {
  add_header Access-Control-Allow-Origin "*" always;
  add_header Access-Control-Allow-Methods "GET, HEAD, OPTIONS" always;
  add_header Access-Control-Allow-Headers "Range, If-Match" always;
  add_header Access-Control-Expose-Headers "ETag, Content-Range, Content-Length, Accept-Ranges" always;
  add_header Access-Control-Max-Age 86400 always;
}
```

> **CDN tip:** Enable **OPTIONS preflight caching** on your CDN and keep `conditionalRequests: false` (the default) unless you explicitly allow `If-Match` in CORS, so cross-origin reads avoid unnecessary preflight round-trips while still validating response `ETag` consistency on every range read.

---

## Interactive Local Demo

```bash
npm run demo
# Open http://127.0.0.1:4174/
```

---

## License

[MIT](./LICENSE)
