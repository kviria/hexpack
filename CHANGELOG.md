# Changelog

All notable changes to `@kviria/hexpack` are documented in this file.

## 0.6.1

- **Bounded touching-span coalescing (`planRanges`):** Enforced `maxSpanBytes` during Pass 1 touching-span collapse (`cur.offset === prev.end`) so contiguous multi-gigabyte payload scans (including `reader.verify({ deep: true })`) never coalesce beyond `maxSpanBytes` (`<= 8 MiB`).
- **Version-aware directory & prefix cache isolation:** Keyed cached leaf directories and cross-request `[0, prefetchBytes)` buffers by archive version `(etag, totalArchiveBytes, rootDirCrc32)` and scoped stale-retry cache eviction to the stale version only, preventing cross-version leaf contamination and concurrent cache thrashing during in-place archive replacement.

## 0.6.0

- **Batched sub-range & footer reads (`getSliceMany`, `getSuffixMany`):** Read multiple disjoint slices across one or many uncompressed entries in a single coalesced `planRanges()` pass (preserving request order, reusing `initialPrefetch`, isolating caller buffers, and supporting strict `ETag` verification + `retryOnStale` identically across Mode 0 and Mode 1).
- **Disk-spooled low-RAM writer (`NodeWriteOptions.spoolThresholdBytes`, `tempDir`):** `writePackFile()` and `writePackHandle()` automatically spill compressed unique payloads to a transient disk spool file once unique payload bytes exceed `32 MiB` (default), keeping V8 heap bounded for multi-gigabyte archives while producing bit-for-bit identical `HPK1` v1 output to `encodePack()`.
- **1-GET directory prefetch offset (`header.directoryEndOffset`):** Exposed on `HexPackHeader` and printed by `hexpack inspect` so callers can configure exact `prefetchBytes` without hand-computing section bounds.
- **Stale-recovery hardening:** Added 1-shot `retryOnStale` recovery to `keys()` and `streamMany()` (snapshot-safe: retries only before the first yield, throws `StalePackError` if replaced mid-stream) and wired `bypassCache: true` in `fetchSource()` to `RequestInit.cache = "reload"` with zero extra CORS preflight headers and graceful fallback on runtimes that reject `RequestInit.cache`.

## 0.5.0

- **Sub-range payload access (`getSlice`, `getSuffix`):** Read exact `[offset, offset + length)` slices or trailing footers (`offset < 0` / `getSuffix`) from uncompressed entries identically across Mode 0 and Mode 1, reusing `initialPrefetch` when covered and enforcing strict `ETag` consistency automatically.
- **Ordered key-range scans (`keysInRange`, `getRange`, `findDirectoryRange`):** `O(log N)` binary search over sorted Root/Leaf directories fetching only overlapping leaf pages (with `includeMin`, `includeMax`, `limit`, and run-length expansion), plus Hilbert-coalesced payload retrieval in `getRange`.
- **Cross-request prefix caching (`cachePrefix: true`):** Optionally retain the immutable `[0, prefetchBytes)` buffer in shared `HexPackCache` so fresh per-request edge-worker readers serve metadata, covered leaf directories, and early entries with zero redundant Range GETs (`workerd` request-isolation safe).
- **Opt-in 1-shot stale recovery (`retryOnStale: true`, `onStale`, `ByteRangeReadOptions.bypassCache`):** Automatically evict stale cached state and retry once with `bypassCache: true` when an archive is replaced on object storage mid-request.
- **Zero-dependency Cloudflare R2 adapter (`r2Source`, `HexPackReader.fromR2`):** Structurally typed `R2BucketLike` ranged reader with `404` mapping and conditional `onlyIf.etagMatches` precondition detection.

## 0.3.1

- Fixed Mode-1 2-level leaf ETag preservation across external `HexPackCache`.

## 0.3.0

- Added directory-only `locate()` and `locateMany()` for physical byte-span resolution without fetching payloads.

## 0.2.0

- Added streaming `writePackFile()` / `writePackHandle()`, `has()` / `hasMany()` / `keys()`, `HexPackCache`, decompression-bomb limits, and CLI `inspect` / `verify` / `diff`.

## 0.1.0

- Initial `HPK1` v1 binary archive specification, encoder, 2D Hilbert clustering, and HTTP Range reader.
