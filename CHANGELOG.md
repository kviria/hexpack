# Changelog

All notable changes to `@kviria/hexpack` are documented in this file.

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
