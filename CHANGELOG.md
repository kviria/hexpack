# Changelog

All notable changes to `@kviria/hexpack` are documented in this file.

## 0.8.1

- **Opt-In Solid-Block Integrity Checksums (`FLAG_SOLID_BLOCK_CRC32 = 0x80`, `solidBlockChecksums`):** Append a 4-byte little-endian IEEE CRC32 trailer to each compressed on-disk solid block and verify it before decompression across point reads, batch reads, `splicePack` dumps, and `verify({ deep: true })`. Fully backward compatible with `v0.8.0` archives (`!hasSolidBlockChecksums` reads untouched); displayed as `SOLID_BLOCK_CRC32` in `hexpack inspect`.
- **`HexPackV2Reader` Range API Parity (`keysInRange`, `getRange`):** Exposed `keysInRange()` and `getRange()` on `HexPackV2Reader` (with `includeMin`, `includeMax`, `limit`, and automatic tombstone exclusion) for full ordered-range API parity with `HexPackReader`.

## 0.8.0

- **Hilbert Solid-Block Packing (`FLAG_SOLID_BLOCKS = 0x20`, `solidBlockTargetBytes`):** Group physically adjacent Mode-1 unique payloads (ordered along the 2D Hilbert curve when `coord` is supplied) into compressed solid-block frames (`encodeSolidBlock`, `decodeSolidBlock`) addressed directly via `(blockOffset, blockCompressedLength, itemIndex)` pointers in both `uint64` and `bytes` 1-level/2-level directories (zero prefix block table). Includes deduplication, tombstones, `openLayeredPack`, `splicePack`, `verify({ deep: true })`, and a bounded `solidBlockCache` (shared when an external `HexPackCache` is supplied) so sibling neighborhood reads incur `0` extra Range GETs.
- **Archive-Level Shared Compression Dictionary (`FLAG_HAS_DICT = 0x40`, `dictionary`):** Store an optional raw compression dictionary in the `HPK2` prefix immediately after the Filter section (header bytes `112..123`: `dictOffset`, `dictLength`, `dictCrc32`), fetched in the initial prefix Range GET (`0` extra GETs), verified against IEEE CRC32, exposed via `reader.getDictionary()`, and passed to dictionary-aware `CompressionCodec` implementations. Backward compatible with `v0.7.0` (`!hasDict` requires bytes `112..123` to remain all-zero).
- **First-Class `"brotli"` (`id = 4`) & Built-in Zero-Dependency Node.js Codecs (`@kviria/hexpack/node`):** Added `"brotli"` to `CompressionName`/`CompressionId`, extended `CompressionCodec.{compress,decompress}` with an optional `dictionary?: Uint8Array` argument, and exported zero-dependency `node:zlib`-backed `nodeBrotliCodec`, `nodeDeflateDictCodec`, `nodeZstdCodec` (native Node.js `>= 22.15` Zstd + dictionary support), and `nodeCodecs()` from `@kviria/hexpack/node` with strict `DecompressionLimitError` enforcement—keeping core `@kviria/hexpack` 100% Web-Standard with zero `node:*` imports.
- **CLI & Streaming Writer Support:** `writePackV2File` / `writePackV2Handle` stream the `dict` section and solid blocks identically to `encodePackV2`; `splicePack` preserves dictionaries with `zeroRecompress: true` on per-entry bases and unpacks/repacks solid-block bases seamlessly; `hexpack inspect | verify | diff` automatically wire `nodeCodecs()` and display `SOLID_BLOCKS`, `HAS_DICT`, and `dict` section diagnostics.

## 0.7.0 (`HPK2`)

- **`HPK2` Binary Format (128-byte header, 100% `HPK1` backward compatible):** Unified `HexPackV2Reader` auto-detects `HPK1` (96 B) and `HPK2` (128 B) archives while keeping the existing `HPK1` `HexPackReader` and `encodePack` APIs untouched.
- **Embedded Binary Fuse8 Membership Filter (`KeyFilter`, `~9.04 bits/key`, `0%` false negatives):** Uncompressed zero-copy filter section verified by `header.filterCrc32` for `0`-GET negative rejection on delta layers and sparse misses.
- **Prefix-Compressed Byte / UTF-8 String Keys (`keyMode: "bytes"`):** SSTable-style restart-interval prefix-compressed directories (`encodePackV2`, `getBytes`, `getManyBytes`, `hasBytes`, and ordered `scanPrefix`) with 2-level Leaf Directories.
- **Stateless Base + Delta Overlay (`openLayeredPack`) & Tombstones (`HAS_TOMBSTONES`):** Layer `HPK2` deltas with deletion tombstones and Binary Fuse8 fast-skip directly over existing `HPK1` or `HPK2` base archives, including k-way merged `getRange()` and `scanPrefix()`.
- **Zero-Recompress `splicePack()` & Streaming Node Writers (`writePackV2File`, `splicePackFile`):** Incrementally update `HPK1` or `HPK2` archives with `upserts` and `deletes`, copying untouched Mode-1 compressed payload blobs verbatim with zero decompression or recompression.
- **Serverless Quantized Vector & IVF Primitive (`encodeIVFPack`, `searchIVF`, `dotInt8`, `hammingDistance`):** Deterministic spherical k-means `int8` and SimHash binary IVF index with co-located `uint64` attribute bitflag pre-filtering in `1–3` coalesced Range GETs.
- **CLI `HPK2` Support:** `hexpack inspect` and `hexpack verify` now auto-detect and display `HPK2` key mode, filter, and tombstone sections.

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
