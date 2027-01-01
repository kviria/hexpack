# HPK1 Binary Archive Specification (v1)

Status: **Draft v1.0**  
File extension: `.hpk`  
MIME type: `application/vnd.hexpack+octet-stream` (or `application/octet-stream`)

`HPK1` is a prefix-first, single-file binary archive format for mapping discrete `uint64` keys (such as H3 cell indexes, S2 cell IDs, Quadkeys, or arbitrary 64-bit identifiers) to arbitrary binary payloads over static HTTP Range storage, local files, or in-memory buffers.

---

## 1. Design Objectives

1. **Universal Prefix-First Reads:** Every archive starts with a fixed 96-byte header at byte offset `0`. Clients issue a single standard prefix range request (`Range: bytes=0-N`), avoiding HTTP suffix-range edge cases across object stores, CDNs, and browsers.
2. **Adaptive Two-Mode Container:**
   - **Mode 0 (`WHOLE`):** Small archives (typically `<= 128 KiB`) pack all entries into one compressed stream right after the header and optional metadata. A single initial HTTP GET retrieves the entire archive.
   - **Mode 1 (`INDEXED`):** Large archives store an ordered binary directory at the front followed by individually addressable (optionally compressed and deduplicated) payloads in a Hilbert-clustered data section. Cold lookups complete in `<= 2` HTTP GETs (1-level directory) or `<= 3` HTTP GETs (2-level root/leaf directory).
3. **Key-Sorted Index, Spatially-Clustered Data:** Directory entries are strictly sorted by `uint64` key for `O(log N)` binary search and compact delta-varint encoding, while Mode 1 data payloads may be physically ordered along a 2D Hilbert space-filling curve so multi-key spatial neighborhood queries coalesce into one or few contiguous byte ranges.
4. **Language-Neutral Simplicity:** Uses only little-endian fixed integers, unsigned LEB128 varints, IEEE CRC32, and standard compression codecs.

---

## 2. Primitives & Conventions

- **Byte order:** All multi-byte fixed integers are **little-endian** (LE).
- **Unsigned LEB128 (`varint`):** Base-128 unsigned integer encoded 7 bits per byte, least-significant group first, with MSB (`0x80`) set on all bytes except the final byte.
  - `u32` / `u53` varints MUST NOT exceed 8 bytes or overflow `2^53 - 1`.
  - `u64` varints MUST NOT exceed 10 bytes, and a 10th byte MUST be `<= 0x01` (rejecting values `>= 2^64`).
- **CRC32:** Standard IEEE 802.3 CRC-32 (polynomial `0xEDB88320`, initial `0xFFFFFFFF`, final XOR `0xFFFFFFFF`).
- **Keys:** Canonical unsigned 64-bit integers (`uint64`, range `0 .. 2^64 - 1`). Keys in an archive are strictly unique.
- **Compression codec IDs (`uint8`):**
  - `0x00`: `none` (uncompressed raw bytes)
  - `0x01`: `gzip` (RFC 1952)
  - `0x02`: `deflate-raw` (RFC 1951 raw DEFLATE stream)
  - `0x03`: `zstd` (RFC 8878, pluggable codec)
  - `0x04`: `brotli` (RFC 7932, pluggable codec)
  - `0x05..0xFF`: reserved

---

## 3. Archive Layout

Standard writers emit sections contiguously in ascending offset order:

### Mode 0 (`WHOLE`)

```text
+----------------+--------------------+----------------------------------------+
| Header (96 B)  | Metadata (opt.)    | Whole Body (single compressed stream)  |
+----------------+--------------------+----------------------------------------+
0                96                   rootDirOffset             totalArchiveBytes
```

### Mode 1 (`INDEXED`)

```text
+----------------+---------------+----------------+------------------+------------------+
| Header (96 B)  | Metadata (opt)| Root Directory | Leaf Dirs (opt.) | Data Section     |
+----------------+---------------+----------------+------------------+------------------+
0                96              rootDirOffset    leafDirsOffset     dataOffset  totalArchiveBytes
```

Section invariants:
- `Header` occupies bytes `[0, 96)`.
- Every present section (`length > 0`) MUST have `offset >= 96` and `offset + length <= totalArchiveBytes`.
- Present sections MUST NOT overlap.
- In Mode 0, `leafDirsOffset`, `leafDirsLength`, `dataOffset`, `dataLength`, and `payloadCompression` MUST all be `0`.

---

## 4. Fixed 96-Byte Header

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `0` | `4` | `bytes` | `magic` | ASCII `"HPK1"` (`0x48 0x50 0x4B 0x31`) |
| `4` | `1` | `uint8` | `version` | Format version; MUST be `1` |
| `5` | `1` | `uint8` | `mode` | `0` = `WHOLE`, `1` = `INDEXED` |
| `6` | `1` | `uint8` | `flags` | Bitmask (see below) |
| `7` | `1` | `uint8` | `internalCompression` | Codec for Metadata, Root/Leaf Directories, and Mode-0 Whole Body |
| `8` | `1` | `uint8` | `payloadCompression` | Codec for Mode-1 individual payloads (`0` in Mode 0) |
| `9` | `1` | `uint8` | `keyKind` | Advisory hint: `0=uint64`, `1=h3`, `2=s2`, `3=quadkey`, `4..255=app` |
| `10` | `2` | `uint16` | `reserved` | MUST be `0` in v1 |
| `12` | `4` | `uint32` | `entryCount` | Total logical key-to-payload entries |
| `16` | `4` | `uint32` | `uniquePayloadCount` | Distinct deduplicated payload blobs stored (`<= entryCount`) |
| `20` | `8` | `uint64` | `metadataOffset` | Byte offset of Metadata section (`0` if `metadataLength == 0`) |
| `28` | `4` | `uint32` | `metadataLength` | On-disk byte length of Metadata section (`0` if absent) |
| `32` | `8` | `uint64` | `rootDirOffset` | Mode 1: Root Directory offset; Mode 0: Whole Body offset |
| `40` | `4` | `uint32` | `rootDirLength` | Mode 1: Root Directory on-disk length; Mode 0: Whole Body on-disk length |
| `44` | `8` | `uint64` | `leafDirsOffset` | Byte offset of Leaf Directories section (`0` if `leafDirsLength == 0`) |
| `52` | `8` | `uint64` | `leafDirsLength` | Byte length of Leaf Directories section (`0` if 1-level or Mode 0) |
| `60` | `8` | `uint64` | `dataOffset` | Byte offset of Data Section (`0` if Mode 0 or `dataLength == 0`) |
| `68` | `8` | `uint64` | `dataLength` | Byte length of Data Section (`0` in Mode 0) |
| `76` | `8` | `uint64` | `totalArchiveBytes` | Exact total archive size in bytes (`>= 96`) |
| `84` | `4` | `uint32` | `rootDirCrc32` | IEEE CRC32 of raw on-disk bytes `[rootDirOffset, rootDirOffset + rootDirLength)` |
| `88` | `4` | `uint32` | `metadataCrc32` | IEEE CRC32 of raw on-disk Metadata bytes (`0` if `metadataLength == 0`) |
| `92` | `4` | `uint32` | `headerCrc32` | IEEE CRC32 of header bytes `[0, 92)` |

### Header `flags` Bitmask

| Bit | Mask | Name | Meaning |
|---:|---|---|---|
| `0` | `0x01` | `CLUSTERED` | Mode 1 data payloads are spatially ordered (e.g. 2D Hilbert curve) |
| `1` | `0x02` | `DEDUPLICATED` | Identical payloads are stored once and aliased by multiple keys |
| `2` | `0x04` | `HAS_LEAF_DIRS` | Mode 1 Root Directory contains `runLength == 0` pointers to Leaf Directories |
| `3..7` | `0xF8` | `reserved` | MUST be `0` in v1; readers MUST reject unknown non-zero flag bits |

Readers MUST verify `magic`, `version`, `headerCrc32`, `mode`, `reserved == 0`, unknown flag bits, and section bounds before trusting any offset.

---

## 5. Metadata Section (Optional)

When `metadataLength > 0`, bytes `[metadataOffset, metadataOffset + metadataLength)` are checked against `metadataCrc32` and decompressed with `internalCompression`. By convention metadata is UTF-8 encoded JSON (typically a JSON object), though applications may also store arbitrary binary metadata and read it as raw bytes.

---

## 6. Mode 0 (`WHOLE`) Body Format

Raw bytes `[rootDirOffset, rootDirOffset + rootDirLength)` are checked against `rootDirCrc32` and decompressed with `internalCompression`.

The decompressed stream has the following layout:

1. `numEntries` (`varint`): MUST equal `header.entryCount`.
2. `keyDeltas[numEntries]` (`u64 varint`):
   - `key[0] = keyDeltas[0]`
   - For `i >= 1`: `keyDeltas[i] >= 1` and `key[i] = key[i - 1] + keyDeltas[i]` (no `uint64` wraparound).
3. **If `(flags & DEDUPLICATED) == 0`:**
   - `lengths[numEntries]` (`varint`): uncompressed byte length of each entry's payload.
   - `payloads`: concatenation of `numEntries` raw payload byte slices in key order.
4. **If `(flags & DEDUPLICATED) != 0`:**
   - `payloadIndices[numEntries]` (`varint`): each value MUST be `< uniqueCount`.
   - `uniqueCount` (`varint`): MUST equal `header.uniquePayloadCount`.
   - `uniqueLengths[uniqueCount]` (`varint`): byte length of each unique payload.
   - `uniquePayloads`: concatenation of `uniqueCount` raw unique payload byte slices.

Readers MUST verify that all bytes of the decompressed stream are consumed (no trailing bytes).

An empty archive (`entryCount == 0`, `uniquePayloadCount == 0`) is encoded as Mode 0 with decompressed body `[0x00]`.

---

## 7. Mode 1 (`INDEXED`) Directory Format

Both the **Root Directory** and every **Leaf Directory** use the exact same columnar varint encoding, compressed on disk with `internalCompression`.

After decompression:

1. `numEntries` (`varint`): number of directory entries in this directory block.
2. `keyDeltas[numEntries]` (`u64 varint`):
   - `entry[0].key = keyDeltas[0]`
   - For `i >= 1`: `entry[i].key = entry[i - 1].key + keyDeltas[i]`.
3. `runLengths[numEntries]` (`varint`):
   - `0`: **Leaf Directory pointer.** Valid ONLY in the Root Directory when `HAS_LEAF_DIRS` is set. Leaf Directories MUST NOT contain `runLength == 0` entries (maximum directory depth is strictly 2).
   - `>= 1`: **Data entry** covering `runLength` consecutive keys `[entry.key, entry.key + runLength - 1]`, all resolving to the same on-disk payload slice.
4. `lengths[numEntries]` (`varint`):
   - For `runLength == 0`: on-disk compressed byte length of the target Leaf Directory (MUST be `> 0`).
   - For `runLength >= 1`: on-disk byte length of the target payload blob in the Data Section (`0` is valid only when `payloadCompression == 0`).
5. `offsets[numEntries]` (`u64 varint`):
   - If encoded value is `0`: valid ONLY when `i > 0`, `entry[i - 1].runLength >= 1`, and `entry[i].runLength >= 1`; decoded as `entry[i].offset = entry[i - 1].offset + entry[i - 1].length`.
   - Otherwise: decoded as `entry[i].offset = encodedValue - 1`.
   - For `runLength == 0`, `offset` is relative to `header.leafDirsOffset` and MUST satisfy `offset + length <= header.leafDirsLength`.
   - For `runLength >= 1`, `offset` is relative to `header.dataOffset` and MUST satisfy `offset + length <= header.dataLength`.

Strict ordering invariant across consecutive entries `i - 1` and `i`:
- If `entry[i - 1].runLength >= 1`, then `entry[i].key >= entry[i - 1].key + BigInt(entry[i - 1].runLength)` (strictly ascending, non-overlapping key ranges).
- If `entry[i - 1].runLength == 0`, then `entry[i].key > entry[i - 1].key`.

Readers MUST verify that no trailing bytes remain in the decompressed directory buffer.

### 7.1 Lookup Algorithm (Mode 1)

Given a target `uint64` key `K`:
1. Binary search the Root Directory for the largest index `idx` with `entry[idx].key <= K`.
   - If no such `idx` exists, `K` is absent (`null`).
2. Inspect `e = entry[idx]`:
   - If `e.runLength >= 1`: if `K < e.key + BigInt(e.runLength)`, return data slice `[dataOffset + e.offset, dataOffset + e.offset + e.length)`. Otherwise `K` is absent (`null`).
   - If `e.runLength == 0`: fetch and decompress the Leaf Directory at `[leafDirsOffset + e.offset, leafDirsOffset + e.offset + e.length)` and repeat step 1 on the Leaf Directory (where all entries have `runLength >= 1`).

---

## 8. Mode 1 Data Section

The Data Section occupies `[dataOffset, dataOffset + dataLength)`. Each unique payload blob is encoded independently using `payloadCompression` (`none`, `gzip`, `deflate-raw`, or `zstd`). Multiple directory entries may reference the exact same `(offset, length)` slice when `DEDUPLICATED` is set.

When `CLUSTERED` is set, writers place unique payload blobs in ascending 2D Hilbert curve order (e.g. `order = 16`, mapping `(lng, lat)` onto `[0, 65535]^2`) so spatially adjacent keys cluster into short contiguous byte ranges.

---

## 9. HTTP Range & Consistency Semantics

1. **Initial Prefix Request:** Readers SHOULD fetch `[0, min(prefetchBytes, archiveSize) - 1]` (default `prefetchBytes = 131072`).
   - If the server responds `200 OK` with the full archive body (ignoring `Range`), readers MUST treat the full buffer as locally cached and avoid subsequent network fetches.
   - If the server responds `206 Partial Content`, readers validate the returned byte count against the requested span (or EOF via `Content-Range` / `totalArchiveBytes`).
2. **Consistency (`ETag`):** Readers SHOULD record the `ETag` from the initial request and verify that every subsequent range response carries a matching `ETag` (and optionally send `If-Match` when CORS permits), failing with a stale-archive error on mismatch or `412 Precondition Failed`.
3. **Range Coalescing:** When reading multiple keys in Mode 1, readers SHOULD deduplicate identical `(offset, length)` slices, sort by physical `offset`, and coalesce nearby gaps into bounded multi-span HTTP Range requests.
4. **Safety Limits:** Readers MUST enforce a bounded maximum decompressed byte budget per stream to defend against decompression bombs.

---

# HPK2 Binary Archive Specification (v2)

Status: **Draft v2.0** (100% backward compatible with `HPK1` readers via magic auto-detection)

`HPK2` extends `HPK1` into a general-purpose serverless object-store storage engine adding seven native capabilities while preserving prefix-first Range reads and zero-dependency simplicity:

1. **Embedded Binary Fuse8 Membership Filter (`~9.04 bits/key`, `0%` false negatives):** Stored uncompressed right after Metadata for `O(1)` zero-copy decode and `0`-GET negative rejection on delta layers and sparse misses.
2. **Native Prefix-Compressed Byte / UTF-8 String Keys (`keyMode = 1`):** SSTable-style restart-interval prefix-compressed directories with `getBytes()`, `getManyBytes()`, and ordered `scanPrefix()`.
3. **Native Deletion Tombstones (`HAS_TOMBSTONES`):** Packed 1-bit-per-entry tombstone bitsets cleanly distinguishing empty 0-byte payloads from deleted keys in delta overlays.
4. **Stateless Base + Delta Overlay & Zero-Recompress `splicePack()`:** Layered reads (`[deltaN, ..., delta1, base]`) work seamlessly across mixed `HPK2` deltas over `HPK1` or `HPK2` bases; `splicePack()` copies untouched compressed blobs verbatim.
5. **Serverless Co-Located IVF Vector & Bitflag Primitive (`IVF1`):** Quantized `int8` and SimHash binary vectors grouped by spherical k-means centroids inside `HPK2` for `1–3` Range GET serverless filtered vector search.
6. **Hilbert Solid-Block Packing (`SOLID_BLOCKS`):** Groups physically adjacent Mode-1 payloads into compressed solid-block frames addressed by `(blockOffset, blockCompressedLength, itemIndex)` with zero prefix block table.
7. **Archive-Level Shared Compression Dictionary (`HAS_DICT`):** Stores a raw CRC32-verified dictionary in the initial prefix (`0` extra Range GETs) passed to `payloadCompression` codecs (e.g. `zstd`, `deflate-raw`).

## 10. Fixed 128-Byte `HPK2` Header

Layout order: `Header (128 B)` -> `Metadata (opt.)` -> `Filter (opt., raw)` -> `Dictionary (opt., raw)` -> `Root Directory / Whole Body` -> `Leaf Dirs (opt.)` -> `Data Section (opt.)`.

| Offset | Size | Type | Field | Description |
|---:|---:|---|---|---|
| `0` | `4` | `bytes` | `magic` | ASCII `"HPK2"` (`0x48 0x50 0x4B 0x32`) |
| `4` | `1` | `uint8` | `version` | MUST be `2` |
| `5` | `1` | `uint8` | `mode` | `0 = WHOLE`, `1 = INDEXED` |
| `6` | `1` | `uint8` | `flags` | `0x01 CLUSTERED`, `0x02 DEDUPLICATED`, `0x04 HAS_LEAF_DIRS`, `0x08 HAS_FILTER`, `0x10 HAS_TOMBSTONES`, `0x20 SOLID_BLOCKS`, `0x40 HAS_DICT`, `0x80 SOLID_BLOCK_CRC32` |
| `7` | `1` | `uint8` | `internalCompression` | Codec for Metadata, Directories, Mode-0 Whole Body |
| `8` | `1` | `uint8` | `payloadCompression` | Codec for Mode-1 payloads / solid blocks (`0` in Mode 0) |
| `9` | `1` | `uint8` | `keyMode` | `0 = uint64`, `1 = bytes` |
| `10` | `1` | `uint8` | `keyKind` | Advisory hint (`0..3` as HPK1, `4=utf8`, `5=bytes`, `6=ivf_cluster`) |
| `11` | `1` | `uint8` | `reserved0` | MUST be `0` |
| `12` | `4` | `uint32` | `entryCount` | Total logical entries (including tombstones) |
| `16` | `4` | `uint32` | `uniquePayloadCount` | Distinct live logical payloads (`<= entryCount - tombstoneCount`) |
| `20` | `4` | `uint32` | `tombstoneCount` | Number of deleted-key tombstones |
| `24` | `8` | `uint64` | `metadataOffset` | Metadata byte offset (`0` if absent) |
| `32` | `4` | `uint32` | `metadataLength` | Metadata on-disk byte length |
| `36` | `8` | `uint64` | `filterOffset` | Uncompressed Filter section offset (`0` if absent) |
| `44` | `4` | `uint32` | `filterLength` | Uncompressed Filter section length |
| `48` | `8` | `uint64` | `rootDirOffset` | Mode 1 Root Directory / Mode 0 Whole Body offset |
| `56` | `4` | `uint32` | `rootDirLength` | Mode 1 Root Directory / Mode 0 Whole Body length |
| `60` | `8` | `uint64` | `leafDirsOffset` | Leaf Directories offset (`0` if absent) |
| `68` | `8` | `uint64` | `leafDirsLength` | Leaf Directories length |
| `76` | `8` | `uint64` | `dataOffset` | Data Section offset (`0` if absent) |
| `84` | `8` | `uint64` | `dataLength` | Data Section length |
| `92` | `8` | `uint64` | `totalArchiveBytes` | Exact total archive byte size (`>= 128`) |
| `100` | `4` | `uint32` | `rootDirCrc32` | IEEE CRC32 of raw Root Directory / Whole Body |
| `104` | `4` | `uint32` | `metadataCrc32` | IEEE CRC32 of raw Metadata (`0` if absent) |
| `108` | `4` | `uint32` | `filterCrc32` | IEEE CRC32 of raw Filter bytes (`0` if absent) |
| `112` | `4` | `uint32` | `dictOffset` | Raw Dictionary section offset (`0` if `HAS_DICT` unset) |
| `116` | `4` | `uint32` | `dictLength` | Raw Dictionary section byte length (`0` if `HAS_DICT` unset) |
| `120` | `4` | `uint32` | `dictCrc32` | IEEE CRC32 of raw Dictionary bytes (`0` if `HAS_DICT` unset) |
| `124` | `4` | `uint32` | `headerCrc32` | IEEE CRC32 of bytes `[0, 124)` |

Header invariants for `SOLID_BLOCKS`, `SOLID_BLOCK_CRC32`, and `HAS_DICT`:
- Neither `SOLID_BLOCKS`, `SOLID_BLOCK_CRC32`, nor `HAS_DICT` may be set in Mode 0 (`WHOLE`).
- `SOLID_BLOCK_CRC32` (`0x80`) MUST NOT be set unless `SOLID_BLOCKS` (`0x20`) is also set.
- When `HAS_DICT` is unset, `dictOffset`, `dictLength`, and `dictCrc32` (bytes `112..123`) MUST all be `0`.
- When `HAS_DICT` is set, `dictLength` MUST be `> 0`, `payloadCompression` MUST be `!= 0`, and `[dictOffset, dictOffset + dictLength)` MUST be verified against `dictCrc32`.

## 11. Embedded Filter Section (`HAS_FILTER`)

Stored raw (uncompressed) and verified against `header.filterCrc32`:
- `filterKind = 1` (`exact_u64`, used for `< 32` keys): `[u8 1][u32 count][u64le hashes[count]]` (strictly ascending).
- `filterKind = 2` (`binary_fuse8`, Graf & Lemire 3-wise XOR filter): `[u8 2][u64le seed][u32le segmentLength][u32le segmentCount][u32le segmentCountLength][u32le arrayLength][u8 fingerprints[arrayLength]]`.
  - Byte keys are mapped to `uint64` via deterministic 64-bit FNV-1a + Murmur64 finalizer (`hashBytes64`).
  - `uint64` keys are mixed with `seed` via `murmur64((key + seed) & 0xFFFFFFFFFFFFFFFF)`.

## 12. Prefix-Compressed Byte Key Directory (`keyMode = 1`) & Tombstone Layouts

All directory and Mode 0 bodies are compressed with `internalCompression`.

### 12.1 Mode 1 Byte Key Directory (`keyMode = 1`)
1. `count` (`varint`)
2. `restartInterval` (`varint >= 1`, default `16`)
3. `blockFlags` (`u8`: bit `0` = leaf pointers present, bit `1` = tombstones present, bit `2` = solid-block pointers present; bits `0` and `2` are mutually exclusive)
4. Optional `leafBits[ceil(count / 8)]` and `tombBits[ceil(count / 8)]`
5. `count` prefix-compressed keys: `[sharedPrefixLen: varint][suffixLen: varint][suffixBytes]`, with `sharedPrefixLen = 0` at every `i % restartInterval == 0`. Keys MUST be strictly ascending in unsigned byte lexicographical order.
6. `lengths[count]` (`varint`; `0` for tombstones; `> 0` for solid-block pointers)
7. `offsets[count]` (`u64 varint`):
   - Standard mode (bit `2` clear): `0` for tombstones or contiguous data entries, else `offset + 1`.
   - Solid-block mode (bit `2` set): `0` for tombstones or same solid block as previous live entry; `1` for contiguous next solid block (`prevBlockOffset + prevBlockLength`); else `offset + 2`.
8. `itemIndices[count]` (`varint`, present ONLY when bit `2` is set): zero-based item index within the referenced solid block (`0` for tombstones).

### 12.2 Mode 1 `uint64` Tombstone / Solid-Block Directory (`keyMode = 0` + `HAS_TOMBSTONES` or `SOLID_BLOCKS`)
Used for leaf blocks (or single-level root blocks) when `HAS_TOMBSTONES` or `SOLID_BLOCKS` is set. Two-level `uint64` Root Directories contain only leaf pointers (`runLength == 0`) and use standard `HPK1` directory encoding without `tombBits` or `itemIndices`:
1. `count` (`varint`), optional `tombBits[ceil(count / 8)]` (present ONLY when `HAS_TOMBSTONES` is set)
2. Delta-encoded ascending `u64` keys (`varintBigInt`)
3. `runLengths[count]` (`varint`; never merges tombstones or differing `itemIndex` values into one run)
4. `lengths[count]` (`varint`; `0` for tombstones; compressed solid-block byte length when `SOLID_BLOCKS` is set)
5. `offsets[count]` (`u64 varint`):
   - Without `SOLID_BLOCKS`: `0` for tombstones or contiguous data runs, else `offset + 1`.
   - With `SOLID_BLOCKS`: `0` for tombstones or same solid block as previous live entry; `1` for contiguous next solid block; else `offset + 2`.
6. `itemIndices[count]` (`varint`, present ONLY when `SOLID_BLOCKS` is set): zero-based item index inside the decoded solid block (`0` for tombstones).

### 12.3 Mode 0 (`WHOLE`) Bodies with Tombstones / Byte Keys
- **`uint64` + `HAS_TOMBSTONES`:** `[count: varint][tombBits[ceil(count/8)]][deltaKeys...]` followed by either `[lengths[count]][livePayloads...]` (non-dedup) or `[valueIndices[count]][uniqueCount: varint][uniqueLengths[uniqueCount]][uniquePayloads...]` (dedup).
- **`bytes` (`keyMode = 1`):** `[count: varint][optional tombBits[ceil(count/8)]][prefix-compressed keys (restartInterval=16)...]` followed by the same non-dedup or deduplicated payload layout as above.

## 13. `IVF1` Co-Located Vector Index Convention

- Key `0n`: `[u32le "IVF1"][u16le dim][u16le clusters][u8 quantization (0=int8, 1=binary)][u16le binaryBits][u32le seed][u32le totalItems][Int8Array centroids[clusters * dim]]`.
- Keys `1n .. clusters`: `[u32le count][u16le vecByteLen][u64le ids[count]][u64le attrFlags[count]][u8 vectors[count * vecByteLen]][varint payloadLen[count]][payloadBytes...]`.

## 14. Mode 1 Solid-Block Frame & Shared Dictionary (`SOLID_BLOCKS`, `HAS_DICT`)

### 14.1 Solid-Block Frame (`SOLID_BLOCKS`)
When `FLAG_SOLID_BLOCKS` (`0x20`) is set, each physical blob in the Mode-1 Data Section is a compressed **Solid Block** containing `1` or more physically adjacent unique payloads (typically ordered along the 2D Hilbert curve when `CLUSTERED` is set).

After decompressing `[dataOffset + entry.offset, dataOffset + entry.offset + entry.length)` with `payloadCompression` (and the archive dictionary if `HAS_DICT` is set), the uncompressed frame layout is:

1. `itemCount` (`varint`, MUST be `>= 1`)
2. `itemLengths[itemCount]` (`varint`): uncompressed byte length of each item (`0` permitted)
3. `itemPayloads`: concatenation of `itemCount` raw item slices.

Readers MUST verify that `sum(itemLengths)` equals the exact remaining bytes (no truncation or trailing bytes) and that `entry.itemIndex < itemCount`. Readers SHOULD deduplicate solid-block fetches across multi-key batches and cache decoded solid blocks in a bounded LRU cache so subsequent neighborhood lookups hit RAM with zero additional Range GETs.

When `FLAG_SOLID_BLOCK_CRC32` (`0x80`) is also set, each on-disk solid block blob is suffixed with a 4-byte little-endian IEEE CRC32 trailer computed over the preceding on-disk compressed solid block bytes (`[compressedBlock][crc32le: 4B]`). Readers MUST verify the trailer CRC32 before decompressing the solid block and reject any mismatch or `< 4`-byte blob as corrupted.

### 14.2 Shared Compression Dictionary (`HAS_DICT`)
When `FLAG_HAS_DICT` (`0x40`) is set, raw dictionary bytes at `[dictOffset, dictOffset + dictLength)` are stored uncompressed immediately after the Filter section (before Root Directory) so a single initial prefix Range GET retrieves Header, Metadata, Filter, Dictionary, and Root Directory together (`0` extra GETs).

Readers MUST verify `crc32(dictBytes) === header.dictCrc32` before passing `dictBytes` to the `payloadCompression` codec for Mode-1 payloads or solid blocks. Internal sections (Metadata, Root/Leaf Directories) are never compressed with the payload dictionary.
