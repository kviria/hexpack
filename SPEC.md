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
  - `0x04..0xFF`: reserved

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
