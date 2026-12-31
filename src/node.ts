import { createHash, randomBytes } from "node:crypto";
import { open, rm, type FileHandle } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as zlib from "node:zlib";
import { compressBytes, compressionNameToId } from "./compression.js";
import {
  buildIndexedArchivePrefix,
  encodeMetadataSection,
  encodePackSections,
  type EncodedPackSections,
} from "./encoder.js";
import {
  DecompressionLimitError,
  HexPackError,
  InvalidPackError,
  UnsupportedCompressionError,
} from "./errors.js";
import { resolveKeyKindId } from "./header.js";
import { latLngToHilbert } from "./hilbert.js";
import { parseKey } from "./keys.js";
import { splicePack, type SplicePackOptions, type SplicePackResult } from "./splice.js";
import {
  encodePackV2Sections,
  type EncodeV2Options,
  type HexPackV2Header,
  type PackV2EntryInput,
} from "./v2.js";
import {
  DEFAULT_HILBERT_ORDER,
  DEFAULT_LEAF_TARGET_ENTRIES,
  DEFAULT_ROOT_DIR_BUDGET_BYTES,
  DEFAULT_WHOLE_PACK_MAX_BYTES,
  type ByteRangeReadOptions,
  type ByteRangeResponse,
  type ByteSource,
  type CompressionCodec,
  type CompressionCodecRegistry,
  type EncodeOptions,
  type HexPackHeader,
  type PackEntryInput,
} from "./types.js";

const WRITE_STAGE_BYTES = 1024 * 1024; // 1 MiB reusable write buffer
const SPOOL_COMPRESS_BATCH = 32;
export const DEFAULT_SPOOL_THRESHOLD_BYTES = 32 * 1024 * 1024; // 32 MiB

export interface NodeWriteOptions extends EncodeOptions {
  /**
   * Spill compressed payloads to a temporary disk spool file once unique payload bytes exceed
   * this threshold (keeping peak V8 heap bounded for multi-gigabyte archives).
   * Set `Infinity` to force strictly in-memory encoding. Default `33554432` (32 MiB).
   */
  readonly spoolThresholdBytes?: number | undefined;
  /**
   * Directory for transient disk spool files (deleted automatically on completion or error).
   * Defaults to `os.tmpdir()`.
   */
  readonly tempDir?: string | undefined;
}

export interface ClosableByteSource extends ByteSource {
  close(): Promise<void>;
}

/**
 * Node.js `ByteSource` backed by an already-open `fs/promises` `FileHandle`.
 * Performs direct positioned `pread` calls without loading the whole archive into memory.
 */
export function fileHandleSource(
  handle: FileHandle,
  options?: { readonly etag?: string | undefined },
): ByteSource {
  const etag = options?.etag;
  let cachedSize: number | undefined;

  const getSize = async (): Promise<number> => {
    if (cachedSize === undefined) {
      const st = await handle.stat();
      cachedSize = st.size;
    }
    return cachedSize;
  };

  return {
    async read(offset, length, readOpts?: ByteRangeReadOptions): Promise<ByteRangeResponse> {
      if (!Number.isSafeInteger(offset) || offset < 0) {
        throw new HexPackError("INVALID_ARGUMENT", `Range offset must be >= 0, got ${offset}`);
      }
      if (!Number.isSafeInteger(length) || length <= 0) {
        throw new HexPackError("INVALID_ARGUMENT", `Range length must be > 0, got ${length}`);
      }
      if (readOpts?.signal?.aborted) {
        throw readOpts.signal.reason instanceof Error
          ? readOpts.signal.reason
          : new Error("The operation was aborted");
      }

      const totalLength = await getSize();
      if (offset >= totalLength) {
        return { bytes: new Uint8Array(0), totalLength, etag, fullArchive: false };
      }

      const toRead = Math.min(length, totalLength - offset);
      const buffer = new Uint8Array(toRead);
      let bytesRead = 0;
      while (bytesRead < toRead) {
        const res = await handle.read(buffer, bytesRead, toRead - bytesRead, offset + bytesRead);
        if (res.bytesRead === 0) break;
        bytesRead += res.bytesRead;
      }

      const slice = bytesRead === toRead ? buffer : buffer.subarray(0, bytesRead);
      return {
        bytes: slice,
        totalLength,
        etag,
        fullArchive: offset === 0 && bytesRead === totalLength,
      };
    },
    size: getSize,
  };
}

/**
 * Node.js `ByteSource` for a local file path. Opens the file lazily on first read;
 * call `source.close()` when finished to release the file descriptor.
 */
export function fileSource(
  filePath: string | URL,
  options?: { readonly etag?: string | undefined },
): ClosableByteSource {
  let handlePromise: Promise<FileHandle> | null = null;
  let delegatePromise: Promise<ByteSource> | null = null;
  let closed = false;

  const ensureDelegate = (): Promise<ByteSource> => {
    if (closed) {
      return Promise.reject(new HexPackError("INVALID_ARGUMENT", "fileSource is already closed"));
    }
    if (!delegatePromise) {
      handlePromise = open(filePath, "r");
      delegatePromise = handlePromise.then((h) => fileHandleSource(h, options));
    }
    return delegatePromise;
  };

  return {
    async read(offset, length, readOpts): Promise<ByteRangeResponse> {
      const delegate = await ensureDelegate();
      return delegate.read(offset, length, readOpts);
    },
    async size(): Promise<number | undefined> {
      const delegate = await ensureDelegate();
      return delegate.size?.();
    },
    async close(): Promise<void> {
      closed = true;
      if (handlePromise) {
        const h = await handlePromise.catch(() => null);
        handlePromise = null;
        delegatePromise = null;
        if (h) await h.close();
      }
    },
  };
}

async function writeAll(
  handle: FileHandle,
  buffer: Uint8Array,
  length: number,
  fileOffset: number,
): Promise<number> {
  let written = 0;
  while (written < length) {
    const res = await handle.write(buffer, written, length - written, fileOffset + written);
    if (res.bytesWritten === 0) {
      throw new HexPackError("INVALID_PACK", "Short write (0 bytes written) while writing archive");
    }
    written += res.bytesWritten;
  }
  return fileOffset + written;
}

async function writeSectionsToHandle(
  handle: FileHandle,
  sections: EncodedPackSections,
): Promise<void> {
  const stage = new Uint8Array(Math.min(WRITE_STAGE_BYTES, Math.max(4096, sections.totalArchiveBytes)));
  let stageLen = 0;
  let fileOffset = 0;

  const flush = async (): Promise<void> => {
    if (stageLen === 0) return;
    fileOffset = await writeAll(handle, stage, stageLen, fileOffset);
    stageLen = 0;
  };

  const pushChunk = async (chunk: Uint8Array): Promise<void> => {
    if (chunk.byteLength === 0) return;
    if (chunk.byteLength >= stage.byteLength) {
      await flush();
      fileOffset = await writeAll(handle, chunk, chunk.byteLength, fileOffset);
      return;
    }
    if (stageLen + chunk.byteLength > stage.byteLength) {
      await flush();
    }
    stage.set(chunk, stageLen);
    stageLen += chunk.byteLength;
  };

  await pushChunk(sections.headerBytes);
  await pushChunk(sections.metadataBytes);
  await pushChunk(sections.rootDirBytes);
  await pushChunk(sections.leafDirsBytes);
  for (const blob of sections.dataBlobs) {
    await pushChunk(blob);
  }
  await flush();
}

async function readExact(
  handle: FileHandle,
  buffer: Uint8Array,
  length: number,
  fileOffset: number,
): Promise<void> {
  let offset = 0;
  while (offset < length) {
    const res = await handle.read(buffer, offset, length - offset, fileOffset + offset);
    if (res.bytesRead === 0) {
      throw new HexPackError("INVALID_PACK", "Unexpected EOF while reading temporary spool file");
    }
    offset += res.bytesRead;
  }
}

function isSyncIterable<T>(
  input: Iterable<T> | AsyncIterable<T>,
): input is Iterable<T> {
  return (
    input !== null &&
    typeof input === "object" &&
    Symbol.iterator in input &&
    typeof (input as Iterable<T>)[Symbol.iterator] === "function"
  );
}

function isAsyncIterable<T>(
  input: Iterable<T> | AsyncIterable<T>,
): input is AsyncIterable<T> {
  return (
    input !== null &&
    typeof input === "object" &&
    Symbol.asyncIterator in input &&
    typeof (input as AsyncIterable<T>)[Symbol.asyncIterator] === "function"
  );
}

function sha256DedupKey(preFlag: number, payloadCompressionNone: boolean, bytes: Uint8Array): string {
  const digest = createHash("sha256").update(bytes).digest("hex");
  return payloadCompressionNone
    ? `${bytes.byteLength}:${digest}`
    : `${preFlag}:${bytes.byteLength}:${digest}`;
}

async function writePackAdaptive(
  entries: Iterable<PackEntryInput> | AsyncIterable<PackEntryInput>,
  options: NodeWriteOptions | undefined,
  writeToTarget: (writeFn: (handle: FileHandle) => Promise<void>) => Promise<void>,
): Promise<HexPackHeader> {
  const spoolThresholdBytes = options?.spoolThresholdBytes ?? DEFAULT_SPOOL_THRESHOLD_BYTES;
  if (
    spoolThresholdBytes !== Number.POSITIVE_INFINITY &&
    (!Number.isSafeInteger(spoolThresholdBytes) || spoolThresholdBytes < 0)
  ) {
    throw new HexPackError(
      "INVALID_ARGUMENT",
      `spoolThresholdBytes must be a non-negative safe integer or Infinity, got ${spoolThresholdBytes}`,
    );
  }

  if (spoolThresholdBytes === Number.POSITIVE_INFINITY) {
    const sections = await encodePackSections(entries, options);
    await writeToTarget((handle) => writeSectionsToHandle(handle, sections));
    return sections.header;
  }

  const wholePackMaxBytes = options?.wholePackMaxBytes ?? DEFAULT_WHOLE_PACK_MAX_BYTES;
  const rootDirBudgetBytes = options?.rootDirBudgetBytes ?? DEFAULT_ROOT_DIR_BUDGET_BYTES;
  const leafTargetEntries = options?.leafTargetEntries ?? DEFAULT_LEAF_TARGET_ENTRIES;
  const internalCompression = options?.internalCompression ?? "gzip";
  const payloadCompression = options?.payloadCompression ?? "gzip";
  const deduplicate = options?.deduplicate ?? true;
  const hilbertOrder = options?.hilbertOrder ?? DEFAULT_HILBERT_ORDER;
  const codecs = options?.codecs;

  if (!Number.isSafeInteger(wholePackMaxBytes) || wholePackMaxBytes < 0) {
    throw new HexPackError("INVALID_ARGUMENT", `wholePackMaxBytes must be >= 0, got ${wholePackMaxBytes}`);
  }
  if (!Number.isSafeInteger(rootDirBudgetBytes) || rootDirBudgetBytes < 64) {
    throw new HexPackError("INVALID_ARGUMENT", `rootDirBudgetBytes must be >= 64, got ${rootDirBudgetBytes}`);
  }
  if (!Number.isInteger(leafTargetEntries) || leafTargetEntries < 2) {
    throw new HexPackError("INVALID_ARGUMENT", `leafTargetEntries must be >= 2, got ${leafTargetEntries}`);
  }

  const internalCompressionId = compressionNameToId(internalCompression);
  const payloadCompressionId = compressionNameToId(payloadCompression);
  const keyKind = resolveKeyKindId(options?.keyKind);
  const validateGzipMagic = payloadCompression === "gzip" && codecs?.gzip === undefined;
  const payloadCompressionNone = payloadCompression === "none";

  // Pre-validate & compress optional metadata before iterating or creating any temp file.
  const metadata = await encodeMetadataSection(options?.metadata, internalCompression, codecs);

  const entryKeys: bigint[] = [];
  const entryHilberts: number[] = [];
  const entryUniqueIdx: number[] = [];
  const bufferedEntries: PackEntryInput[] = [];
  let allHaveCoords = true;
  let hasPrecompressed = false;

  const dedupMap = deduplicate ? new Map<string, number>() : null;
  const uniqueRawValues: Array<Uint8Array | undefined> = [];
  const uniquePreFlags: number[] = [];
  const uniqueSpoolOffset: number[] = [];
  const uniqueCompressedLength: number[] = [];
  let uniqueCount = 0;
  let rawUniqueTotalBytes = 0;

  let spooled = false;
  let spoolPath: string | null = null;
  let spoolHandle: FileHandle | null = null;
  let spoolCursor = 0;
  let pendingBatch: Array<{ uIdx: number; raw: Uint8Array; preFlag: number }> = [];

  const flushSpoolBatch = async (
    batch: readonly { uIdx: number; raw: Uint8Array; preFlag: number }[],
  ): Promise<void> => {
    if (batch.length === 0 || !spoolHandle) return;
    const compressed = await Promise.all(
      batch.map((item) =>
        item.preFlag === 1 || payloadCompressionNone
          ? Promise.resolve(item.raw)
          : compressBytes(item.raw, payloadCompression, codecs),
      ),
    );
    for (let i = 0; i < batch.length; i += 1) {
      const uIdx = batch[i]!.uIdx;
      const blob = compressed[i]!;
      uniqueSpoolOffset[uIdx] = spoolCursor;
      uniqueCompressedLength[uIdx] = blob.byteLength;
      if (blob.byteLength > 0) {
        spoolCursor = await writeAll(spoolHandle, blob, blob.byteLength, spoolCursor);
      }
    }
  };

  const activateSpool = async (): Promise<void> => {
    const baseDir = options?.tempDir ?? tmpdir();
    spoolPath = join(
      baseDir,
      `hexpack-spool-${process.pid}-${randomBytes(8).toString("hex")}.tmp`,
    );
    spoolHandle = await open(spoolPath, "w+");
    spooled = true;
    bufferedEntries.length = 0;

    for (let start = 0; start < uniqueCount; start += SPOOL_COMPRESS_BATCH) {
      const end = Math.min(uniqueCount, start + SPOOL_COMPRESS_BATCH);
      const batch: Array<{ uIdx: number; raw: Uint8Array; preFlag: number }> = [];
      for (let u = start; u < end; u += 1) {
        const raw = uniqueRawValues[u]!;
        uniqueRawValues[u] = undefined;
        batch.push({ uIdx: u, raw, preFlag: uniquePreFlags[u]! });
      }
      await flushSpoolBatch(batch);
    }
    uniqueRawValues.length = 0;
  };

  const ingestOne = async (item: PackEntryInput): Promise<void> => {
    const key = parseKey(item.key);
    if (!(item.value instanceof Uint8Array)) {
      throw new HexPackError("INVALID_ARGUMENT", "Entry value must be a Uint8Array");
    }
    const precompressed = item.precompressed === true;
    if (precompressed && !payloadCompressionNone) {
      if (item.value.byteLength === 0) {
        throw new HexPackError(
          "INVALID_ARGUMENT",
          `Precompressed payload for key 0x${key.toString(16)} cannot be empty when payloadCompression is "${payloadCompression}"`,
        );
      }
      if (
        validateGzipMagic &&
        (item.value.byteLength < 18 || item.value[0] !== 0x1f || item.value[1] !== 0x8b)
      ) {
        throw new HexPackError(
          "INVALID_ARGUMENT",
          `Precompressed gzip payload for key 0x${key.toString(16)} is not a valid RFC 1952 gzip stream`,
        );
      }
      hasPrecompressed = true;
    }

    if (item.coord !== undefined) {
      const h = latLngToHilbert(item.coord[0], item.coord[1], hilbertOrder);
      if (allHaveCoords) entryHilberts.push(h);
    } else if (allHaveCoords) {
      allHaveCoords = false;
      entryHilberts.length = 0;
    }

    const preFlag = precompressed && !payloadCompressionNone ? 1 : 0;
    let uIdx: number;
    let isNewUnique = false;

    if (dedupMap !== null) {
      const dedupKey = sha256DedupKey(preFlag, payloadCompressionNone, item.value);
      const existing = dedupMap.get(dedupKey);
      if (existing !== undefined) {
        uIdx = existing;
      } else {
        uIdx = uniqueCount;
        uniqueCount += 1;
        dedupMap.set(dedupKey, uIdx);
        uniquePreFlags.push(preFlag);
        rawUniqueTotalBytes += item.value.byteLength;
        isNewUnique = true;
      }
    } else {
      uIdx = uniqueCount;
      uniqueCount += 1;
      uniquePreFlags.push(preFlag);
      rawUniqueTotalBytes += item.value.byteLength;
      isNewUnique = true;
    }

    entryKeys.push(key);
    entryUniqueIdx.push(uIdx);

    if (!spooled) {
      if (isNewUnique) {
        uniqueRawValues.push(item.value);
      }
      bufferedEntries.push({
        key,
        value: uniqueRawValues[uIdx]!,
        coord: item.coord,
        precompressed,
      });

      const canStillBeMode0 =
        wholePackMaxBytes > 0 &&
        !(hasPrecompressed && !payloadCompressionNone) &&
        rawUniqueTotalBytes + entryKeys.length * 10 <=
          Math.max(wholePackMaxBytes * 16, 4 * 1024 * 1024);

      if (!canStillBeMode0 && rawUniqueTotalBytes > spoolThresholdBytes) {
        await activateSpool();
      }
    } else if (isNewUnique) {
      pendingBatch.push({ uIdx, raw: item.value, preFlag });
      if (pendingBatch.length >= SPOOL_COMPRESS_BATCH) {
        const batch = pendingBatch;
        pendingBatch = [];
        await flushSpoolBatch(batch);
      }
    }
  };

  try {
    if (isSyncIterable(entries)) {
      for (const item of entries) {
        await ingestOne(item);
      }
    } else if (isAsyncIterable(entries)) {
      for await (const item of entries) {
        await ingestOne(item);
      }
    } else {
      throw new HexPackError("INVALID_ARGUMENT", "entries must be an Iterable or AsyncIterable");
    }

    if (!spooled) {
      const sections = await encodePackSections(bufferedEntries, options);
      await writeToTarget((handle) => writeSectionsToHandle(handle, sections));
      return sections.header;
    }

    if (pendingBatch.length > 0) {
      const batch = pendingBatch;
      pendingBatch = [];
      await flushSpoolBatch(batch);
    }

    dedupMap?.clear();
    const entryCount = entryKeys.length;
    const entryOrder = Array.from({ length: entryCount }, (_, i) => i);
    entryOrder.sort((a, b) => {
      const ka = entryKeys[a]!;
      const kb = entryKeys[b]!;
      return ka < kb ? -1 : ka > kb ? 1 : 0;
    });

    const sortedKeys = new Array<bigint>(entryCount);
    const entryToUnique = new Uint32Array(entryCount);
    const firstKey = new Array<bigint>(uniqueCount);
    const minHilbert = allHaveCoords ? new Float64Array(uniqueCount) : null;
    if (minHilbert !== null) minHilbert.fill(Infinity);

    for (let i = 0; i < entryCount; i += 1) {
      const origIdx = entryOrder[i]!;
      const key = entryKeys[origIdx]!;
      if (i > 0 && key === sortedKeys[i - 1]!) {
        throw new HexPackError(
          "INVALID_ARGUMENT",
          `Duplicate key in pack input: 0x${key.toString(16)}`,
        );
      }
      const u = entryUniqueIdx[origIdx]!;
      sortedKeys[i] = key;
      entryToUnique[i] = u;
      if (firstKey[u] === undefined) {
        firstKey[u] = key;
      }
      if (minHilbert !== null) {
        const h = entryHilberts[origIdx]!;
        if (h < minHilbert[u]!) {
          minHilbert[u] = h;
        }
      }
    }

    // Release temporary ingestion arrays before directory/target writes.
    entryKeys.length = 0;
    entryHilberts.length = 0;
    entryUniqueIdx.length = 0;

    const uniqueOrder = Array.from({ length: uniqueCount }, (_, u) => u);
    if (minHilbert !== null) {
      uniqueOrder.sort((a, b) => {
        const diff = minHilbert[a]! - minHilbert[b]!;
        if (diff !== 0) return diff;
        return firstKey[a]! < firstKey[b]! ? -1 : firstKey[a]! > firstKey[b]! ? 1 : 0;
      });
    } else {
      uniqueOrder.sort((a, b) =>
        firstKey[a]! < firstKey[b]! ? -1 : firstKey[a]! > firstKey[b]! ? 1 : 0,
      );
    }

    const uniquePhysicalOffset = new Float64Array(uniqueCount);
    const uniquePhysicalLength = new Uint32Array(uniqueCount);
    let dataLength = 0;
    for (let pos = 0; pos < uniqueOrder.length; pos += 1) {
      const uIdx = uniqueOrder[pos]!;
      const len = uniqueCompressedLength[uIdx]!;
      uniquePhysicalOffset[uIdx] = dataLength;
      uniquePhysicalLength[uIdx] = len;
      dataLength += len;
    }

    const prefix = await buildIndexedArchivePrefix({
      sortedKeys,
      entryToUnique,
      uniquePhysicalOffset,
      uniquePhysicalLength,
      dataLength,
      uniqueCount,
      allHaveCoords,
      actuallyDeduplicated: deduplicate && uniqueCount < entryCount,
      internalCompression,
      internalCompressionId,
      payloadCompressionId,
      keyKind,
      rootDirBudgetBytes,
      leafTargetEntries,
      codecs,
      metadata,
    });

    const activeSpool = spoolHandle!;
    await writeToTarget(async (targetHandle) => {
      const stage = new Uint8Array(
        Math.min(WRITE_STAGE_BYTES, Math.max(4096, prefix.totalArchiveBytes)),
      );
      const readBuf = new Uint8Array(WRITE_STAGE_BYTES);
      let stageLen = 0;
      let fileOffset = 0;

      const flush = async (): Promise<void> => {
        if (stageLen === 0) return;
        fileOffset = await writeAll(targetHandle, stage, stageLen, fileOffset);
        stageLen = 0;
      };

      const pushSlice = async (buf: Uint8Array, len: number): Promise<void> => {
        if (len === 0) return;
        if (len >= stage.byteLength) {
          await flush();
          fileOffset = await writeAll(targetHandle, buf, len, fileOffset);
          return;
        }
        if (stageLen + len > stage.byteLength) {
          await flush();
        }
        stage.set(len === buf.byteLength ? buf : buf.subarray(0, len), stageLen);
        stageLen += len;
      };

      await pushSlice(prefix.headerBytes, prefix.headerBytes.byteLength);
      await pushSlice(prefix.metadataBytes, prefix.metadataBytes.byteLength);
      await pushSlice(prefix.rootDirBytes, prefix.rootDirBytes.byteLength);
      await pushSlice(prefix.leafDirsBytes, prefix.leafDirsBytes.byteLength);

      for (let pos = 0; pos < uniqueOrder.length; pos += 1) {
        const uIdx = uniqueOrder[pos]!;
        let remaining = uniqueCompressedLength[uIdx]!;
        let srcOffset = uniqueSpoolOffset[uIdx]!;
        while (remaining > 0) {
          const chunkLen = Math.min(remaining, readBuf.byteLength);
          await readExact(activeSpool, readBuf, chunkLen, srcOffset);
          await pushSlice(readBuf, chunkLen);
          srcOffset += chunkLen;
          remaining -= chunkLen;
        }
      }
      await flush();
    });

    return prefix.header;
  } finally {
    if (spoolHandle) {
      await spoolHandle.close().catch(() => {});
    }
    if (spoolPath) {
      await rm(spoolPath, { force: true }).catch(() => {});
    }
  }
}

/**
 * Encode and stream an `HPK1` v1 archive directly into an already-open writable `FileHandle`
 * without allocating a contiguous full-archive buffer in memory. Automatically spills compressed
 * payloads to a transient disk spool file once unique payload bytes exceed `spoolThresholdBytes`
 * (default `32 MiB`) so multi-gigabyte archives encode in bounded RAM.
 *
 * Returns the canonical decoded `HexPackHeader` describing the written archive.
 */
export async function writePackHandle(
  handle: FileHandle,
  entries: Iterable<PackEntryInput> | AsyncIterable<PackEntryInput>,
  options?: NodeWriteOptions,
): Promise<HexPackHeader> {
  return writePackAdaptive(entries, options, (writeFn) => writeFn(handle));
}

/**
 * Encode and stream an `HPK1` v1 archive directly to a local file path without allocating a
 * contiguous full-archive buffer in memory. Automatically spills compressed payloads to a
 * transient disk spool file once unique payload bytes exceed `spoolThresholdBytes` (default `32 MiB`).
 *
 * Input validation, duplicate-key checks, and directory construction run before the target file
 * is opened so invalid inputs never truncate an existing archive. Returns the canonical
 * `HexPackHeader` of the written file.
 */
export async function writePackFile(
  filePath: string | URL,
  entries: Iterable<PackEntryInput> | AsyncIterable<PackEntryInput>,
  options?: NodeWriteOptions,
): Promise<HexPackHeader> {
  return writePackAdaptive(entries, options, async (writeFn) => {
    const handle = await open(filePath, "w");
    try {
      await writeFn(handle);
    } finally {
      await handle.close();
    }
  });
}

async function streamV2SectionsToHandle(
  handle: FileHandle,
  sections: Awaited<ReturnType<typeof encodePackV2Sections>>,
): Promise<HexPackV2Header> {
  const stageSize = Math.min(WRITE_STAGE_BYTES, Math.max(4096, sections.totalArchiveBytes));
  const stage = new Uint8Array(stageSize);
  let stageLen = 0;
  let fileOffset = 0;

  const flush = async (): Promise<void> => {
    if (stageLen === 0) return;
    fileOffset = await writeAll(handle, stage, stageLen, fileOffset);
    stageLen = 0;
  };

  const push = async (buf: Uint8Array): Promise<void> => {
    const len = buf.byteLength;
    if (len === 0) return;
    if (len >= stage.byteLength) {
      await flush();
      fileOffset = await writeAll(handle, buf, len, fileOffset);
      return;
    }
    if (stageLen + len > stage.byteLength) {
      await flush();
    }
    stage.set(buf, stageLen);
    stageLen += len;
  };

  await push(sections.headerBytes);
  await push(sections.metadataBytes);
  await push(sections.filterBytes);
  await push(sections.dictBytes);
  await push(sections.rootDirBytes);
  await push(sections.leafDirsBytes);
  for (const blob of sections.dataBlobs) {
    await push(blob);
  }
  await flush();
  return sections.header;
}

// ---------------------------------------------------------------------------
// Built-in Zero-Dependency Node.js Codecs (Brotli, Deflate+Dict, Zstd+Dict)
// ---------------------------------------------------------------------------

interface NativeZstdZlib {
  readonly zstdCompressSync?: (
    buf: Uint8Array,
    options?: { readonly dictionary?: Uint8Array; readonly params?: Record<number, number> },
  ) => Buffer;
  readonly zstdDecompressSync?: (
    buf: Uint8Array,
    options?: { readonly dictionary?: Uint8Array; readonly maxOutputLength?: number },
  ) => Buffer;
  readonly constants: typeof zlib.constants & { readonly ZSTD_c_compressionLevel?: number };
}

function toUint8View(buf: Buffer): Uint8Array {
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function assertValidMaxBytes(maxBytes: number): void {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new HexPackError("INVALID_ARGUMENT", `maxBytes must be a non-negative safe integer, got ${maxBytes}`);
  }
}

function isOutputLimitError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const code = (err as NodeJS.ErrnoException).code;
  return code === "ERR_BUFFER_TOO_LARGE" || code === "ERR_OUT_OF_RANGE";
}

/**
 * Zero-dependency Node.js Brotli `CompressionCodec` powered by built-in `node:zlib`.
 * Enforces `maxBytes` decompression limits via `maxOutputLength`.
 */
export function nodeBrotliCodec(options?: {
  /** Brotli compression quality (`0..11`). Default `6`. */
  readonly quality?: number | undefined;
}): CompressionCodec {
  const quality = options?.quality ?? 6;
  if (!Number.isInteger(quality) || quality < 0 || quality > 11) {
    throw new HexPackError("INVALID_ARGUMENT", `Brotli quality must be an integer in [0, 11], got ${quality}`);
  }
  return {
    async compress(data: Uint8Array, dictionary?: Uint8Array): Promise<Uint8Array> {
      if (dictionary && dictionary.byteLength > 0) {
        throw new UnsupportedCompressionError(
          4,
          'Node built-in "brotli" codec does not support custom raw archive dictionaries; use "zstd" or "deflate-raw" for dictionary compression',
        );
      }
      const out = zlib.brotliCompressSync(data, {
        params: { [zlib.constants.BROTLI_PARAM_QUALITY]: quality },
      });
      return toUint8View(out);
    },
    async decompress(data: Uint8Array, maxBytes: number, dictionary?: Uint8Array): Promise<Uint8Array> {
      assertValidMaxBytes(maxBytes);
      if (dictionary && dictionary.byteLength > 0) {
        throw new UnsupportedCompressionError(
          4,
          'Node built-in "brotli" codec does not support custom raw archive dictionaries',
        );
      }
      if (data.byteLength === 0) throw new InvalidPackError("Empty brotli stream");
      try {
        const out = zlib.brotliDecompressSync(data, { maxOutputLength: maxBytes });
        return toUint8View(out);
      } catch (err) {
        if (isOutputLimitError(err)) throw new DecompressionLimitError(maxBytes);
        throw new InvalidPackError(
          `Failed to decompress brotli stream: ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }
    },
  };
}

/**
 * Zero-dependency Node.js `deflate-raw` `CompressionCodec` with native preset dictionary support
 * (`node:zlib` `deflateRawSync`/`inflateRawSync`), working across all Node.js `>= 20` runtimes.
 */
export function nodeDeflateDictCodec(options?: {
  /** Deflate compression level (`0..9`). Default `6`. */
  readonly level?: number | undefined;
}): CompressionCodec {
  const level = options?.level ?? 6;
  if (!Number.isInteger(level) || level < 0 || level > 9) {
    throw new HexPackError("INVALID_ARGUMENT", `Deflate level must be an integer in [0, 9], got ${level}`);
  }
  return {
    async compress(data: Uint8Array, dictionary?: Uint8Array): Promise<Uint8Array> {
      const out = zlib.deflateRawSync(data, {
        level,
        ...(dictionary && dictionary.byteLength > 0 ? { dictionary } : {}),
      });
      return toUint8View(out);
    },
    async decompress(data: Uint8Array, maxBytes: number, dictionary?: Uint8Array): Promise<Uint8Array> {
      assertValidMaxBytes(maxBytes);
      if (data.byteLength === 0) throw new InvalidPackError("Empty deflate-raw stream");
      try {
        const out = zlib.inflateRawSync(data, {
          maxOutputLength: maxBytes,
          ...(dictionary && dictionary.byteLength > 0 ? { dictionary } : {}),
        });
        return toUint8View(out);
      } catch (err) {
        if (isOutputLimitError(err)) throw new DecompressionLimitError(maxBytes);
        throw new InvalidPackError(
          `Failed to decompress deflate-raw stream: ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }
    },
  };
}

/**
 * Zero-dependency Node.js Zstd `CompressionCodec` (with native archive dictionary support) powered
 * by Node.js `>= 22.15` built-in `node:zlib` `zstdCompressSync` / `zstdDecompressSync`.
 */
export function nodeZstdCodec(options?: {
  /** Zstd compression level (`1..22`). Default `9`. */
  readonly level?: number | undefined;
}): CompressionCodec {
  const level = options?.level ?? 9;
  if (!Number.isInteger(level) || level < 1 || level > 22) {
    throw new HexPackError("INVALID_ARGUMENT", `Zstd level must be an integer in [1, 22], got ${level}`);
  }
  const nz = zlib as unknown as NativeZstdZlib;
  if (typeof nz.zstdCompressSync !== "function" || typeof nz.zstdDecompressSync !== "function") {
    throw new UnsupportedCompressionError(
      3,
      "Native node:zlib Zstd requires Node.js >= 22.15; provide a custom codec via options.codecs.zstd",
    );
  }
  const compressFn = nz.zstdCompressSync;
  const decompressFn = nz.zstdDecompressSync;
  const levelParam = nz.constants.ZSTD_c_compressionLevel;

  return {
    async compress(data: Uint8Array, dictionary?: Uint8Array): Promise<Uint8Array> {
      const params = levelParam !== undefined ? { [levelParam]: level } : undefined;
      const out = compressFn(data, {
        ...(dictionary && dictionary.byteLength > 0 ? { dictionary } : {}),
        ...(params ? { params } : {}),
      });
      return toUint8View(out);
    },
    async decompress(data: Uint8Array, maxBytes: number, dictionary?: Uint8Array): Promise<Uint8Array> {
      assertValidMaxBytes(maxBytes);
      if (data.byteLength === 0) throw new InvalidPackError("Empty zstd stream");
      try {
        const out = decompressFn(data, {
          maxOutputLength: maxBytes,
          ...(dictionary && dictionary.byteLength > 0 ? { dictionary } : {}),
        });
        return toUint8View(out);
      } catch (err) {
        if (isOutputLimitError(err)) throw new DecompressionLimitError(maxBytes);
        throw new InvalidPackError(
          `Failed to decompress zstd stream: ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }
    },
  };
}

/**
 * Convenience zero-dependency Node.js codec registry combining built-in `brotli`, dictionary-capable
 * `deflate-raw`, and native `zstd` (including dictionary support when running on Node.js `>= 22.15`).
 */
export function nodeCodecs(options?: {
  readonly brotliQuality?: number | undefined;
  readonly zstdLevel?: number | undefined;
  readonly deflateLevel?: number | undefined;
}): CompressionCodecRegistry {
  const nz = zlib as unknown as NativeZstdZlib;
  const hasZstd =
    typeof nz.zstdCompressSync === "function" && typeof nz.zstdDecompressSync === "function";
  return {
    brotli: nodeBrotliCodec({ quality: options?.brotliQuality }),
    "deflate-raw": nodeDeflateDictCodec({ level: options?.deflateLevel }),
    ...(hasZstd ? { zstd: nodeZstdCodec({ level: options?.zstdLevel }) } : {}),
  };
}

/**
 * Encode and stream an `HPK2` v2 archive directly into an already-open writable `FileHandle`
 * without allocating a single monolithic full-archive buffer.
 */
export async function writePackV2Handle(
  handle: FileHandle,
  entries: Iterable<PackV2EntryInput> | AsyncIterable<PackV2EntryInput>,
  options?: EncodeV2Options,
): Promise<HexPackV2Header> {
  const sections = await encodePackV2Sections(entries, options);
  return streamV2SectionsToHandle(handle, sections);
}

/**
 * Encode and stream an `HPK2` v2 archive directly to a local file path.
 * Validates inputs and builds all sections before opening the target file so errors never
 * truncate an existing archive.
 */
export async function writePackV2File(
  filePath: string | URL,
  entries: Iterable<PackV2EntryInput> | AsyncIterable<PackV2EntryInput>,
  options?: EncodeV2Options,
): Promise<HexPackV2Header> {
  const sections = await encodePackV2Sections(entries, options);
  const handle = await open(filePath, "w");
  try {
    return await streamV2SectionsToHandle(handle, sections);
  } finally {
    await handle.close();
  }
}

/**
 * Zero-recompress splice of a local base `.hpk` file (`HPK1` or `HPK2`) directly to `outPath`.
 */
export async function splicePackFile(
  baseFilePath: string | URL,
  outFilePath: string | URL,
  options?: Omit<SplicePackOptions, "base">,
): Promise<Omit<SplicePackResult, "bytes">> {
  const src = fileSource(baseFilePath);
  let res: SplicePackResult;
  try {
    res = await splicePack({ ...options, base: src });
  } finally {
    await src.close();
  }
  const handle = await open(outFilePath, "w");
  try {
    await writeAll(handle, res.bytes, res.bytes.byteLength, 0);
  } finally {
    await handle.close();
  }
  return { header: res.header, stats: res.stats };
}
