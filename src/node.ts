import { open, type FileHandle } from "node:fs/promises";
import { encodePackSections, type EncodedPackSections } from "./encoder.js";
import { HexPackError } from "./errors.js";
import type {
  ByteRangeReadOptions,
  ByteRangeResponse,
  ByteSource,
  EncodeOptions,
  HexPackHeader,
  PackEntryInput,
} from "./types.js";

const WRITE_STAGE_BYTES = 1024 * 1024; // 1 MiB reusable write buffer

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

/**
 * Encode and stream an `HPK1` v1 archive directly into an already-open writable `FileHandle`
 * without allocating a contiguous full-archive buffer in memory.
 *
 * Returns the canonical decoded `HexPackHeader` describing the written archive.
 */
export async function writePackHandle(
  handle: FileHandle,
  entries: Iterable<PackEntryInput> | AsyncIterable<PackEntryInput>,
  options?: EncodeOptions,
): Promise<HexPackHeader> {
  const sections = await encodePackSections(entries, options);
  await writeSectionsToHandle(handle, sections);
  return sections.header;
}

/**
 * Encode and stream an `HPK1` v1 archive directly to a local file path without allocating a
 * contiguous full-archive buffer in memory (uses a bounded `1 MiB` write staging buffer).
 *
 * Input validation and encoding run before the target file is opened so invalid inputs never
 * truncate an existing archive. Returns the canonical `HexPackHeader` of the written file.
 */
export async function writePackFile(
  filePath: string | URL,
  entries: Iterable<PackEntryInput> | AsyncIterable<PackEntryInput>,
  options?: EncodeOptions,
): Promise<HexPackHeader> {
  const sections = await encodePackSections(entries, options);
  const handle = await open(filePath, "w");
  try {
    await writeSectionsToHandle(handle, sections);
  } finally {
    await handle.close();
  }
  return sections.header;
}
