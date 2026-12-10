import { open, type FileHandle } from "node:fs/promises";
import { HexPackError } from "./errors.js";
import type { ByteRangeReadOptions, ByteRangeResponse, ByteSource } from "./types.js";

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
