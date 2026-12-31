import {
  DecompressionLimitError,
  HexPackError,
  InvalidPackError,
  UnsupportedCompressionError,
} from "./errors.js";
import type {
  CompressionCodec,
  CompressionCodecRegistry,
  CompressionId,
  CompressionName,
} from "./types.js";

const NAME_TO_ID: Record<CompressionName, CompressionId> = {
  none: 0,
  gzip: 1,
  "deflate-raw": 2,
  zstd: 3,
  brotli: 4,
};

const ID_TO_NAME: Record<CompressionId, CompressionName> = {
  0: "none",
  1: "gzip",
  2: "deflate-raw",
  3: "zstd",
  4: "brotli",
};

export function compressionNameToId(name: CompressionName): CompressionId {
  const id = NAME_TO_ID[name];
  if (id === undefined) {
    throw new HexPackError("INVALID_ARGUMENT", `Unknown compression name: "${String(name)}"`);
  }
  return id;
}

export function compressionIdToName(id: number): CompressionName {
  if (id === 0 || id === 1 || id === 2 || id === 3 || id === 4) {
    return ID_TO_NAME[id];
  }
  throw new UnsupportedCompressionError(id);
}

function concatChunks(chunks: readonly Uint8Array[], totalBytes: number): Uint8Array {
  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1) return chunks[0]!;
  const out = new Uint8Array(totalBytes);
  let pos = 0;
  for (const chunk of chunks) {
    out.set(chunk, pos);
    pos += chunk.byteLength;
  }
  return out;
}

/**
 * Copy a view into an isolated `Uint8Array<ArrayBuffer>` for Web Streams APIs
 * (avoids shared-backing-buffer slicing edge cases and satisfies strict TS BufferSource).
 */
function toOwnedBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

async function webStreamCompress(
  data: Uint8Array,
  format: "gzip" | "deflate-raw",
): Promise<Uint8Array> {
  if (typeof CompressionStream === "undefined") {
    throw new UnsupportedCompressionError(
      NAME_TO_ID[format],
      `Runtime does not provide Web CompressionStream for "${format}"`,
    );
  }
  const cs = new CompressionStream(format);
  const writer = cs.writable.getWriter();
  const reader = cs.readable.getReader();

  const writePromise = writer
    .write(toOwnedBytes(data))
    .then(() => writer.close())
    .catch((err: unknown) => err);

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const writeErr = await writePromise;
  if (writeErr instanceof Error) {
    throw new HexPackError("INVALID_PACK", `Compression failed (${format}): ${writeErr.message}`, {
      cause: writeErr,
    });
  }
  return concatChunks(chunks, total);
}

async function webStreamDecompress(
  data: Uint8Array,
  format: "gzip" | "deflate-raw",
  maxBytes: number,
): Promise<Uint8Array> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new HexPackError("INVALID_ARGUMENT", `maxBytes must be a non-negative safe integer`);
  }
  if (typeof DecompressionStream === "undefined") {
    throw new UnsupportedCompressionError(
      NAME_TO_ID[format],
      `Runtime does not provide Web DecompressionStream for "${format}"`,
    );
  }
  if (data.byteLength === 0) {
    throw new InvalidPackError(`Empty ${format} stream`);
  }

  const ds = new DecompressionStream(format);
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  // Feed input asynchronously so reading drains backpressure and never deadlocks.
  const writePromise = writer
    .write(toOwnedBytes(data))
    .then(() => writer.close())
    .catch(() => undefined);

  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        await writer.abort().catch(() => undefined);
        await writePromise;
        throw new DecompressionLimitError(maxBytes);
      }
      chunks.push(value);
    }
  } catch (err) {
    await writer.abort().catch(() => undefined);
    await writePromise;
    if (err instanceof DecompressionLimitError) throw err;
    throw new InvalidPackError(
      `Failed to decompress ${format} stream: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  } finally {
    reader.releaseLock();
  }

  await writePromise;
  return concatChunks(chunks, total);
}

function resolveCustomCodec(
  name: CompressionName,
  codecs?: CompressionCodecRegistry,
): CompressionCodec | undefined {
  return codecs?.[name];
}

export async function compressBytes(
  data: Uint8Array,
  compression: CompressionName,
  codecs?: CompressionCodecRegistry,
  dictionary?: Uint8Array,
): Promise<Uint8Array> {
  const activeDict = dictionary && dictionary.byteLength > 0 ? dictionary : undefined;
  const custom = resolveCustomCodec(compression, codecs);
  if (custom) {
    return custom.compress(data, activeDict);
  }
  if (activeDict) {
    throw new UnsupportedCompressionError(
      NAME_TO_ID[compression],
      `Dictionary compression for "${compression}" requires a custom codec registered via options.codecs["${compression}"]`,
    );
  }
  switch (compression) {
    case "none":
      return data.slice();
    case "gzip":
    case "deflate-raw":
      return webStreamCompress(data, compression);
    case "zstd":
      throw new UnsupportedCompressionError(
        3,
        'Compression codec "zstd" requires a custom codec registered via options.codecs.zstd',
      );
    case "brotli":
      throw new UnsupportedCompressionError(
        4,
        'Compression codec "brotli" requires a custom codec registered via options.codecs.brotli',
      );
  }
}

export async function decompressBytes(
  data: Uint8Array,
  compression: CompressionName,
  maxBytes: number,
  codecs?: CompressionCodecRegistry,
  dictionary?: Uint8Array,
): Promise<Uint8Array> {
  const activeDict = dictionary && dictionary.byteLength > 0 ? dictionary : undefined;
  const custom = resolveCustomCodec(compression, codecs);
  if (custom) {
    const out = await custom.decompress(data, maxBytes, activeDict);
    if (out.byteLength > maxBytes) {
      throw new DecompressionLimitError(maxBytes);
    }
    return out;
  }
  if (activeDict) {
    throw new UnsupportedCompressionError(
      NAME_TO_ID[compression],
      `Dictionary decompression for "${compression}" requires a custom codec registered via options.codecs["${compression}"]`,
    );
  }
  switch (compression) {
    case "none":
      if (data.byteLength > maxBytes) {
        throw new DecompressionLimitError(maxBytes);
      }
      return data.slice();
    case "gzip":
    case "deflate-raw":
      return webStreamDecompress(data, compression, maxBytes);
    case "zstd":
      throw new UnsupportedCompressionError(
        3,
        'Compression codec "zstd" requires a custom codec registered via options.codecs.zstd',
      );
    case "brotli":
      throw new UnsupportedCompressionError(
        4,
        'Compression codec "brotli" requires a custom codec registered via options.codecs.brotli',
      );
  }
}
