import { HexPackError, InvalidPackError, NetworkError, StalePackError } from "./errors.js";
import type {
  ByteRangeReadOptions,
  ByteRangeResponse,
  ByteSource,
  FetchSourceOptions,
  R2BucketLike,
  R2SourceOptions,
} from "./types.js";

const CONTENT_RANGE_RE = /^bytes\s+(\d+)-(\d+)\/(\d+|\*)$/i;

/** Parse an HTTP `Content-Range` header (`bytes START-END/TOTAL`). */
export function parseContentRange(
  header: string | null,
): { readonly start: number; readonly end: number; readonly total?: number } | null {
  if (!header) return null;
  const match = CONTENT_RANGE_RE.exec(header.trim());
  if (!match || !match[1] || !match[2] || !match[3]) return null;
  const start = Number(match[1]);
  const end = Number(match[2]);
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || end < start) return null;
  if (match[3] === "*") return { start, end };
  const total = Number(match[3]);
  if (!Number.isSafeInteger(total) || total <= end) return null;
  return { start, end, total };
}

function validateRangeArgs(offset: number, length: number): void {
  if (!Number.isSafeInteger(offset) || offset < 0) {
    throw new HexPackError("INVALID_ARGUMENT", `Range offset must be >= 0, got ${offset}`);
  }
  if (!Number.isSafeInteger(length) || length <= 0) {
    throw new HexPackError("INVALID_ARGUMENT", `Range length must be > 0, got ${length}`);
  }
}

/** In-memory `ByteSource` backed by a `Uint8Array` or `ArrayBuffer`. */
export function bufferSource(
  input: Uint8Array | ArrayBuffer,
  options?: { readonly etag?: string | undefined },
): ByteSource {
  const full = input instanceof Uint8Array ? input : new Uint8Array(input);
  const etag = options?.etag;

  return {
    async read(offset, length, readOpts): Promise<ByteRangeResponse> {
      validateRangeArgs(offset, length);
      if (readOpts?.signal?.aborted) {
        throw readOpts.signal.reason instanceof Error
          ? readOpts.signal.reason
          : new Error("The operation was aborted");
      }
      if (readOpts?.ifMatch && etag && readOpts.ifMatch !== etag) {
        throw new StalePackError(
          `Archive ETag mismatch (expected ${readOpts.ifMatch}, got ${etag})`,
          readOpts.ifMatch,
          etag,
        );
      }
      if (offset >= full.byteLength) {
        return { bytes: new Uint8Array(0), totalLength: full.byteLength, etag, fullArchive: false };
      }
      const end = Math.min(full.byteLength, offset + length);
      return {
        bytes: full.subarray(offset, end),
        totalLength: full.byteLength,
        etag,
        fullArchive: offset === 0 && end === full.byteLength,
      };
    },
    async size(): Promise<number> {
      return full.byteLength;
    },
  };
}

/** Browser/Node `Blob` / `File` `ByteSource` reading slices on demand without loading the entire file. */
export function blobSource(
  blob: Blob,
  options?: { readonly etag?: string | undefined },
): ByteSource {
  const etag = options?.etag;

  return {
    async read(offset, length, readOpts): Promise<ByteRangeResponse> {
      validateRangeArgs(offset, length);
      if (readOpts?.signal?.aborted) {
        throw readOpts.signal.reason instanceof Error
          ? readOpts.signal.reason
          : new Error("The operation was aborted");
      }
      if (offset >= blob.size) {
        return { bytes: new Uint8Array(0), totalLength: blob.size, etag, fullArchive: false };
      }
      const end = Math.min(blob.size, offset + length);
      const ab = await blob.slice(offset, end).arrayBuffer();
      return {
        bytes: new Uint8Array(ab),
        totalLength: blob.size,
        etag,
        fullArchive: offset === 0 && end === blob.size,
      };
    },
    async size(): Promise<number> {
      return blob.size;
    },
  };
}

/**
 * HTTP Range `ByteSource` using the Web Fetch API.
 * Supports `206 Partial Content`, `200 OK` full-archive fallback, `ETag` reporting,
 * optional `If-Match` conditional reads (`412 Precondition Failed` -> `StalePackError`), and `AbortSignal`.
 */
export function fetchSource(url: string | URL, options?: FetchSourceOptions): ByteSource {
  const targetUrl = typeof url === "string" ? url : url.toString();
  const fetchFn = options?.fetch ?? globalThis.fetch;
  if (typeof fetchFn !== "function") {
    throw new HexPackError("INVALID_ARGUMENT", "No global fetch implementation available");
  }
  const extraHeaders = options?.headers;
  const credentials = options?.credentials;
  const conditionalRequests = options?.conditionalRequests ?? false;

  return {
    async read(offset, length, readOpts?: ByteRangeReadOptions): Promise<ByteRangeResponse> {
      validateRangeArgs(offset, length);

      const headers = new Headers();
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) {
          headers.set(k, v);
        }
      }
      headers.set("Range", `bytes=${offset}-${offset + length - 1}`);
      if (conditionalRequests && readOpts?.ifMatch) {
        headers.set("If-Match", readOpts.ifMatch);
      }

      const init: RequestInit = {
        method: "GET",
        headers,
      };
      if (credentials !== undefined) {
        init.credentials = credentials;
      }
      if (readOpts?.signal !== undefined) {
        init.signal = readOpts.signal;
      }
      if (readOpts?.bypassCache === true) {
        init.cache = "reload";
      }

      let response: Response;
      try {
        response = await fetchFn(targetUrl, init);
      } catch (err) {
        if (err instanceof Error && err.name === "AbortError") throw err;
        if (readOpts?.signal?.aborted) throw err;
        // Edge runtimes (e.g. older workerd compat dates) may reject `RequestInit.cache = "reload"`.
        if (
          init.cache !== undefined &&
          err instanceof TypeError &&
          /cache/i.test(err.message)
        ) {
          const fallbackInit: RequestInit = { method: "GET", headers };
          if (credentials !== undefined) fallbackInit.credentials = credentials;
          if (readOpts?.signal !== undefined) fallbackInit.signal = readOpts.signal;
          try {
            response = await fetchFn(targetUrl, fallbackInit);
          } catch (fallbackErr) {
            if (fallbackErr instanceof Error && fallbackErr.name === "AbortError") throw fallbackErr;
            if (readOpts?.signal?.aborted) throw fallbackErr;
            throw new NetworkError(
              `HTTP fetch failed for ${targetUrl}: ${fallbackErr instanceof Error ? fallbackErr.message : String(fallbackErr)}`,
              undefined,
              { cause: fallbackErr },
            );
          }
        } else {
          throw new NetworkError(
            `HTTP fetch failed for ${targetUrl}: ${err instanceof Error ? err.message : String(err)}`,
            undefined,
            { cause: err },
          );
        }
      }

      const etag = response.headers.get("etag") ?? undefined;

      if (response.status === 412) {
        throw new StalePackError(
          `Remote archive changed during read (HTTP 412 Precondition Failed) for ${targetUrl}`,
          readOpts?.ifMatch,
          etag,
        );
      }

      if (response.status === 416) {
        if (readOpts?.ifMatch && etag && etag !== readOpts.ifMatch) {
          throw new StalePackError(
            `Remote archive changed during read (HTTP 416, ETag mismatch) for ${targetUrl}`,
            readOpts.ifMatch,
            etag,
          );
        }
        throw new NetworkError(
          `HTTP 416 Range Not Satisfiable fetching bytes=${offset}-${offset + length - 1} from ${targetUrl}`,
          416,
        );
      }

      if (response.status === 200) {
        const bytes = new Uint8Array(await response.arrayBuffer());
        return {
          bytes,
          totalLength: bytes.byteLength,
          etag,
          fullArchive: true,
        };
      }

      if (response.status === 206) {
        const contentRange = parseContentRange(response.headers.get("content-range"));
        if (contentRange && contentRange.start !== offset) {
          throw new InvalidPackError(
            `HTTP 206 Content-Range start (${contentRange.start}) did not match requested offset (${offset})`,
          );
        }
        const bytes = new Uint8Array(await response.arrayBuffer());
        if (contentRange) {
          const expectedRangeLen = contentRange.end - contentRange.start + 1;
          if (bytes.byteLength !== expectedRangeLen) {
            throw new InvalidPackError(
              `HTTP 206 body length (${bytes.byteLength}) did not match Content-Range length (${expectedRangeLen})`,
            );
          }
        }
        return {
          bytes,
          totalLength: contentRange?.total,
          etag,
          fullArchive: false,
        };
      }

      throw new NetworkError(
        `Unexpected HTTP status ${response.status} fetching range bytes=${offset}-${offset + length - 1} from ${targetUrl}`,
        response.status,
      );
    },
  };
}

/**
 * Zero-dependency structural `ByteSource` adapter for Cloudflare R2 (`R2Bucket.get` with ranged reads).
 * Throws `NetworkError(404)` when the object is absent and `StalePackError` when a conditional
 * `onlyIf.etagMatches` precondition returns a body-less `R2Object`.
 */
export function r2Source(
  bucket: R2BucketLike,
  key: string,
  options?: R2SourceOptions,
): ByteSource {
  const conditionalRequests = options?.conditionalRequests ?? false;

  return {
    async read(offset, length, readOpts?: ByteRangeReadOptions): Promise<ByteRangeResponse> {
      validateRangeArgs(offset, length);
      if (readOpts?.signal?.aborted) {
        throw readOpts.signal.reason instanceof Error
          ? readOpts.signal.reason
          : new Error("The operation was aborted");
      }

      const obj = await bucket.get(key, {
        range: { offset, length },
        ...(conditionalRequests && readOpts?.ifMatch
          ? { onlyIf: { etagMatches: readOpts.ifMatch } }
          : {}),
      });

      if (!obj) {
        throw new NetworkError(`R2 object not found: ${key}`, 404);
      }

      const etag =
        typeof obj.httpEtag === "string"
          ? obj.httpEtag
          : typeof obj.etag === "string"
            ? obj.etag
            : undefined;

      // R2 returns a body-less R2Object (missing `arrayBuffer`) when an `onlyIf` precondition fails.
      if (typeof obj.arrayBuffer !== "function") {
        throw new StalePackError(
          `R2 object precondition failed (ETag mismatch) for ${key}`,
          readOpts?.ifMatch,
          etag,
        );
      }

      const bytes = new Uint8Array(await obj.arrayBuffer());
      const totalLength =
        typeof obj.size === "number" && Number.isFinite(obj.size) ? obj.size : undefined;
      return {
        bytes,
        ...(totalLength !== undefined ? { totalLength } : {}),
        ...(etag !== undefined ? { etag } : {}),
        fullArchive: offset === 0 && totalLength !== undefined && bytes.byteLength === totalLength,
      };
    },
  };
}
