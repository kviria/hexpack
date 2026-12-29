import { HexPackError, InvalidPackError } from "./errors.js";
import type { ReadCallOptions, ReadStats } from "./types.js";
import { encodePackV2, type EncodeV2Options, type HexPackV2Reader } from "./v2.js";
import { ByteReader, ByteWriter } from "./varint.js";

const IVF_MAGIC = 0x31465649; // "IVF1" LE
const IVF_HEADER_KEY = 0n;

export type VectorQuantization = "int8" | "binary";

// ---------------------------------------------------------------------------
// Zero-Dependency Quantized Vector Math Kernels (V8 / Worker Optimized)
// ---------------------------------------------------------------------------

/** L2-normalize a Float32 vector and quantize to signed `Int8Array` in `[-127, 127]`. */
export function quantizeFloat32ToInt8(vec: Float32Array | readonly number[]): Int8Array {
  const dim = vec.length;
  let n2 = 0;
  for (let i = 0; i < dim; i += 1) {
    const v = vec[i]!;
    if (!Number.isFinite(v)) {
      throw new HexPackError("INVALID_ARGUMENT", `Vector component [${i}] is not finite: ${v}`);
    }
    n2 += v * v;
  }
  const inv = n2 > 0 ? 127 / Math.sqrt(n2) : 0;
  const out = new Int8Array(dim);
  for (let i = 0; i < dim; i += 1) {
    const q = Math.round(vec[i]! * inv);
    out[i] = q < -127 ? -127 : q > 127 ? 127 : q;
  }
  return out;
}

/** 8x-unrolled inner product of two `Int8Array` slices. */
export function dotInt8(
  a: Int8Array,
  b: Int8Array,
  aOffset = 0,
  bOffset = 0,
  dim = a.length - aOffset,
): number {
  if (aOffset < 0 || bOffset < 0 || dim < 0 || aOffset + dim > a.length || bOffset + dim > b.length) {
    throw new HexPackError("INVALID_ARGUMENT", "dotInt8 slice bounds out of range");
  }
  let sum = 0;
  let i = 0;
  const end8 = dim & ~7;
  while (i < end8) {
    const ao = aOffset + i;
    const bo = bOffset + i;
    sum +=
      a[ao]! * b[bo]! +
      a[ao + 1]! * b[bo + 1]! +
      a[ao + 2]! * b[bo + 2]! +
      a[ao + 3]! * b[bo + 3]! +
      a[ao + 4]! * b[bo + 4]! +
      a[ao + 5]! * b[bo + 5]! +
      a[ao + 6]! * b[bo + 6]! +
      a[ao + 7]! * b[bo + 7]!;
    i += 8;
  }
  while (i < dim) {
    sum += a[aOffset + i]! * b[bOffset + i]!;
    i += 1;
  }
  return sum;
}

/** Normalized cosine similarity (`[-1, 1]`) for L2-quantized `Int8Array` (`scale = 127`). */
export function cosineInt8(
  a: Int8Array,
  b: Int8Array,
  aOffset = 0,
  bOffset = 0,
  dim = a.length - aOffset,
): number {
  return dotInt8(a, b, aOffset, bOffset, dim) / (127 * 127);
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Generate a deterministic `bits x dim` Rademacher (`-1 / +1`) projection matrix for SimHash binary vectors. */
export function createBinaryHyperplanes(bits: number, dim: number, seed = 0x48504b32): Int8Array {
  if (!Number.isInteger(bits) || bits <= 0 || bits % 8 !== 0) {
    throw new HexPackError("INVALID_ARGUMENT", `bits must be a positive multiple of 8, got ${bits}`);
  }
  const rng = mulberry32(seed);
  const out = new Int8Array(bits * dim);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = rng() < 0.5 ? -1 : 1;
  }
  return out;
}

/** Project an `Int8Array` or `Float32Array` vector into a packed `bits/8`-byte SimHash binary vector. */
export function projectToBinary(
  vec: Int8Array | Float32Array,
  hyperplanes: Int8Array,
  bits: number,
): Uint8Array {
  const dim = vec.length;
  if (hyperplanes.length !== bits * dim) {
    throw new HexPackError("INVALID_ARGUMENT", "Hyperplanes matrix size mismatch");
  }
  let allZero = true;
  for (let d = 0; d < dim; d += 1) {
    const v = vec[d]!;
    if (!Number.isFinite(v)) {
      throw new HexPackError("INVALID_ARGUMENT", `Vector component [${d}] is not finite: ${v}`);
    }
    if (v !== 0) allZero = false;
  }
  const out = new Uint8Array(bits >>> 3);
  if (allZero) return out;
  for (let b = 0; b < bits; b += 1) {
    const base = b * dim;
    let dot = 0;
    for (let d = 0; d < dim; d += 1) dot += vec[d]! * hyperplanes[base + d]!;
    if (dot >= 0) out[b >>> 3]! |= 1 << (b & 7);
  }
  return out;
}

function popcnt32(x: number): number {
  let v = x - ((x >>> 1) & 0x55555555);
  v = (v & 0x33333333) + ((v >>> 2) & 0x33333333);
  return Math.imul((v + (v >>> 4)) & 0x0f0f0f0f, 0x01010101) >>> 24;
}

const POPCNT8 = new Uint8Array(256);
for (let i = 0; i < 256; i += 1) POPCNT8[i] = popcnt32(i);

/** Exact Hamming distance between two equal-length packed binary vectors (`Uint8Array`). */
export function hammingDistance(
  a: Uint8Array,
  b: Uint8Array,
  aOffset = 0,
  bOffset = 0,
  byteLen = a.byteLength - aOffset,
): number {
  if (
    aOffset < 0 ||
    bOffset < 0 ||
    byteLen < 0 ||
    aOffset + byteLen > a.byteLength ||
    bOffset + byteLen > b.byteLength
  ) {
    throw new HexPackError("INVALID_ARGUMENT", "hammingDistance slice bounds out of range");
  }
  let dist = 0;
  let i = 0;
  const end4 = byteLen & ~3;
  while (i < end4) {
    const ao = aOffset + i;
    const bo = bOffset + i;
    const x =
      ((a[ao]! ^ b[bo]!) |
        ((a[ao + 1]! ^ b[bo + 1]!) << 8) |
        ((a[ao + 2]! ^ b[bo + 2]!) << 16) |
        ((a[ao + 3]! ^ b[bo + 3]!) << 24)) >>>
      0;
    dist += popcnt32(x);
    i += 4;
  }
  while (i < byteLen) {
    dist += POPCNT8[a[aOffset + i]! ^ b[bOffset + i]!]!;
    i += 1;
  }
  return dist;
}

/** Normalized Hamming similarity (`[-1, 1]`) for two packed binary vectors (`1 - 2 * dist / bits`). */
export function hammingSimilarity(
  a: Uint8Array,
  b: Uint8Array,
  aOffset = 0,
  bOffset = 0,
  byteLen = a.byteLength - aOffset,
): number {
  const bits = byteLen * 8;
  if (bits === 0) return 0;
  return 1 - (2 * hammingDistance(a, b, aOffset, bOffset, byteLen)) / bits;
}

// ---------------------------------------------------------------------------
// Serverless Co-Located IVF Index inside HPK2 (2-3 Range GETs, $0/mo on R2/S3)
// ---------------------------------------------------------------------------

export interface IVFItemInput {
  /** Logical 64-bit entity identifier. */
  readonly id: bigint;
  /** L2-quantized `Int8Array` (length = `dim`) or raw `Float32Array` (auto-quantized). */
  readonly vector: Int8Array | Float32Array;
  /** Optional 64-bit deterministic attribute bitmask co-located in the cluster for zero-I/O filtering. */
  readonly attrFlags?: bigint | undefined;
  /** Optional compact per-item binary metadata payload (e.g. `conceptIds`). */
  readonly payload?: Uint8Array | undefined;
}

export interface EncodeIVFPackOptions {
  /** Vector dimensionality (`dim`). */
  readonly dim: number;
  /** Number of spherical k-means clusters (`K`). Default `min(256, max(1, round(sqrt(N))))`. */
  readonly clusters?: number | undefined;
  /** K-means refinement iterations. Default `6`. */
  readonly iterations?: number | undefined;
  /** Storage vector quantization: `"int8"` (default) or `"binary"` (SimHash packed bits). */
  readonly quantization?: VectorQuantization | undefined;
  /** Bit width when `quantization === "binary"`. Default `256` (32 bytes/item). */
  readonly binaryBits?: number | undefined;
  /** Deterministic PRNG seed for reproducible k-means & binary hyperplanes. Default `0x48504b32`. */
  readonly seed?: number | undefined;
  /** Underlying `HPK2` encoding options. */
  readonly packOptions?: Omit<EncodeV2Options, "keyMode" | "keyKind"> | undefined;
}

export interface IVFIndexHeader {
  readonly dim: number;
  readonly clusters: number;
  readonly quantization: VectorQuantization;
  readonly binaryBits: number;
  readonly seed: number;
  readonly totalItems: number;
  /** `clusters * dim` L2-quantized `Int8Array` cluster centroids. */
  readonly centroids: Int8Array;
}

export interface IVFSearchOptions extends ReadCallOptions {
  /** Top-`k` results to return. Default `10`. */
  readonly k?: number | undefined;
  /** Number of nearest IVF clusters to fetch (controls recall vs Range GETs). Default `3`. */
  readonly nprobe?: number | undefined;
  /** Optional bitmask filter: keeps only items where `(item.attrFlags & filterMask) === filterMatch`. */
  readonly filterMask?: bigint | undefined;
  /** Expected masked bits when `filterMask` is set (defaults to `filterMask`). */
  readonly filterMatch?: bigint | undefined;
  /** Optional custom predicate over `(attrFlags, id)`. */
  readonly filter?: ((attrFlags: bigint, id: bigint) => boolean) | undefined;
  /** Minimum similarity score threshold. Default `-Infinity`. */
  readonly minScore?: number | undefined;
}

export interface IVFSearchHit {
  readonly id: bigint;
  readonly score: number;
  readonly attrFlags: bigint;
  readonly payload: Uint8Array;
}

export interface IVFSearchResult {
  readonly hits: readonly IVFSearchHit[];
  readonly clustersProbed: number;
  readonly candidatesScanned: number;
  readonly stats: ReadStats;
}

function encodeIVFHeaderBlob(h: IVFIndexHeader): Uint8Array {
  const w = new ByteWriter(28 + h.centroids.byteLength);
  w.u32le(IVF_MAGIC);
  w.u16le(h.dim);
  w.u16le(h.clusters);
  w.u8(h.quantization === "binary" ? 1 : 0);
  w.u16le(h.binaryBits);
  w.u32le(h.seed >>> 0);
  w.u32le(h.totalItems);
  w.bytes(new Uint8Array(h.centroids.buffer, h.centroids.byteOffset, h.centroids.byteLength));
  return w.finish();
}

export function decodeIVFHeaderBlob(bytes: Uint8Array): IVFIndexHeader {
  if (bytes.byteLength < 19) {
    throw new InvalidPackError("IVF header blob truncated");
  }
  const r = new ByteReader(bytes);
  const magic = r.u32le();
  if (magic !== IVF_MAGIC) {
    throw new InvalidPackError(`Invalid IVF header magic: 0x${magic.toString(16)}`);
  }
  const dim = r.u16le();
  const clusters = r.u16le();
  const qFlag = r.u8();
  const binaryBits = r.u16le();
  const seed = r.u32le();
  const totalItems = r.u32le();
  if (dim === 0 || dim > 4096) {
    throw new InvalidPackError(`Invalid IVF header dim: ${dim}`);
  }
  if (qFlag !== 0 && qFlag !== 1) {
    throw new InvalidPackError(`Invalid IVF quantization flag: ${qFlag}`);
  }
  if (qFlag === 1 && (binaryBits === 0 || binaryBits % 8 !== 0)) {
    throw new InvalidPackError(`Invalid IVF binaryBits: ${binaryBits}`);
  }
  const expectedCentroids = clusters * dim;
  if (r.remaining !== expectedCentroids) {
    throw new InvalidPackError(
      `IVF centroid size mismatch: expected ${expectedCentroids}, got ${r.remaining}`,
    );
  }
  const rawC = r.slice(expectedCentroids);
  const centroids = new Int8Array(rawC.buffer, rawC.byteOffset, rawC.byteLength);
  return {
    dim,
    clusters,
    quantization: qFlag === 1 ? "binary" : "int8",
    binaryBits,
    seed,
    totalItems,
    centroids,
  };
}

function encodeIVFClusterBlob(
  items: ReadonlyArray<{
    readonly id: bigint;
    readonly attrFlags: bigint;
    readonly vecBytes: Uint8Array;
    readonly payload: Uint8Array;
  }>,
  vecByteLen: number,
): Uint8Array {
  const count = items.length;
  let payloadTotal = 0;
  for (let i = 0; i < count; i += 1) payloadTotal += items[i]!.payload.byteLength;
  const w = new ByteWriter(8 + count * (16 + vecByteLen + 4) + payloadTotal);
  w.u32le(count);
  w.u16le(vecByteLen);
  // SoA layout for compression efficiency & sequential scan
  for (let i = 0; i < count; i += 1) w.u64le(items[i]!.id);
  for (let i = 0; i < count; i += 1) w.u64le(items[i]!.attrFlags);
  for (let i = 0; i < count; i += 1) w.bytes(items[i]!.vecBytes);
  for (let i = 0; i < count; i += 1) w.varint(items[i]!.payload.byteLength);
  for (let i = 0; i < count; i += 1) {
    if (items[i]!.payload.byteLength > 0) w.bytes(items[i]!.payload);
  }
  return w.finish();
}

/**
 * Build a serverless single-file `HPK2` archive containing an IVF vector + attribute index.
 *
 * - Key `0n` holds the compact `IVF1` header + `K * dim` `Int8Array` centroids (typically `<= 32 KiB`,
 *   resident in the reader's initial prefetch).
 * - Keys `1n .. BigInt(K)` hold co-located SoA cluster pages (`ids`, `attrFlags`, `vectors`, `payloads`).
 */
export async function encodeIVFPack(
  itemsInput: readonly IVFItemInput[],
  options: EncodeIVFPackOptions,
): Promise<{ readonly bytes: Uint8Array; readonly ivfHeader: IVFIndexHeader }> {
  const dim = options.dim;
  if (!Number.isInteger(dim) || dim <= 0 || dim > 4096) {
    throw new HexPackError("INVALID_ARGUMENT", `Invalid vector dim: ${dim}`);
  }
  const n = itemsInput.length;
  const quantization: VectorQuantization = options.quantization ?? "int8";
  if (quantization !== "int8" && quantization !== "binary") {
    throw new HexPackError("INVALID_ARGUMENT", `Invalid quantization: ${String(quantization)}`);
  }
  const binaryBits = quantization === "binary" ? (options.binaryBits ?? 256) : 0;
  if (quantization === "binary" && (!Number.isInteger(binaryBits) || binaryBits < 8 || binaryBits > 65528 || binaryBits % 8 !== 0)) {
    throw new HexPackError("INVALID_ARGUMENT", `binaryBits must be a multiple of 8 in [8, 65528], got ${binaryBits}`);
  }
  if (options.clusters !== undefined && (!Number.isInteger(options.clusters) || options.clusters < 1 || options.clusters > 65535)) {
    throw new HexPackError("INVALID_ARGUMENT", `clusters must be an integer in [1, 65535], got ${options.clusters}`);
  }
  const seed = options.seed ?? 0x48504b32;
  const requestedK =
    options.clusters ?? Math.min(256, Math.max(1, Math.round(Math.sqrt(Math.max(1, n)))));
  const K = n === 0 ? 0 : Math.max(1, Math.min(65535, n, requestedK));
  const iterations = Math.max(1, options.iterations ?? 6);

  // Normalize all input vectors to Int8Array(dim)
  const int8Vecs = new Int8Array(n * dim);
  for (let i = 0; i < n; i += 1) {
    const raw = itemsInput[i]!.vector;
    if (raw.length !== dim) {
      throw new HexPackError("INVALID_ARGUMENT", `Item ${i} vector dim ${raw.length} != ${dim}`);
    }
    const q = raw instanceof Int8Array ? raw : quantizeFloat32ToInt8(raw);
    int8Vecs.set(q, i * dim);
  }

  // Deterministic spherical k-means++ initialization
  const rng = mulberry32(seed);
  const centroids = new Int8Array(K * dim);
  const assign = new Uint16Array(n);

  if (n > 0) {
    const chosen = new Uint8Array(n);
    const first = Math.floor(rng() * n);
    chosen[first] = 1;
    centroids.set(int8Vecs.subarray(first * dim, (first + 1) * dim), 0);

    const minDist = new Float32Array(n).fill(2);
    for (let c = 1; c < K; c += 1) {
      const prevOff = (c - 1) * dim;
      let distSum = 0;
      for (let i = 0; i < n; i += 1) {
        if (chosen[i]) {
          minDist[i] = 0;
          continue;
        }
        const cos = dotInt8(int8Vecs, centroids, i * dim, prevOff, dim) / (127 * 127);
        const d = Math.max(0, 1 - cos);
        if (d < minDist[i]!) minDist[i] = d;
        distSum += minDist[i]!;
      }
      let pick = -1;
      let lastUnpicked = -1;
      for (let i = 0; i < n; i += 1) {
        if (!chosen[i]) lastUnpicked = i;
      }
      if (distSum > 0) {
        let target = rng() * distSum;
        for (let i = 0; i < n; i += 1) {
          if (chosen[i]) continue;
          target -= minDist[i]!;
          if (target <= 0) {
            pick = i;
            break;
          }
        }
      }
      if (pick < 0) pick = lastUnpicked >= 0 ? lastUnpicked : 0;
      chosen[pick] = 1;
      centroids.set(int8Vecs.subarray(pick * dim, (pick + 1) * dim), c * dim);
    }

    // Lloyd spherical k-means refinement
    const sums = new Float32Array(K * dim);
    const counts = new Uint32Array(K);
    for (let iter = 0; iter < iterations; iter += 1) {
      sums.fill(0);
      counts.fill(0);
      for (let i = 0; i < n; i += 1) {
        const vOff = i * dim;
        let bestK = 0;
        let bestDot = -Infinity;
        for (let k = 0; k < K; k += 1) {
          const d = dotInt8(int8Vecs, centroids, vOff, k * dim, dim);
          if (d > bestDot) {
            bestDot = d;
            bestK = k;
          }
        }
        assign[i] = bestK;
        counts[bestK]! += 1;
        const sOff = bestK * dim;
        for (let d = 0; d < dim; d += 1) sums[sOff + d]! += int8Vecs[vOff + d]!;
      }
      for (let k = 0; k < K; k += 1) {
        if (counts[k] === 0) continue;
        const sOff = k * dim;
        let norm2 = 0;
        for (let d = 0; d < dim; d += 1) norm2 += sums[sOff + d]! * sums[sOff + d]!;
        const inv = norm2 > 0 ? 127 / Math.sqrt(norm2) : 0;
        for (let d = 0; d < dim; d += 1) {
          const q = Math.round(sums[sOff + d]! * inv);
          centroids[sOff + d] = q < -127 ? -127 : q > 127 ? 127 : q;
        }
      }
    }

    // Final assignment refresh against converged centroids
    for (let i = 0; i < n; i += 1) {
      const vOff = i * dim;
      let bestK = 0;
      let bestDot = -Infinity;
      for (let k = 0; k < K; k += 1) {
        const d = dotInt8(int8Vecs, centroids, vOff, k * dim, dim);
        if (d > bestDot) {
          bestDot = d;
          bestK = k;
        }
      }
      assign[i] = bestK;
    }
  }

  const hyperplanes =
    quantization === "binary" ? createBinaryHyperplanes(binaryBits, dim, seed) : null;
  const vecByteLen = quantization === "binary" ? binaryBits >>> 3 : dim;

  const buckets: Array<
    Array<{ id: bigint; attrFlags: bigint; vecBytes: Uint8Array; payload: Uint8Array }>
  > = Array.from({ length: K }, () => []);

  for (let i = 0; i < n; i += 1) {
    const item = itemsInput[i]!;
    const vSlice = int8Vecs.subarray(i * dim, (i + 1) * dim);
    const vecBytes =
      quantization === "binary"
        ? projectToBinary(vSlice, hyperplanes!, binaryBits)
        : new Uint8Array(vSlice.buffer, vSlice.byteOffset, vSlice.byteLength);
    buckets[assign[i]!]!.push({
      id: item.id,
      attrFlags: item.attrFlags ?? 0n,
      vecBytes,
      payload: item.payload ?? new Uint8Array(0),
    });
  }

  // Compact out empty buckets so dead centroids never waste nprobe budget
  const nonEmptyIds: number[] = [];
  for (let k = 0; k < K; k += 1) {
    if (buckets[k]!.length > 0) nonEmptyIds.push(k);
  }
  const activeK = nonEmptyIds.length;
  const compactCentroids = new Int8Array(activeK * dim);
  for (let pos = 0; pos < activeK; pos += 1) {
    const oldK = nonEmptyIds[pos]!;
    compactCentroids.set(centroids.subarray(oldK * dim, (oldK + 1) * dim), pos * dim);
  }

  const ivfHeader: IVFIndexHeader = {
    dim,
    clusters: activeK,
    quantization,
    binaryBits,
    seed,
    totalItems: n,
    centroids: compactCentroids,
  };

  const entries: Array<{ key: bigint; value: Uint8Array }> = [
    { key: IVF_HEADER_KEY, value: encodeIVFHeaderBlob(ivfHeader) },
  ];
  for (let pos = 0; pos < activeK; pos += 1) {
    entries.push({
      key: BigInt(pos + 1),
      value: encodeIVFClusterBlob(buckets[nonEmptyIds[pos]!]!, vecByteLen),
    });
  }

  const bytes = await encodePackV2(entries, {
    ...options.packOptions,
    keyMode: "uint64",
    keyKind: "ivf_cluster",
    enableFilter: false,
    wholePackMaxBytes: options.packOptions?.wholePackMaxBytes ?? 0,
  });

  return { bytes, ivfHeader };
}

const ivfHeaderCache = new WeakMap<
  HexPackV2Reader,
  { readonly versionTag: string; readonly header: IVFIndexHeader; readonly hyperplanes: Int8Array | null }
>();

/**
 * Execute a serverless top-`k` IVF vector + optional bitflag-filtered search over an `HPK2`
 * archive via `HexPackV2Reader` (`1–3` coalesced Range GETs, zero external dependencies).
 */
export async function searchIVF(
  reader: HexPackV2Reader,
  queryVector: Int8Array | Float32Array,
  options?: IVFSearchOptions,
): Promise<IVFSearchResult> {
  const startMs = typeof performance !== "undefined" ? performance.now() : Date.now();
  const k = options?.k ?? 10;
  if (!Number.isInteger(k) || k < 0) {
    throw new HexPackError("INVALID_ARGUMENT", `k must be a non-negative integer, got ${k}`);
  }
  const nprobe = options?.nprobe ?? 3;
  if (!Number.isInteger(nprobe) || nprobe < 1) {
    throw new HexPackError("INVALID_ARGUMENT", `nprobe must be a positive integer, got ${nprobe}`);
  }
  const minScore = options?.minScore ?? Number.NEGATIVE_INFINITY;
  const filterMask = options?.filterMask;
  const filterMatch = options?.filterMatch ?? filterMask ?? 0n;
  const filterFn = options?.filter;

  const packHeader = await reader.getHeader(options?.signal);
  const versionTag = `${packHeader.totalArchiveBytes}:${packHeader.rootDirCrc32}`;
  let cached = ivfHeaderCache.get(reader);
  if (cached && cached.versionTag !== versionTag) cached = undefined;
  let headerHttp = 0;
  let headerBytes = 0;
  let headerCacheHits: number;

  if (!cached) {
    const hdrRes = await reader.get(IVF_HEADER_KEY, options);
    headerHttp = hdrRes.stats.httpRequests;
    headerBytes = hdrRes.stats.bytesFetched;
    headerCacheHits = hdrRes.stats.cacheHits;
    if (!hdrRes.value) {
      throw new InvalidPackError("Archive does not contain an IVF1 header at key 0n");
    }
    const header = decodeIVFHeaderBlob(hdrRes.value);
    const hyperplanes =
      header.quantization === "binary"
        ? createBinaryHyperplanes(header.binaryBits, header.dim, header.seed)
        : null;
    cached = { versionTag, header, hyperplanes };
    ivfHeaderCache.set(reader, cached);
  } else {
    headerCacheHits = 1;
  }

  const { header, hyperplanes } = cached;
  if (queryVector.length !== header.dim) {
    throw new HexPackError(
      "INVALID_ARGUMENT",
      `Query vector dim (${queryVector.length}) != IVF index dim (${header.dim})`,
    );
  }
  const qInt8 = queryVector instanceof Int8Array ? queryVector : quantizeFloat32ToInt8(queryVector);
  const qBin =
    header.quantization === "binary" ? projectToBinary(qInt8, hyperplanes!, header.binaryBits) : null;

  const K = header.clusters;
  if (k === 0 || K === 0) {
    return {
      hits: [],
      clustersProbed: 0,
      candidatesScanned: 0,
      stats: {
        mode: packHeader.mode,
        httpRequests: headerHttp,
        bytesFetched: headerBytes,
        usefulBytes: 0,
        readAmplification: 0,
        cacheHits: headerCacheHits,
        spansRequested: 0,
        durationMs: Math.max(0, (typeof performance !== "undefined" ? performance.now() : Date.now()) - startMs),
      },
    };
  }
  const probeCount = Math.min(nprobe, K);
  const topClusters = new Int32Array(probeCount).fill(-1);
  const topClusterScores = new Float64Array(probeCount).fill(-Infinity);

  for (let c = 0; c < K; c += 1) {
    const s = dotInt8(qInt8, header.centroids, 0, c * header.dim, header.dim);
    if (s > topClusterScores[probeCount - 1]!) {
      let pos = probeCount - 1;
      while (pos > 0 && s > topClusterScores[pos - 1]!) {
        topClusterScores[pos] = topClusterScores[pos - 1]!;
        topClusters[pos] = topClusters[pos - 1]!;
        pos -= 1;
      }
      topClusterScores[pos] = s;
      topClusters[pos] = c;
    }
  }

  const clusterKeys: bigint[] = [];
  for (let i = 0; i < probeCount; i += 1) {
    if (topClusters[i]! >= 0) clusterKeys.push(BigInt(topClusters[i]! + 1));
  }

  const clusterRes = await reader.getMany(clusterKeys, options);
  const hits: IVFSearchHit[] = [];
  let candidatesScanned = 0;

  for (const ck of clusterKeys) {
    const blob = clusterRes.values.get(ck);
    if (!blob) continue;
    const r = new ByteReader(blob);
    const count = r.u32le();
    const vecByteLen = r.u16le();
    const expectedVecLen = header.quantization === "binary" ? header.binaryBits >>> 3 : header.dim;
    if (vecByteLen !== expectedVecLen) {
      throw new InvalidPackError(`IVF cluster vecByteLen (${vecByteLen}) != expected (${expectedVecLen})`);
    }
    // Guard against forged huge `count` OOM before allocating arrays (16 B ids+attrs + vecByteLen + 1 B varint min)
    if (count * (17 + vecByteLen) > r.remaining) {
      throw new InvalidPackError(
        `IVF cluster item count (${count}) exceeds remaining buffer (${r.remaining} bytes)`,
      );
    }

    const ids = new Array<bigint>(count);
    for (let i = 0; i < count; i += 1) ids[i] = r.u64leBigInt();
    const attrs = new Array<bigint>(count);
    for (let i = 0; i < count; i += 1) attrs[i] = r.u64leBigInt();

    const vecsRaw = r.slice(count * vecByteLen);
    const vecsI8 =
      header.quantization === "int8"
        ? new Int8Array(vecsRaw.buffer, vecsRaw.byteOffset, vecsRaw.byteLength)
        : null;

    const pLens = new Uint32Array(count);
    let totalPayloadLen = 0;
    for (let i = 0; i < count; i += 1) {
      const len = r.varint();
      if (len > r.remaining || len > 0xffffffff) {
        throw new InvalidPackError(`IVF cluster payload length (${len}) exceeds buffer bounds`);
      }
      pLens[i] = len;
      totalPayloadLen += len;
    }
    if (totalPayloadLen !== r.remaining) {
      throw new InvalidPackError(
        `IVF cluster payload size mismatch (expected ${totalPayloadLen}, remaining ${r.remaining})`,
      );
    }
    const pStart = r.offset;
    const pOffsets = new Uint32Array(count);
    let curOff = pStart;
    for (let i = 0; i < count; i += 1) {
      pOffsets[i] = curOff;
      curOff += pLens[i]!;
    }
    if (curOff !== blob.byteLength) {
      throw new InvalidPackError(
        `IVF cluster payload size mismatch (expected end ${curOff}, blob length ${blob.byteLength})`,
      );
    }

    for (let i = 0; i < count; i += 1) {
      const af = attrs[i]!;
      const id = ids[i]!;
      if (filterMask !== undefined && (af & filterMask) !== filterMatch) continue;
      if (filterFn && !filterFn(af, id)) continue;

      candidatesScanned += 1;
      const score =
        header.quantization === "int8"
          ? cosineInt8(qInt8, vecsI8!, 0, i * vecByteLen, vecByteLen)
          : hammingSimilarity(qBin!, vecsRaw, 0, i * vecByteLen, vecByteLen);
      if (score < minScore) continue;

      const pOff = pOffsets[i]!;
      const pLen = pLens[i]!;
      hits.push({
        id,
        score,
        attrFlags: af,
        payload: pLen > 0 ? blob.subarray(pOff, pOff + pLen) : new Uint8Array(0),
      });
    }
  }

  hits.sort((a, b) => b.score - a.score || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const topHits = hits.slice(0, k);
  const durationMs = Math.max(
    0,
    (typeof performance !== "undefined" ? performance.now() : Date.now()) - startMs,
  );

  const totalBytes = headerBytes + clusterRes.stats.bytesFetched;
  const usefulBytes = clusterRes.stats.usefulBytes;
  return {
    hits: topHits,
    clustersProbed: clusterKeys.length,
    candidatesScanned,
    stats: {
      mode: clusterRes.stats.mode,
      httpRequests: headerHttp + clusterRes.stats.httpRequests,
      bytesFetched: totalBytes,
      usefulBytes,
      readAmplification: usefulBytes > 0 && totalBytes > 0 ? totalBytes / usefulBytes : 0,
      cacheHits: headerCacheHits + clusterRes.stats.cacheHits,
      spansRequested: clusterRes.stats.spansRequested,
      durationMs,
    },
  };
}
