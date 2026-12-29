import { InvalidPackError } from "./errors.js";
import { ByteReader, ByteWriter } from "./varint.js";

const MASK_64 = 0xffffffffffffffffn;
const MASK_32 = 0xffffffffn;

export const FILTER_KIND_EXACT_U64 = 1;
export const FILTER_KIND_BINARY_FUSE8 = 2;

export type FilterKind = typeof FILTER_KIND_EXACT_U64 | typeof FILTER_KIND_BINARY_FUSE8;

/**
 * 64-bit MurmurHash3 / SplitMix64 bijective finalizer (zero external dependencies).
 * Maps any uint64 key into a uniform 64-bit hash suitable for Binary Fuse8 construction.
 */
export function murmur64(h: bigint): bigint {
  let x = h & MASK_64;
  x ^= x >> 33n;
  x = (x * 0xff51afd7ed558ccdn) & MASK_64;
  x ^= x >> 33n;
  x = (x * 0xc4ceb9fe1a85ec53n) & MASK_64;
  x ^= x >> 33n;
  return x;
}

/** Mix a uint64 key with a 64-bit seed (Graf & Lemire Binary Fuse hash). */
export function mixKey64(key: bigint, seed: bigint): bigint {
  return murmur64((key + seed) & MASK_64);
}

/**
 * Deterministic 64-bit hash of an arbitrary byte slice (split FNV-1a + Murmur64 finalization)
 * so Binary Fuse8 works uniformly for both `uint64` and arbitrary `Uint8Array`/UTF-8 keys.
 */
export function hashBytes64(bytes: Uint8Array): bigint {
  // Incorporate byteLength and two independent lanes to eliminate length-extension collisions.
  let h = 0xcbf29ce484222325n ^ BigInt(bytes.byteLength);
  for (let i = 0; i < bytes.byteLength; i += 1) {
    h ^= BigInt(bytes[i]!);
    h = (h * 0x100000001b3n) & MASK_64;
  }
  return murmur64(h);
}

/** Upper 64 bits of unsigned 64x64 -> 128-bit multiplication (fast range reduction). */
function mulHigh64(a: bigint, b: bigint): bigint {
  return ((a & MASK_64) * (b & MASK_64)) >> 64n;
}

/** Compute 8-bit fingerprint from mixed 64-bit hash. */
function fingerprint8(hash: bigint): number {
  return Number((hash ^ (hash >> 32n)) & 0xffn);
}

function calculateSegmentLength(arity: number, size: number): number {
  if (size === 0) return 4;
  if (arity === 3) {
    const exp = Math.floor(Math.log(size) / Math.log(3.33) + 2.25);
    const clamped = Math.max(2, Math.min(18, exp));
    return 1 << clamped;
  }
  const exp = Math.floor(Math.log(size) / Math.log(2.91) - 0.5);
  const clamped = Math.max(2, Math.min(18, exp));
  return 1 << clamped;
}

function calculateSizeFactor(arity: number, size: number): number {
  if (arity === 3) {
    return Math.max(1.125, 0.875 + (0.25 * Math.log(1_000_000)) / Math.log(Math.max(size, 2)));
  }
  return Math.max(1.075, 0.77 + (0.305 * Math.log(600_000)) / Math.log(Math.max(size, 2)));
}

export interface BinaryFuse8FilterData {
  readonly kind: typeof FILTER_KIND_BINARY_FUSE8;
  readonly seed: bigint;
  readonly segmentLength: number;
  readonly segmentLengthMask: number;
  readonly segmentCount: number;
  readonly segmentCountLength: number;
  readonly fingerprints: Uint8Array;
}

export interface ExactU64FilterData {
  readonly kind: typeof FILTER_KIND_EXACT_U64;
  /** Strictly ascending sorted 64-bit hashed keys. */
  readonly hashes: BigUint64Array;
}

export type KeyFilterData = BinaryFuse8FilterData | ExactU64FilterData;

/**
 * Zero-dependency probabilistic membership filter backed by Graf & Lemire's
 * 3-wise **Binary Fuse8** filter (`~9.04 bits/key`, `~0.39%` false positive rate,
 * strictly `0%` false negative rate), with an exact sorted-hash fallback for
 * tiny keysets (`< 32` keys).
 *
 * Wire format is stored uncompressed so decoding over a prefetched buffer is `O(1)`
 * with zero decompression overhead.
 */
export class KeyFilter {
  readonly data: KeyFilterData;

  constructor(data: KeyFilterData) {
    this.data = data;
  }

  get kind(): FilterKind {
    return this.data.kind;
  }

  /** Serialized byte size of the filter payload. */
  get byteLength(): number {
    if (this.data.kind === FILTER_KIND_EXACT_U64) {
      return 1 + 4 + this.data.hashes.byteLength;
    }
    return 1 + 8 + 4 * 4 + this.data.fingerprints.byteLength;
  }

  /**
   * Build a `KeyFilter` from an array/iterable of unique 64-bit key hashes
   * (for `uint64` keys pass the keys directly; for byte keys pass `hashBytes64(key)`).
   * Duplicate inputs are automatically deduplicated before construction.
   */
  static buildFromU64(keys: Iterable<bigint>): KeyFilter {
    const raw: bigint[] = [];
    for (const k of keys) raw.push(k & MASK_64);
    raw.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    // Deduplicate sorted keys so peeling never fails on duplicate inputs.
    const unique: bigint[] = [];
    for (let i = 0; i < raw.length; i += 1) {
      if (i === 0 || raw[i] !== raw[i - 1]) unique.push(raw[i]!);
    }

    const size = unique.length;
    if (size < 32) {
      const hashes = new BigUint64Array(size);
      for (let i = 0; i < size; i += 1) hashes[i] = unique[i]!;
      return new KeyFilter({ kind: FILTER_KIND_EXACT_U64, hashes });
    }

    const segmentLength = calculateSegmentLength(3, size);
    const segmentLengthMask = segmentLength - 1;
    let sizeFactor = calculateSizeFactor(3, size);
    let capacity = Math.max(
      segmentLength * 3,
      Math.floor((Math.round(size * sizeFactor) + segmentLength - 1) / segmentLength) *
        segmentLength,
    );

    const MAX_ATTEMPTS = 64;
    for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt += 1) {
      // Gently expand capacity if a pathological small-N seed fails after 16 retries.
      if (attempt === 16 || attempt === 32 || attempt === 48) {
        sizeFactor *= 1.15;
        capacity = Math.max(
          segmentLength * 3,
          Math.floor((Math.round(size * sizeFactor) + segmentLength - 1) / segmentLength) *
            segmentLength,
        );
      }

      const segmentCount = Math.max(1, Math.floor(capacity / segmentLength) - 2);
      const segmentCountLength = segmentCount * segmentLength;
      const arrayLength = (segmentCount + 2) * segmentLength;

      const seed = murmur64(BigInt(attempt + 1) * 0x9e3779b97f4a7c15n);

      const t2count = new Uint8Array(arrayLength);
      const t2hash = new BigUint64Array(arrayLength);
      const alone = new Uint32Array(arrayLength);
      const reverseOrder = new BigUint64Array(size + 1);
      const reverseH = new Uint8Array(size);
      const segCountLenBig = BigInt(segmentCountLength);
      const segMaskBig = BigInt(segmentLengthMask);

      let overflow = false;
      for (let i = 0; i < size; i += 1) {
        const hash = mixKey64(unique[i]!, seed);
        const h0 = Number(mulHigh64(hash, segCountLenBig));
        const h1 = h0 + segmentLength;
        const h2 = h1 + segmentLength;
        const idx0 = h0;
        const idx1 = (h1 ^ Number((hash >> 18n) & segMaskBig)) >>> 0;
        const idx2 = (h2 ^ Number(hash & segMaskBig)) >>> 0;

        if (t2count[idx0]! >= 252 || t2count[idx1]! >= 252 || t2count[idx2]! >= 252) {
          overflow = true;
          break;
        }
        t2count[idx0] = t2count[idx0]! + 4;
        t2hash[idx0] = t2hash[idx0]! ^ hash;

        t2count[idx1] = t2count[idx1]! + 4;
        t2count[idx1] = t2count[idx1]! ^ 1;
        t2hash[idx1] = t2hash[idx1]! ^ hash;

        t2count[idx2] = t2count[idx2]! + 4;
        t2count[idx2] = t2count[idx2]! ^ 2;
        t2hash[idx2] = t2hash[idx2]! ^ hash;
      }
      if (overflow) continue;

      let Qsize = 0;
      for (let i = 0; i < arrayLength; i += 1) {
        if ((t2count[i]! >>> 2) === 1) {
          alone[Qsize++] = i;
        }
      }

      let stackSize = 0;
      while (Qsize > 0) {
        const index = alone[--Qsize]!;
        if ((t2count[index]! >>> 2) !== 1) continue;
        const hash = t2hash[index]!;
        const found = t2count[index]! & 3;
        reverseH[stackSize] = found;
        reverseOrder[stackSize] = hash;
        stackSize += 1;

        const h0 = Number(mulHigh64(hash, segCountLenBig));
        const h1 = ((h0 + segmentLength) ^ Number((hash >> 18n) & segMaskBig)) >>> 0;
        const h2 = ((h0 + 2 * segmentLength) ^ Number(hash & segMaskBig)) >>> 0;

        if (found !== 0) {
          t2hash[h0] = t2hash[h0]! ^ hash;
          const next = t2count[h0]! - 4;
          t2count[h0] = next;
          if ((next >>> 2) === 1) alone[Qsize++] = h0;
        }
        if (found !== 1) {
          t2hash[h1] = t2hash[h1]! ^ hash;
          const next = (t2count[h1]! - 4) ^ 1;
          t2count[h1] = next;
          if ((next >>> 2) === 1) alone[Qsize++] = h1;
        }
        if (found !== 2) {
          t2hash[h2] = t2hash[h2]! ^ hash;
          const next = (t2count[h2]! - 4) ^ 2;
          t2count[h2] = next;
          if ((next >>> 2) === 1) alone[Qsize++] = h2;
        }
      }

      if (stackSize !== size) {
        continue;
      }

      const fingerprints = new Uint8Array(arrayLength);
      for (let i = size - 1; i >= 0; i -= 1) {
        const hash = reverseOrder[i]!;
        const found = reverseH[i]!;
        const h0 = Number(mulHigh64(hash, segCountLenBig));
        const h1 = ((h0 + segmentLength) ^ Number((hash >> 18n) & segMaskBig)) >>> 0;
        const h2 = ((h0 + 2 * segmentLength) ^ Number(hash & segMaskBig)) >>> 0;
        const fp = fingerprint8(hash);
        if (found === 0) {
          fingerprints[h0] = fp ^ fingerprints[h1]! ^ fingerprints[h2]!;
        } else if (found === 1) {
          fingerprints[h1] = fp ^ fingerprints[h0]! ^ fingerprints[h2]!;
        } else {
          fingerprints[h2] = fp ^ fingerprints[h0]! ^ fingerprints[h1]!;
        }
      }

      return new KeyFilter({
        kind: FILTER_KIND_BINARY_FUSE8,
        seed,
        segmentLength,
        segmentLengthMask,
        segmentCount,
        segmentCountLength,
        fingerprints,
      });
    }

    // Ultra-defensive fallback: never fail archive creation even under adversarial hash collisions.
    const hashes = new BigUint64Array(size);
    for (let i = 0; i < size; i += 1) hashes[i] = unique[i]!;
    return new KeyFilter({ kind: FILTER_KIND_EXACT_U64, hashes });
  }

  /** Build a `KeyFilter` from arbitrary byte/UTF-8 keys. */
  static buildFromBytes(keys: Iterable<Uint8Array>): KeyFilter {
    const hashed: bigint[] = [];
    for (const k of keys) hashed.push(hashBytes64(k));
    return KeyFilter.buildFromU64(hashed);
  }

  /** Test membership of a `uint64` key (0% false negatives). */
  mightContainU64(key: bigint): boolean {
    const k = key & MASK_64;
    if (this.data.kind === FILTER_KIND_EXACT_U64) {
      const arr = this.data.hashes;
      let lo = 0;
      let hi = arr.length - 1;
      while (lo <= hi) {
        const mid = (lo + hi) >>> 1;
        const v = arr[mid]!;
        if (v === k) return true;
        if (v < k) lo = mid + 1;
        else hi = mid - 1;
      }
      return false;
    }

    const { seed, segmentLength, segmentLengthMask, segmentCountLength, fingerprints } = this.data;
    const hash = mixKey64(k, seed);
    const h0 = Number(mulHigh64(hash, BigInt(segmentCountLength)));
    const h1 = ((h0 + segmentLength) ^ Number((hash >> 18n) & BigInt(segmentLengthMask))) >>> 0;
    const h2 = ((h0 + 2 * segmentLength) ^ Number(hash & BigInt(segmentLengthMask))) >>> 0;
    const fp = fingerprint8(hash);
    return ((fingerprints[h0]! ^ fingerprints[h1]! ^ fingerprints[h2]!) & 0xff) === fp;
  }

  /** Test membership of an arbitrary byte slice key (0% false negatives). */
  mightContainBytes(key: Uint8Array): boolean {
    return this.mightContainU64(hashBytes64(key));
  }

  /** Encode filter into its raw uncompressed wire representation. */
  encode(): Uint8Array {
    if (this.data.kind === FILTER_KIND_EXACT_U64) {
      const count = this.data.hashes.length;
      const w = new ByteWriter(5 + count * 8);
      w.u8(FILTER_KIND_EXACT_U64);
      w.u32le(count);
      for (let i = 0; i < count; i += 1) {
        w.u64le(this.data.hashes[i]!);
      }
      return w.finish();
    }

    const d = this.data;
    const w = new ByteWriter(1 + 8 + 16 + d.fingerprints.byteLength);
    w.u8(FILTER_KIND_BINARY_FUSE8);
    w.u64le(d.seed);
    w.u32le(d.segmentLength);
    w.u32le(d.segmentCount);
    w.u32le(d.segmentCountLength);
    w.u32le(d.fingerprints.byteLength);
    w.bytes(d.fingerprints);
    return w.finish();
  }

  /** Strictly decode and validate a `KeyFilter` from raw bytes (zero-copy view for fingerprints). */
  static decode(bytes: Uint8Array): KeyFilter {
    if (bytes.byteLength < 5) {
      throw new InvalidPackError(`Filter section truncated (${bytes.byteLength} bytes)`);
    }
    const r = new ByteReader(bytes);
    const kind = r.u8();

    if (kind === FILTER_KIND_EXACT_U64) {
      const count = r.u32le();
      if (count * 8 !== r.remaining) {
        throw new InvalidPackError(
          `Exact filter length mismatch: count=${count}, remaining=${r.remaining}`,
        );
      }
      const hashes = new BigUint64Array(count);
      for (let i = 0; i < count; i += 1) {
        const h = r.u64leBigInt();
        if (i > 0 && h <= hashes[i - 1]!) {
          throw new InvalidPackError("Exact filter hashes must be strictly ascending");
        }
        hashes[i] = h;
      }
      return new KeyFilter({ kind: FILTER_KIND_EXACT_U64, hashes });
    }

    if (kind === FILTER_KIND_BINARY_FUSE8) {
      if (bytes.byteLength < 25) {
        throw new InvalidPackError(`BinaryFuse8 header truncated (${bytes.byteLength} bytes)`);
      }
      const seed = r.u64leBigInt();
      const segmentLength = r.u32le();
      const segmentCount = r.u32le();
      const segmentCountLength = r.u32le();
      const arrayLength = r.u32le();

      // Validate power-of-two segmentLength & exact structural invariants to prevent out-of-bounds reads.
      if (
        segmentLength === 0 ||
        (segmentLength & (segmentLength - 1)) !== 0 ||
        segmentCount === 0 ||
        segmentCountLength !== segmentCount * segmentLength ||
        arrayLength !== (segmentCount + 2) * segmentLength ||
        arrayLength > 0x7fffffff
      ) {
        throw new InvalidPackError(
          `Invalid BinaryFuse8 parameters (segLen=${segmentLength}, segCount=${segmentCount}, arrLen=${arrayLength})`,
        );
      }
      if (r.remaining !== arrayLength) {
        throw new InvalidPackError(
          `BinaryFuse8 fingerprint length mismatch (expected ${arrayLength}, got ${r.remaining})`,
        );
      }
      // Copy when `bytes` is a subarray of a larger prefetch/fullArchive buffer so cached filters
      // never pin a large backing ArrayBuffer in LRU caches.
      const view = bytes.subarray(r.offset, r.offset + arrayLength);
      const fingerprints =
        bytes.byteOffset > 0 || bytes.byteLength < bytes.buffer.byteLength ? view.slice() : view;
      return new KeyFilter({
        kind: FILTER_KIND_BINARY_FUSE8,
        seed,
        segmentLength,
        segmentLengthMask: segmentLength - 1,
        segmentCount,
        segmentCountLength,
        fingerprints,
      });
    }

    throw new InvalidPackError(`Unknown filter kind: ${kind}`);
  }
}

export { MASK_32 };
