import { InvalidPackError } from "./errors.js";
import { MAX_UINT64 } from "./keys.js";

const MAX_SAFE = Number.MAX_SAFE_INTEGER;
const MAX_SAFE_BIGINT = BigInt(MAX_SAFE);

/** Growable little-endian binary writer with unsigned LEB128 varint support. */
export class ByteWriter {
  private buf: Uint8Array;
  private view: DataView;
  private pos = 0;

  constructor(initialCapacity = 256) {
    const cap = Math.max(16, initialCapacity);
    this.buf = new Uint8Array(cap);
    this.view = new DataView(this.buf.buffer);
  }

  get length(): number {
    return this.pos;
  }

  private ensure(extra: number): void {
    const needed = this.pos + extra;
    if (needed <= this.buf.length) return;
    let next = this.buf.length * 2;
    while (next < needed) next *= 2;
    const grown = new Uint8Array(next);
    grown.set(this.buf.subarray(0, this.pos));
    this.buf = grown;
    this.view = new DataView(this.buf.buffer);
  }

  u8(value: number): void {
    this.ensure(1);
    this.buf[this.pos++] = value & 0xff;
  }

  u16le(value: number): void {
    this.ensure(2);
    this.view.setUint16(this.pos, value, true);
    this.pos += 2;
  }

  u32le(value: number): void {
    this.ensure(4);
    this.view.setUint32(this.pos, value >>> 0, true);
    this.pos += 4;
  }

  u64le(value: bigint | number): void {
    const big = typeof value === "bigint" ? value : BigInt(value);
    if (big < 0n || big > MAX_UINT64) {
      throw new InvalidPackError(`u64 out of range: ${big}`);
    }
    this.ensure(8);
    this.view.setBigUint64(this.pos, big, true);
    this.pos += 8;
  }

  bytes(src: Uint8Array): void {
    if (src.byteLength === 0) return;
    this.ensure(src.byteLength);
    this.buf.set(src, this.pos);
    this.pos += src.byteLength;
  }

  /** Unsigned LEB128 for non-negative safe integers (`0 .. 2^53 - 1`). */
  varint(value: number): void {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new InvalidPackError(`varint requires non-negative safe integer, got ${value}`);
    }
    this.ensure(9);
    let v = value;
    while (v >= 0x80) {
      this.buf[this.pos++] = (v % 128) | 0x80;
      v = Math.floor(v / 128);
    }
    this.buf[this.pos++] = v;
  }

  /** Unsigned LEB128 for `uint64` `bigint` (`0 .. 2^64 - 1`). */
  varintBigInt(value: bigint): void {
    if (value < 0n || value > MAX_UINT64) {
      throw new InvalidPackError(`u64 varint out of range: ${value}`);
    }
    this.ensure(10);
    let v = value;
    while (v >= 0x80n) {
      this.buf[this.pos++] = Number(v & 0x7fn) | 0x80;
      v >>= 7n;
    }
    this.buf[this.pos++] = Number(v);
  }

  finish(): Uint8Array {
    return this.buf.slice(0, this.pos);
  }
}

/** Bounds-checked little-endian binary reader. */
export class ByteReader {
  private readonly view: DataView;
  private pos = 0;

  constructor(private readonly buf: Uint8Array) {
    this.view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  get offset(): number {
    return this.pos;
  }

  get remaining(): number {
    return this.buf.byteLength - this.pos;
  }

  done(): boolean {
    return this.pos === this.buf.byteLength;
  }

  private need(count: number): void {
    if (count < 0 || this.pos + count > this.buf.byteLength) {
      throw new InvalidPackError(
        `Unexpected EOF reading ${count} bytes at offset ${this.pos} (length ${this.buf.byteLength})`,
      );
    }
  }

  u8(): number {
    this.need(1);
    return this.buf[this.pos++]!;
  }

  u16le(): number {
    this.need(2);
    const v = this.view.getUint16(this.pos, true);
    this.pos += 2;
    return v;
  }

  u32le(): number {
    this.need(4);
    const v = this.view.getUint32(this.pos, true);
    this.pos += 4;
    return v;
  }

  u64leBigInt(): bigint {
    this.need(8);
    const v = this.view.getBigUint64(this.pos, true);
    this.pos += 8;
    return v;
  }

  u64leSafe(): number {
    const big = this.u64leBigInt();
    if (big > MAX_SAFE_BIGINT) {
      throw new InvalidPackError(`u64 value ${big} exceeds JS safe integer range`);
    }
    return Number(big);
  }

  slice(count: number): Uint8Array {
    this.need(count);
    const out = this.buf.subarray(this.pos, this.pos + count);
    this.pos += count;
    return out;
  }

  /** Read unsigned LEB128 into a non-negative safe JS number (`<= 2^53 - 1`). */
  varint(): number {
    let result = 0;
    let mul = 1;
    for (let i = 0; i < 8; i += 1) {
      const b = this.u8();
      result += (b & 0x7f) * mul;
      if ((b & 0x80) === 0) {
        if (!Number.isSafeInteger(result)) {
          throw new InvalidPackError("varint exceeds Number.MAX_SAFE_INTEGER");
        }
        return result;
      }
      mul *= 128;
    }
    throw new InvalidPackError("varint exceeds 8 bytes");
  }

  /** Read unsigned LEB128 into a canonical `uint64` `bigint` (max 10 bytes, 10th byte `<= 0x01`). */
  varintBigInt(): bigint {
    let result = 0n;
    let shift = 0n;
    for (let i = 0; i < 10; i += 1) {
      const b = this.u8();
      if (i === 9 && b > 0x01) {
        throw new InvalidPackError("u64 varint overflows 64 bits");
      }
      result |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) {
        return result;
      }
      shift += 7n;
    }
    throw new InvalidPackError("u64 varint exceeds 10 bytes");
  }
}
