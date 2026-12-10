import { describe, expect, it } from "vitest";
import {
  ARCHIVE_MAGIC,
  ARCHIVE_VERSION,
  ByteReader,
  ByteWriter,
  crc32,
  decodeHeader,
  encodeHeader,
  FLAG_CLUSTERED,
  FLAG_DEDUPLICATED,
  FLAG_HAS_LEAF_DIRS,
  formatKeyHex,
  HEADER_BYTES,
  HexPackError,
  InvalidPackError,
  MAX_UINT64,
  MODE_INDEXED,
  MODE_WHOLE,
  parseKey,
} from "../src/index.js";

describe("CRC32", () => {
  it("matches standard IEEE 802.3 test vector 123456789", () => {
    const bytes = new TextEncoder().encode("123456789");
    expect(crc32(bytes)).toBe(0xcbf43926);
    expect(crc32(new Uint8Array(0))).toBe(0x00000000);
  });
});

describe("keys", () => {
  it("parses bigint, safe numbers, and H3 / 0x hex strings canonically", () => {
    expect(parseKey(0)).toBe(0n);
    expect(parseKey(42)).toBe(42n);
    expect(parseKey(MAX_UINT64)).toBe(MAX_UINT64);
    expect(parseKey("8928308280fffff")).toBe(0x8928308280fffffn);
    expect(parseKey("0x8928308280FFFFF")).toBe(0x8928308280fffffn);
    expect(formatKeyHex(0x8928308280fffffn)).toBe("8928308280fffff");
    expect(formatKeyHex(0x1an, 15)).toBe("00000000000001a");
  });

  it("rejects negative, overflowing, non-integer, or malformed keys", () => {
    expect(() => parseKey(-1)).toThrow(HexPackError);
    expect(() => parseKey(1.5)).toThrow(HexPackError);
    expect(() => parseKey(Number.MAX_SAFE_INTEGER + 1)).toThrow(HexPackError);
    expect(() => parseKey(-1n)).toThrow(HexPackError);
    expect(() => parseKey(MAX_UINT64 + 1n)).toThrow(HexPackError);
    expect(() => parseKey("not-hex")).toThrow(HexPackError);
    expect(() => parseKey("1".repeat(17))).toThrow(HexPackError);
  });
});

describe("ByteWriter & ByteReader varints", () => {
  it("roundtrips boundary numbers and u64 bigints cleanly", () => {
    const nums = [0, 1, 127, 128, 16383, 16384, 0xffffffff, Number.MAX_SAFE_INTEGER];
    const bigs = [0n, 1n, 127n, 128n, 0xffff_ffffn, 1n << 53n, MAX_UINT64 - 1n, MAX_UINT64];

    const w = new ByteWriter();
    for (const n of nums) w.varint(n);
    for (const b of bigs) w.varintBigInt(b);
    const buf = w.finish();

    const r = new ByteReader(buf);
    for (const n of nums) expect(r.varint()).toBe(n);
    for (const b of bigs) expect(r.varintBigInt()).toBe(b);
    expect(r.done()).toBe(true);
  });

  it("rejects overflowing u64 varints and truncated streams", () => {
    // 10th byte = 0x02 overflows 64 bits
    const overflow = new Uint8Array([
      0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
    ]);
    expect(() => new ByteReader(overflow).varintBigInt()).toThrow(InvalidPackError);

    // Unterminated varint
    expect(() => new ByteReader(new Uint8Array([0x80, 0x80])).varint()).toThrow(InvalidPackError);
  });
});

describe("96-byte HPK1 Header", () => {
  const validMode1 = {
    mode: MODE_INDEXED,
    flags: FLAG_CLUSTERED | FLAG_DEDUPLICATED | FLAG_HAS_LEAF_DIRS,
    internalCompressionId: 1 as const,
    payloadCompressionId: 1 as const,
    keyKind: 1,
    entryCount: 5000,
    uniquePayloadCount: 3200,
    metadataOffset: 96,
    metadataLength: 200,
    rootDirOffset: 296,
    rootDirLength: 1024,
    leafDirsOffset: 1320,
    leafDirsLength: 4096,
    dataOffset: 5416,
    dataLength: 200000,
    totalArchiveBytes: 205416,
    rootDirCrc32: 0x12345678,
    metadataCrc32: 0x89abcdef,
  };

  it("encodes and decodes exactly 96 bytes with CRC32 verification", () => {
    const raw = encodeHeader(validMode1);
    expect(raw.byteLength).toBe(HEADER_BYTES);
    const decoded = decodeHeader(raw);
    expect(decoded.magic).toBe(ARCHIVE_MAGIC);
    expect(decoded.version).toBe(ARCHIVE_VERSION);
    expect(decoded.mode).toBe(MODE_INDEXED);
    expect(decoded.clustered).toBe(true);
    expect(decoded.deduplicated).toBe(true);
    expect(decoded.hasLeafDirs).toBe(true);
    expect(decoded.keyKindName).toBe("h3");
    expect(decoded.entryCount).toBe(5000);
    expect(decoded.uniquePayloadCount).toBe(3200);
    expect(decoded.totalArchiveBytes).toBe(205416);
  });

  it("rejects single-bit corruption via header CRC32", () => {
    const raw = encodeHeader(validMode1);
    raw[15] = raw[15]! ^ 0x01;
    expect(() => decodeHeader(raw)).toThrow(InvalidPackError);
  });

  it("rejects overlapping sections, unknown flags, and invalid Mode 0 fields", () => {
    const overlap = encodeHeader({
      ...validMode1,
      rootDirOffset: 200, // overlaps metadata [96, 296)
    });
    expect(() => decodeHeader(overlap)).toThrow(InvalidPackError);

    const badFlags = encodeHeader({
      ...validMode1,
      flags: 0x80,
    });
    expect(() => decodeHeader(badFlags)).toThrow(InvalidPackError);

    const badMode0 = encodeHeader({
      ...validMode1,
      mode: MODE_WHOLE,
      flags: 0,
      payloadCompressionId: 1, // forbidden in Mode 0
      leafDirsOffset: 0,
      leafDirsLength: 0,
      dataOffset: 0,
      dataLength: 0,
      totalArchiveBytes: 1320,
    });
    expect(() => decodeHeader(badMode0)).toThrow(InvalidPackError);
  });
});
