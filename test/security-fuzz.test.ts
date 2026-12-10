import { describe, expect, it } from "vitest";
import {
  ByteWriter,
  compressBytes,
  DecompressionLimitError,
  decodeDirectory,
  decodeHeader,
  decompressBytes,
  encodePack,
  HEADER_BYTES,
  HexPackError,
  HexPackReader,
  InvalidPackError,
  MAX_UINT64,
} from "../src/index.js";

describe("Security hardening & fuzzing", () => {
  it("aborts 32 MiB gzip and deflate-raw decompression bombs immediately upon exceeding maxDecompressedBytes", async () => {
    const bombPlain = new Uint8Array(32 * 1024 * 1024); // 32 MiB zeros -> compresses to ~32 KiB
    for (const codec of ["gzip", "deflate-raw"] as const) {
      const bombCompressed = await compressBytes(bombPlain, codec);
      expect(bombCompressed.byteLength).toBeLessThan(64 * 1024);

      await expect(decompressBytes(bombCompressed, codec, 64 * 1024)).rejects.toThrow(
        DecompressionLimitError,
      );

      // End-to-end through HexPackReader
      const archive = await encodePack([{ key: 1n, value: bombPlain }], {
        wholePackMaxBytes: 0,
        internalCompression: codec,
        payloadCompression: codec,
      });
      const reader = HexPackReader.fromBytes(archive, { maxDecompressedBytes: 64 * 1024 });
      await expect(reader.get(1n)).rejects.toThrow(DecompressionLimitError);
    }
  });

  it("rejects single-bit corruption across all 96/96 header bytes with InvalidPackError", async () => {
    const valid = await encodePack([{ key: 1n, value: new Uint8Array([1, 2, 3]) }], {
      metadata: { check: true },
    });
    for (let pos = 0; pos < HEADER_BYTES; pos += 1) {
      const flipped = valid.slice();
      flipped[pos] = flipped[pos]! ^ 0x01;
      expect(() => decodeHeader(flipped)).toThrow(InvalidPackError);
    }
  });

  it("handles MAX_UINT64 boundary keys cleanly and rejects uint64 runLength / delta overflow", async () => {
    const enc = new TextEncoder();
    const boundaryArchive = await encodePack(
      [
        { key: 0n, value: enc.encode("min") },
        { key: MAX_UINT64 - 1n, value: enc.encode("same") },
        { key: MAX_UINT64, value: enc.encode("same") },
      ],
      { wholePackMaxBytes: 0, internalCompression: "none", payloadCompression: "none" },
    );
    const reader = HexPackReader.fromBytes(boundaryArchive);
    expect(new TextDecoder().decode((await reader.get(0n)).value!)).toBe("min");
    expect(new TextDecoder().decode((await reader.get(MAX_UINT64 - 1n)).value!)).toBe("same");
    expect(new TextDecoder().decode((await reader.get(MAX_UINT64)).value!)).toBe("same");

    // Forged runLength overflowing past MAX_UINT64
    const overflowRun = new ByteWriter();
    overflowRun.varint(1);
    overflowRun.varintBigInt(MAX_UINT64);
    overflowRun.varint(2); // MAX_UINT64 + 2 - 1 > MAX_UINT64!
    overflowRun.varint(4);
    overflowRun.varintBigInt(1n);
    expect(() =>
      decodeDirectory(overflowRun.finish(), {
        allowLeafPointers: false,
        leafDirsLength: 0,
        dataLength: 100,
        payloadCompressionId: 0,
      }),
    ).toThrow(InvalidPackError);

    // Forged key delta overflowing past MAX_UINT64
    const overflowDelta = new ByteWriter();
    overflowDelta.varint(2);
    overflowDelta.varintBigInt(MAX_UINT64);
    overflowDelta.varintBigInt(1n);
    overflowDelta.varint(1);
    overflowDelta.varint(1);
    overflowDelta.varint(4);
    overflowDelta.varint(4);
    overflowDelta.varintBigInt(1n);
    overflowDelta.varintBigInt(0n);
    expect(() =>
      decodeDirectory(overflowDelta.finish(), {
        allowLeafPointers: false,
        leafDirsLength: 0,
        dataLength: 100,
        payloadCompressionId: 0,
      }),
    ).toThrow(InvalidPackError);
  });

  it("forbids nested leaf pointers (runLength=0) inside leaf directories", () => {
    // Minimal forged directory: count=1, keyDelta=1, runLength=0, length=10, offset=1 (0)
    const forgedLeaf = new Uint8Array([1, 1, 0, 10, 1]);
    expect(() =>
      decodeDirectory(forgedLeaf, {
        allowLeafPointers: false,
        leafDirsLength: 100,
        dataLength: 100,
        payloadCompressionId: 0,
      }),
    ).toThrow(InvalidPackError);
  });

  it("rejects trailing unread bytes in directory streams", () => {
    const validOneEntry = new Uint8Array([1, 5, 1, 4, 1]);
    expect(
      decodeDirectory(validOneEntry, {
        allowLeafPointers: false,
        leafDirsLength: 0,
        dataLength: 10,
        payloadCompressionId: 0,
      }),
    ).toHaveLength(1);

    const withTrailing = new Uint8Array([1, 5, 1, 4, 1, 0xff]);
    expect(() =>
      decodeDirectory(withTrailing, {
        allowLeafPointers: false,
        leafDirsLength: 0,
        dataLength: 10,
        payloadCompressionId: 0,
      }),
    ).toThrow(InvalidPackError);
  });

  it("never crashes or hangs on 500 deterministic byte-mutation & truncation fuzz cases across Mode 0, 1-level, and 2-level archives", async () => {
    const enc = new TextEncoder();
    const baseMode0 = await encodePack(
      Array.from({ length: 12 }, (_, i) => ({
        key: 0x892830828000000n + BigInt(i * 17),
        value: enc.encode(`fuzz-m0-${i}`),
      })),
      { metadata: { fuzz: true } },
    );
    const baseMode1Single = await encodePack(
      Array.from({ length: 24 }, (_, i) => ({
        key: 0x892830828000000n + BigInt(i * 19),
        value: enc.encode(`fuzz-m1-1lvl-${i}-${"b".repeat(40)}`),
        coord: [37.7 + i * 0.001, -122.4 + i * 0.001],
      })),
      { wholePackMaxBytes: 0, rootDirBudgetBytes: 64 * 1024 },
    );
    const baseMode1TwoLevel = await encodePack(
      Array.from({ length: 60 }, (_, i) => ({
        key: 0x892830828000000n + BigInt(i * 23),
        value: enc.encode(`fuzz-m1-2lvl-${i}-${"a".repeat(50)}`),
        coord: [37.7 + i * 0.001, -122.4 + i * 0.001],
      })),
      { wholePackMaxBytes: 0, rootDirBudgetBytes: 128, leafTargetEntries: 16 },
    );

    let seed = 0x1337c0de;
    const nextRand = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed;
    };

    const bases = [baseMode0, baseMode1Single, baseMode1TwoLevel];

    // 1. Truncations
    for (const base of bases) {
      for (const cut of [0, 1, 10, HEADER_BYTES - 1, HEADER_BYTES, Math.floor(base.byteLength / 2), base.byteLength - 1]) {
        const truncated = base.subarray(0, cut);
        const reader = HexPackReader.fromBytes(truncated);
        await expect(
          reader.get(0x892830828000000n).then(() => reader.verify({ deep: true })),
        ).rejects.toThrow(HexPackError);
      }
    }

    // 2. 500 deterministic random byte flips across header, metadata, rootDir, leafDirs, and data
    for (let trial = 0; trial < 500; trial += 1) {
      const src = bases[trial % bases.length]!;
      const mutated = src.slice();
      const flips = 1 + (nextRand() % 3);
      for (let f = 0; f < flips; f += 1) {
        const pos = nextRand() % mutated.byteLength;
        mutated[pos] = mutated[pos]! ^ (1 << (nextRand() % 8));
      }

      const reader = HexPackReader.fromBytes(mutated, { maxDecompressedBytes: 256 * 1024 });
      try {
        const report = await reader.verify({ deep: true });
        // If verify returned without throwing, mutation may have landed in an unused bit or report.valid must be boolean.
        expect(typeof report.valid).toBe("boolean");
      } catch (err) {
        expect(err).toBeInstanceOf(HexPackError);
      }
    }
  });
});
