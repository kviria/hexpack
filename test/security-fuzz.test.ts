import { describe, expect, it } from "vitest";
import {
  compressBytes,
  DecompressionLimitError,
  decodeDirectory,
  decompressBytes,
  encodePack,
  HEADER_BYTES,
  HexPackError,
  HexPackReader,
  InvalidPackError,
} from "../src/index.js";

describe("Security hardening & fuzzing", () => {
  it("aborts a 32 MiB gzip decompression bomb immediately upon exceeding maxDecompressedBytes", async () => {
    const bombPlain = new Uint8Array(32 * 1024 * 1024); // 32 MiB zeros -> compresses to ~32 KiB
    const bombGzip = await compressBytes(bombPlain, "gzip");
    expect(bombGzip.byteLength).toBeLessThan(64 * 1024);

    await expect(decompressBytes(bombGzip, "gzip", 64 * 1024)).rejects.toThrow(
      DecompressionLimitError,
    );

    // Also verify end-to-end through HexPackReader on an archive carrying a bomb payload
    const archive = await encodePack([{ key: 1n, value: bombPlain }], {
      wholePackMaxBytes: 0,
      internalCompression: "gzip",
      payloadCompression: "gzip",
    });
    const reader = HexPackReader.fromBytes(archive, { maxDecompressedBytes: 64 * 1024 });
    await expect(reader.get(1n)).rejects.toThrow(DecompressionLimitError);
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

  it("never crashes or hangs on 250 deterministic byte-mutation & truncation fuzz cases", async () => {
    const enc = new TextEncoder();
    const baseMode0 = await encodePack(
      Array.from({ length: 12 }, (_, i) => ({
        key: 0x892830828000000n + BigInt(i * 17),
        value: enc.encode(`fuzz-m0-${i}`),
      })),
      { metadata: { fuzz: true } },
    );
    const baseMode1 = await encodePack(
      Array.from({ length: 60 }, (_, i) => ({
        key: 0x892830828000000n + BigInt(i * 23),
        value: enc.encode(`fuzz-m1-${i}-${"a".repeat(50)}`),
        coord: [37.7 + i * 0.001, -122.4 + i * 0.001],
      })),
      { wholePackMaxBytes: 0, rootDirBudgetBytes: 128, leafTargetEntries: 16 },
    );

    let seed = 0x1337c0de;
    const nextRand = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed;
    };

    const bases = [baseMode0, baseMode1];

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

    // 2. 250 deterministic random byte flips across header, metadata, rootDir, leafDirs, and data
    for (let trial = 0; trial < 250; trial += 1) {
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
