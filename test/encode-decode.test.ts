import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  encodePack,
  HexPackError,
  HexPackReader,
  MODE_INDEXED,
  MODE_WHOLE,
  UnsupportedCompressionError,
  type CompressionCodec,
  type PackEntryInput,
} from "../src/index.js";
import { fileSource } from "../src/node.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

describe("encodePack & HexPackReader roundtrips", () => {
  it("handles empty archives cleanly in Mode 0", async () => {
    const bytes = await encodePack([], { metadata: { empty: true }, keyKind: "h3" });
    const reader = HexPackReader.fromBytes(bytes);
    const header = await reader.getHeader();
    expect(header.mode).toBe(MODE_WHOLE);
    expect(header.entryCount).toBe(0);
    expect(header.uniquePayloadCount).toBe(0);
    expect(await reader.getMetadata()).toEqual({ empty: true });
    expect((await reader.get("8928308280fffff")).value).toBeNull();
    const report = await reader.verify({ deep: true });
    expect(report.valid).toBe(true);
  });

  it("encodes small datasets in Mode 0 with content deduplication", async () => {
    const shared = enc.encode("shared-rural-payload-block".repeat(4));
    const entries: PackEntryInput[] = [
      { key: "8928308280fffff", value: enc.encode("downtown") },
      { key: "8928308280bffff", value: shared },
      { key: "89283082807ffff", value: shared },
      { key: "89283082803ffff", value: shared },
    ];
    const bytes = await encodePack(entries, {
      keyKind: "h3",
      metadata: { region: "sf", resolution: 9 },
    });
    const reader = HexPackReader.fromBytes(bytes);
    const header = await reader.getHeader();
    expect(header.mode).toBe(MODE_WHOLE);
    expect(header.deduplicated).toBe(true);
    expect(header.entryCount).toBe(4);
    expect(header.uniquePayloadCount).toBe(2);
    expect(await reader.getMetadata()).toEqual({ region: "sf", resolution: 9 });

    const batch = await reader.getMany([
      "8928308280fffff",
      "89283082803ffff",
      "8928308281fffff", // absent
    ]);
    expect(dec.decode(batch.values.get(0x8928308280fffffn)!)).toBe("downtown");
    expect(batch.values.get(0x89283082803ffffn)).toEqual(shared);
    expect(batch.values.get(0x8928308281fffffn)).toBeNull();
  });

  it("encodes Mode 1 with Hilbert clustering, RLE runs, deflate-raw, and streaming reads", async () => {
    const entries: Array<PackEntryInput & { key: bigint }> = [];
    const ocean = enc.encode("water-cell");
    // Consecutive keys sharing identical payload trigger runLength > 1 in directory.
    for (let i = 0; i < 40; i += 1) {
      entries.push({
        key: 0x892830828000000n + BigInt(i),
        value: i < 12 ? ocean : enc.encode(`cell-payload-${i}-${"x".repeat(80)}`),
        coord: [37.75 + (i % 8) * 0.002, -122.45 + Math.floor(i / 8) * 0.002],
      });
    }

    const bytes = await encodePack(entries, {
      wholePackMaxBytes: 0, // force Mode 1
      internalCompression: "deflate-raw",
      payloadCompression: "deflate-raw",
      keyKind: "h3",
    });

    const reader = HexPackReader.fromBytes(bytes);
    const header = await reader.getHeader();
    expect(header.mode).toBe(MODE_INDEXED);
    expect(header.clustered).toBe(true);
    expect(header.deduplicated).toBe(true);
    expect(header.hasLeafDirs).toBe(false);
    expect(header.entryCount).toBe(40);
    expect(header.uniquePayloadCount).toBe(29);

    const streamed = new Map<bigint, Uint8Array | null>();
    for await (const item of reader.streamMany([
      0x892830828000000n,
      0x892830828000005n,
      0x89283082800001en,
      0x892830828009999n,
    ])) {
      streamed.set(item.key, item.value);
    }
    expect(dec.decode(streamed.get(0x892830828000000n)!)).toBe("water-cell");
    expect(dec.decode(streamed.get(0x892830828000005n)!)).toBe("water-cell");
    expect(dec.decode(streamed.get(0x89283082800001en)!)).toContain("cell-payload-30");
    expect(streamed.get(0x892830828009999n)).toBeNull();

    const report = await reader.verify({ deep: true });
    expect(report.valid).toBe(true);
    expect(report.verifiedEntries).toBe(40);
  });

  it("automatically splits large Mode 1 directories into 2-level Root + Leaf directories", async () => {
    const entries: Array<PackEntryInput & { key: bigint }> = [];
    const total = 1500;
    for (let i = 0; i < total; i += 1) {
      const key = 0x892830000000000n + BigInt(i * 131 + 7);
      entries.push({
        key,
        value: enc.encode(`record-${i}`),
        coord: [37.0 + (i % 50) * 0.01, -122.0 + Math.floor(i / 50) * 0.01],
      });
    }

    const bytes = await encodePack(entries, {
      wholePackMaxBytes: 0,
      rootDirBudgetBytes: 512, // forces 2-level leaf directory split
      leafTargetEntries: 128,
      internalCompression: "gzip",
      payloadCompression: "none",
    });

    const reader = HexPackReader.fromBytes(bytes);
    const header = await reader.getHeader();
    expect(header.mode).toBe(MODE_INDEXED);
    expect(header.hasLeafDirs).toBe(true);
    expect(header.leafDirsLength).toBeGreaterThan(0);
    expect(header.rootDirLength).toBeLessThanOrEqual(512);

    // Query keys across multiple distinct leaf directories + missing keys.
    const probeIndices = [0, 1, 127, 128, 511, 512, 999, total - 1];
    const probeKeys = probeIndices.map((i) => entries[i]!.key);
    const absentKey = entries[0]!.key - 1n;

    const batch = await reader.getMany([...probeKeys, absentKey]);
    for (const idx of probeIndices) {
      const k = entries[idx]!.key;
      expect(dec.decode(batch.values.get(k)!)).toBe(`record-${idx}`);
    }
    expect(batch.values.get(absentKey)).toBeNull();

    const report = await reader.verify({ deep: true });
    expect(report.valid).toBe(true);
    expect(report.leafDirectoryCount).toBeGreaterThan(5);
    expect(report.verifiedEntries).toBe(total);
  });

  it("supports zero-byte uncompressed payloads, Blob source, and Node fileSource", async () => {
    const entries: PackEntryInput[] = [
      { key: 10n, value: new Uint8Array(0) },
      { key: 20n, value: enc.encode("non-empty") },
    ];
    const bytes = await encodePack(entries, {
      wholePackMaxBytes: 0,
      internalCompression: "none",
      payloadCompression: "none",
    });

    // Blob source (browser-compatible File/Blob API)
    const blobBytes = new Uint8Array(new ArrayBuffer(bytes.byteLength));
    blobBytes.set(bytes);
    const blobReader = HexPackReader.fromBlob(new Blob([blobBytes]));
    expect((await blobReader.get(10n)).value).toEqual(new Uint8Array(0));
    expect(dec.decode((await blobReader.get(20n)).value!)).toBe("non-empty");

    // Node fileSource (direct pread without full-file read)
    const dir = mkdtempSync(join(tmpdir(), "hexpack-test-"));
    try {
      const filePath = join(dir, "sample.hpk");
      writeFileSync(filePath, bytes);
      const src = fileSource(filePath);
      try {
        const fileReader = HexPackReader.fromSource(src);
        expect((await fileReader.get(10n)).value).toEqual(new Uint8Array(0));
        expect(dec.decode((await fileReader.get(20n)).value!)).toBe("non-empty");
        expect((await fileReader.verify({ deep: true })).valid).toBe(true);
      } finally {
        await src.close();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("supports pluggable custom codecs (e.g. zstd) and rejects duplicate keys", async () => {
    const mockXorCodec: CompressionCodec = {
      async compress(data) {
        const out = new Uint8Array(data.byteLength);
        for (let i = 0; i < data.byteLength; i += 1) out[i] = data[i]! ^ 0x5a;
        return out;
      },
      async decompress(data) {
        const out = new Uint8Array(data.byteLength);
        for (let i = 0; i < data.byteLength; i += 1) out[i] = data[i]! ^ 0x5a;
        return out;
      },
    };

    const bytes = await encodePack([{ key: 7n, value: enc.encode("custom-zstd-payload") }], {
      wholePackMaxBytes: 0,
      internalCompression: "none",
      payloadCompression: "zstd",
      codecs: { zstd: mockXorCodec },
    });

    // Without registering zstd codec -> UnsupportedCompressionError
    const noCodecReader = HexPackReader.fromBytes(bytes);
    await expect(noCodecReader.get(7n)).rejects.toThrow(UnsupportedCompressionError);

    // With codec registered -> decodes cleanly
    const withCodecReader = HexPackReader.fromBytes(bytes, { codecs: { zstd: mockXorCodec } });
    expect(dec.decode((await withCodecReader.get(7n)).value!)).toBe("custom-zstd-payload");

    // Duplicate key rejected
    await expect(
      encodePack([
        { key: 1n, value: enc.encode("a") },
        { key: 1n, value: enc.encode("b") },
      ]),
    ).rejects.toThrow(HexPackError);
  });
});
