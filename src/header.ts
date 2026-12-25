import { compressionIdToName } from "./compression.js";
import { crc32 } from "./crc32.js";
import { InvalidPackError } from "./errors.js";
import {
  ARCHIVE_MAGIC,
  ARCHIVE_VERSION,
  FLAG_CLUSTERED,
  FLAG_DEDUPLICATED,
  FLAG_HAS_LEAF_DIRS,
  HEADER_BYTES,
  KNOWN_FLAGS_MASK,
  MODE_INDEXED,
  MODE_WHOLE,
  type ArchiveMode,
  type CompressionId,
  type HexPackHeader,
  type KeyKindName,
} from "./types.js";
import { ByteReader, ByteWriter } from "./varint.js";

const MAGIC_0 = 0x48; // 'H'
const MAGIC_1 = 0x50; // 'P'
const MAGIC_2 = 0x4b; // 'K'
const MAGIC_3 = 0x31; // '1'

const KEY_KIND_NAME_TO_ID: Record<KeyKindName, number> = {
  uint64: 0,
  h3: 1,
  s2: 2,
  quadkey: 3,
};

export function resolveKeyKindId(kind: KeyKindName | number | undefined): number {
  if (kind === undefined) return 0;
  if (typeof kind === "number") {
    if (!Number.isInteger(kind) || kind < 0 || kind > 255) {
      throw new InvalidPackError(`keyKind must be an integer in [0, 255], got ${kind}`);
    }
    return kind;
  }
  return KEY_KIND_NAME_TO_ID[kind];
}

export function keyKindIdToName(id: number): KeyKindName | "custom" {
  switch (id) {
    case 0:
      return "uint64";
    case 1:
      return "h3";
    case 2:
      return "s2";
    case 3:
      return "quadkey";
    default:
      return "custom";
  }
}

export interface HeaderWriteFields {
  readonly mode: ArchiveMode;
  readonly flags: number;
  readonly internalCompressionId: CompressionId;
  readonly payloadCompressionId: CompressionId;
  readonly keyKind: number;
  readonly entryCount: number;
  readonly uniquePayloadCount: number;
  readonly metadataOffset: number;
  readonly metadataLength: number;
  readonly rootDirOffset: number;
  readonly rootDirLength: number;
  readonly leafDirsOffset: number;
  readonly leafDirsLength: number;
  readonly dataOffset: number;
  readonly dataLength: number;
  readonly totalArchiveBytes: number;
  readonly rootDirCrc32: number;
  readonly metadataCrc32: number;
}

export function encodeHeader(fields: HeaderWriteFields): Uint8Array {
  const w = new ByteWriter(HEADER_BYTES);
  w.u8(MAGIC_0);
  w.u8(MAGIC_1);
  w.u8(MAGIC_2);
  w.u8(MAGIC_3);
  w.u8(ARCHIVE_VERSION);
  w.u8(fields.mode);
  w.u8(fields.flags & 0xff);
  w.u8(fields.internalCompressionId);
  w.u8(fields.payloadCompressionId);
  w.u8(fields.keyKind & 0xff);
  w.u16le(0); // reserved
  w.u32le(fields.entryCount);
  w.u32le(fields.uniquePayloadCount);
  w.u64le(fields.metadataOffset);
  w.u32le(fields.metadataLength);
  w.u64le(fields.rootDirOffset);
  w.u32le(fields.rootDirLength);
  w.u64le(fields.leafDirsOffset);
  w.u64le(fields.leafDirsLength);
  w.u64le(fields.dataOffset);
  w.u64le(fields.dataLength);
  w.u64le(fields.totalArchiveBytes);
  w.u32le(fields.rootDirCrc32);
  w.u32le(fields.metadataCrc32);

  const prefix = w.finish();
  if (prefix.byteLength !== HEADER_BYTES - 4) {
    throw new InvalidPackError(`Internal header encoding length mismatch: ${prefix.byteLength}`);
  }
  const headerCrc = crc32(prefix);
  const full = new Uint8Array(HEADER_BYTES);
  full.set(prefix, 0);
  new DataView(full.buffer).setUint32(HEADER_BYTES - 4, headerCrc, true);
  return full;
}

export function decodeHeader(bytes: Uint8Array): HexPackHeader {
  if (bytes.byteLength < HEADER_BYTES) {
    throw new InvalidPackError(
      `Archive header truncated: expected at least ${HEADER_BYTES} bytes, got ${bytes.byteLength}`,
    );
  }

  if (
    bytes[0] !== MAGIC_0 ||
    bytes[1] !== MAGIC_1 ||
    bytes[2] !== MAGIC_2 ||
    bytes[3] !== MAGIC_3
  ) {
    throw new InvalidPackError("Invalid archive magic (expected HPK1)");
  }

  const r = new ByteReader(bytes.subarray(0, HEADER_BYTES));
  r.slice(4); // magic

  // Verify header CRC32 before checking field semantics so bit corruption always raises InvalidPackError.
  const storedHeaderCrc = new DataView(
    bytes.buffer,
    bytes.byteOffset + HEADER_BYTES - 4,
    4,
  ).getUint32(0, true);
  const computedCrc = crc32(bytes, 0, HEADER_BYTES - 4);
  if (computedCrc !== storedHeaderCrc) {
    throw new InvalidPackError(
      `Header CRC32 mismatch (expected 0x${storedHeaderCrc.toString(16)}, got 0x${computedCrc.toString(16)})`,
    );
  }

  const version = r.u8();
  if (version !== ARCHIVE_VERSION) {
    throw new InvalidPackError(`Unsupported HPK version: ${version} (expected ${ARCHIVE_VERSION})`);
  }

  const rawMode = r.u8();
  if (rawMode !== MODE_WHOLE && rawMode !== MODE_INDEXED) {
    throw new InvalidPackError(`Invalid archive mode: ${rawMode}`);
  }
  const mode: ArchiveMode = rawMode;

  const flags = r.u8();
  if ((flags & ~KNOWN_FLAGS_MASK) !== 0) {
    throw new InvalidPackError(`Unknown reserved header flags: 0x${flags.toString(16)}`);
  }

  const internalCompressionId = r.u8();
  const internalCompression = compressionIdToName(internalCompressionId);
  const payloadCompressionId = r.u8();
  const payloadCompression = compressionIdToName(payloadCompressionId);

  const keyKind = r.u8();
  const reserved = r.u16le();
  if (reserved !== 0) {
    throw new InvalidPackError(`Non-zero reserved header field: ${reserved}`);
  }

  const entryCount = r.u32le();
  const uniquePayloadCount = r.u32le();
  const metadataOffset = r.u64leSafe();
  const metadataLength = r.u32le();
  const rootDirOffset = r.u64leSafe();
  const rootDirLength = r.u32le();
  const leafDirsOffset = r.u64leSafe();
  const leafDirsLength = r.u64leSafe();
  const dataOffset = r.u64leSafe();
  const dataLength = r.u64leSafe();
  const totalArchiveBytes = r.u64leSafe();
  const rootDirCrc32 = r.u32le();
  const metadataCrc32 = r.u32le();
  const headerCrc32 = r.u32le();

  if (totalArchiveBytes < HEADER_BYTES) {
    throw new InvalidPackError(`Invalid totalArchiveBytes: ${totalArchiveBytes}`);
  }

  if (uniquePayloadCount > entryCount) {
    throw new InvalidPackError(
      `Invalid header counts: uniquePayloadCount (${uniquePayloadCount}) > entryCount (${entryCount})`,
    );
  }
  if (entryCount === 0 && uniquePayloadCount !== 0) {
    throw new InvalidPackError("Empty archive cannot have non-zero uniquePayloadCount");
  }
  if (entryCount > 0 && uniquePayloadCount === 0) {
    throw new InvalidPackError("Non-empty archive cannot have zero uniquePayloadCount");
  }

  const clustered = (flags & FLAG_CLUSTERED) !== 0;
  const deduplicated = (flags & FLAG_DEDUPLICATED) !== 0;
  const hasLeafDirs = (flags & FLAG_HAS_LEAF_DIRS) !== 0;

  if (mode === MODE_WHOLE) {
    if (
      leafDirsOffset !== 0 ||
      leafDirsLength !== 0 ||
      dataOffset !== 0 ||
      dataLength !== 0 ||
      payloadCompressionId !== 0 ||
      hasLeafDirs
    ) {
      throw new InvalidPackError("Mode 0 (WHOLE) header contains non-zero Mode 1 fields");
    }
  } else {
    if (hasLeafDirs && leafDirsLength === 0) {
      throw new InvalidPackError("Header sets HAS_LEAF_DIRS but leafDirsLength is 0");
    }
    if (!hasLeafDirs && (leafDirsOffset !== 0 || leafDirsLength !== 0)) {
      throw new InvalidPackError("Header omits HAS_LEAF_DIRS but leafDirs section is non-zero");
    }
  }

  // Validate present section bounds and non-overlap.
  const sections: Array<{ name: string; start: number; end: number }> = [
    { name: "header", start: 0, end: HEADER_BYTES },
  ];

  const addSection = (name: string, offset: number, length: number, required = false): void => {
    if (length === 0) {
      if (required) {
        throw new InvalidPackError(`Required section "${name}" has zero length`);
      }
      if (offset !== 0) {
        throw new InvalidPackError(`Empty section "${name}" has non-zero offset ${offset}`);
      }
      return;
    }
    if (offset < HEADER_BYTES || offset + length > totalArchiveBytes) {
      throw new InvalidPackError(
        `Section "${name}" [${offset}, ${offset + length}) out of archive bounds [96, ${totalArchiveBytes})`,
      );
    }
    sections.push({ name, start: offset, end: offset + length });
  };

  addSection("metadata", metadataOffset, metadataLength, false);
  addSection("rootDir", rootDirOffset, rootDirLength, true);
  addSection("leafDirs", leafDirsOffset, leafDirsLength, false);
  addSection("data", dataOffset, dataLength, false);

  sections.sort((a, b) => a.start - b.start);
  for (let i = 1; i < sections.length; i += 1) {
    const prev = sections[i - 1]!;
    const cur = sections[i]!;
    if (cur.start < prev.end) {
      throw new InvalidPackError(
        `Archive sections "${prev.name}" and "${cur.name}" overlap at byte ${cur.start}`,
      );
    }
  }

  const directoryEndOffset =
    mode === MODE_WHOLE
      ? totalArchiveBytes
      : Math.max(
          HEADER_BYTES,
          metadataLength > 0 ? metadataOffset + metadataLength : 0,
          rootDirOffset + rootDirLength,
          leafDirsLength > 0 ? leafDirsOffset + leafDirsLength : 0,
        );

  return {
    magic: ARCHIVE_MAGIC,
    version,
    mode,
    flags,
    clustered,
    deduplicated,
    hasLeafDirs,
    internalCompression,
    internalCompressionId: internalCompressionId as CompressionId,
    payloadCompression,
    payloadCompressionId: payloadCompressionId as CompressionId,
    keyKind,
    keyKindName: keyKindIdToName(keyKind),
    entryCount,
    uniquePayloadCount,
    metadataOffset,
    metadataLength,
    rootDirOffset,
    rootDirLength,
    leafDirsOffset,
    leafDirsLength,
    dataOffset,
    dataLength,
    totalArchiveBytes,
    directoryEndOffset,
    rootDirCrc32,
    metadataCrc32,
    headerCrc32,
  };
}
