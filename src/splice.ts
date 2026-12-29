import { compareBytes, normalizeBytesKey, type BytesKeyInput } from "./bytes-directory.js";
import { decompressBytes } from "./compression.js";
import { encodePack } from "./encoder.js";
import { HexPackError } from "./errors.js";
import { resolveKeyKindId } from "./header.js";
import { parseKey } from "./keys.js";
import {
  DEFAULT_MAX_DECOMPRESSED_BYTES,
  MODE_INDEXED,
  type ByteSource,
  type CompressionName,
  type KeyInput,
  type PackEntryInput,
} from "./types.js";
import {
  decodeAnyHeader,
  encodePackV2,
  HexPackV2Reader,
  KEY_MODE_UINT64,
  type EncodeV2Options,
  type HexPackV2Header,
  type PackV2BytesEntryInput,
  type PackV2EntryInput,
  type PackV2U64EntryInput,
} from "./v2.js";

export interface SplicePackOptions {
  /** Base archive (`HPK1` or `HPK2`) to splice incrementally. */
  readonly base: HexPackV2Reader | ByteSource | Uint8Array;
  /** New or updated entries to upsert into the output archive. */
  readonly upserts?: Iterable<PackV2EntryInput> | undefined;
  /** Keys to remove from the output archive. */
  readonly deletes?: Iterable<KeyInput | BytesKeyInput> | undefined;
  /** Emit `"hpk2"` (default) or `"hpk1"` (`uint64` keyMode only). */
  readonly targetFormat?: "hpk2" | "hpk1" | undefined;
  /**
   * Preserve existing tombstones from an `HPK2` base archive (useful when splicing a delta archive
   * rather than compacting a base archive). Defaults to `false` (strips tombstones during compaction).
   */
  readonly preserveTombstones?: boolean | undefined;
  /**
   * Optional encoding overrides. By default `payloadCompression` and `keyMode` inherit from `base`
   * so all unchanged Mode-1 payloads splice with ZERO decompression and ZERO recompression.
   */
  readonly encodeOptions?: Omit<EncodeV2Options, "keyMode"> | undefined;
  readonly signal?: AbortSignal | undefined;
}

export interface SplicePackStats {
  readonly totalEntries: number;
  readonly reusedEntries: number;
  readonly upsertedEntries: number;
  readonly deletedEntries: number;
  readonly reusedRawBytes: number;
  /** `true` when untouched base payloads were copied verbatim without recompression. */
  readonly zeroRecompress: boolean;
}

export interface SplicePackResult {
  readonly bytes: Uint8Array;
  readonly header: HexPackV2Header;
  readonly stats: SplicePackStats;
}

function bytesKeyMapKey(bytes: Uint8Array): string {
  // Exact bijective hex encoding for JS Map deduplication (collision-free).
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * General-purpose zero-recompress archive splicer (`splicePack()`).
 *
 * Updates a base `HPK1` or `HPK2` archive with `upserts` and `deletes`, copying every untouched
 * Mode-1 compressed payload slice verbatim (`precompressed: true`) with zero decompression and
 * zero recompression when `payloadCompression` matches the base archive.
 */
export async function splicePack(options: SplicePackOptions): Promise<SplicePackResult> {
  const targetFormat = options.targetFormat ?? "hpk2";
  const preserveTombstones = Boolean(options.preserveTombstones) && targetFormat === "hpk2";
  const readerOpts = options.encodeOptions?.codecs ? { codecs: options.encodeOptions.codecs } : undefined;
  const reader =
    options.base instanceof HexPackV2Reader
      ? options.base
      : options.base instanceof Uint8Array
        ? HexPackV2Reader.fromBuffer(options.base, readerOpts)
        : new HexPackV2Reader(options.base, readerOpts);

  const rawDump = await reader.readAllEntriesRaw(options.signal);
  const baseHeader = rawDump.header;
  const baseMetadata =
    options.encodeOptions?.metadata === undefined ? await reader.getMetadataBytes(options.signal) : undefined;
  const keyModeId = baseHeader.keyModeId;

  if (targetFormat === "hpk1" && keyModeId !== KEY_MODE_UINT64) {
    throw new HexPackError("INVALID_ARGUMENT", "targetFormat='hpk1' only supports keyMode='uint64'");
  }

  const payloadCompression: CompressionName =
    options.encodeOptions?.payloadCompression ??
    (baseHeader.mode === MODE_INDEXED ? baseHeader.payloadCompression : "gzip");
  const canZeroRecompress =
    baseHeader.mode === MODE_INDEXED && payloadCompression === baseHeader.payloadCompression;
  const forceIndexed = canZeroRecompress && payloadCompression !== "none";

  let reusedEntries = 0;
  let upsertedEntries = 0;
  let deletedEntries = 0;
  let reusedRawBytes = 0;

  // Cache raw spans read from base by physical `offset:length` so deduplicated blobs read once.
  const rawSpanCache = new Map<string, Uint8Array>();
  const readBaseBlob = async (absOffset: number, length: number): Promise<Uint8Array> => {
    const sk = `${absOffset}:${length}`;
    let blob = rawSpanCache.get(sk);
    if (!blob) {
      blob = await rawDump.readRawSpan(absOffset, length);
      rawSpanCache.set(sk, blob);
    }
    return blob;
  };

  if (keyModeId === KEY_MODE_UINT64) {
    const deleteSet = new Set<bigint>();
    if (options.deletes) {
      for (const dk of options.deletes) deleteSet.add(parseKey(dk as KeyInput));
    }

    const upsertMap = new Map<bigint, PackV2U64EntryInput>();
    if (options.upserts) {
      for (const u of options.upserts) {
        const item = u as PackV2U64EntryInput;
        const k = parseKey(item.key);
        if (item.tombstone && targetFormat === "hpk1") {
          deleteSet.add(k);
          upsertMap.delete(k);
        } else {
          upsertMap.set(k, { ...item, key: k });
          deleteSet.delete(k);
        }
      }
    }

    const finalEntries: PackV2U64EntryInput[] = [];
    for (const baseEntry of rawDump.u64Entries ?? []) {
      if (baseEntry.tombstone) {
        if (preserveTombstones && !deleteSet.has(baseEntry.key) && !upsertMap.has(baseEntry.key)) {
          finalEntries.push({ key: baseEntry.key, tombstone: true });
        }
        continue;
      }
      if (deleteSet.has(baseEntry.key)) {
        deletedEntries += 1;
        continue;
      }
      if (upsertMap.has(baseEntry.key)) {
        continue;
      }

      reusedEntries += 1;
      if (baseHeader.mode === MODE_INDEXED) {
        const rawBlob = await readBaseBlob(baseEntry.offset, baseEntry.length);
        reusedRawBytes += rawBlob.byteLength;
        if (canZeroRecompress) {
          finalEntries.push({
            key: baseEntry.key,
            value: rawBlob,
            precompressed: payloadCompression !== "none",
          });
        } else {
          const decomp = await decompressBytes(
            rawBlob,
            baseHeader.payloadCompression,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
            options.encodeOptions?.codecs,
          );
          finalEntries.push({ key: baseEntry.key, value: decomp, precompressed: false });
        }
      } else {
        const val = baseEntry.rawValue ?? new Uint8Array(0);
        reusedRawBytes += val.byteLength;
        finalEntries.push({ key: baseEntry.key, value: val, precompressed: false });
      }
    }

    for (const u of upsertMap.values()) {
      upsertedEntries += 1;
      finalEntries.push(u);
    }

    const resolvedMetadata =
      options.encodeOptions?.metadata !== undefined ? options.encodeOptions.metadata : baseMetadata ?? undefined;

    const bytes =
      targetFormat === "hpk1"
        ? await encodePack(
            finalEntries as readonly PackEntryInput[],
            {
              ...options.encodeOptions,
              metadata: resolvedMetadata,
              keyKind:
                options.encodeOptions?.keyKind !== undefined
                  ? resolveKeyKindId(options.encodeOptions.keyKind as never)
                  : baseHeader.keyKind,
              payloadCompression,
              wholePackMaxBytes: forceIndexed ? 0 : options.encodeOptions?.wholePackMaxBytes,
            },
          )
        : await encodePackV2(finalEntries, {
            ...options.encodeOptions,
            metadata: resolvedMetadata,
            keyMode: "uint64",
            keyKind: options.encodeOptions?.keyKind ?? baseHeader.keyKind,
            payloadCompression,
            wholePackMaxBytes: forceIndexed ? 0 : options.encodeOptions?.wholePackMaxBytes,
          });

    return {
      bytes,
      header: decodeAnyHeader(bytes),
      stats: {
        totalEntries: finalEntries.length,
        reusedEntries,
        upsertedEntries,
        deletedEntries,
        reusedRawBytes,
        zeroRecompress: canZeroRecompress,
      },
    };
  }

  // --- keyMode === "bytes" ---
  const deleteHexSet = new Set<string>();
  if (options.deletes) {
    for (const dk of options.deletes) {
      deleteHexSet.add(bytesKeyMapKey(normalizeBytesKey(dk as BytesKeyInput)));
    }
  }

  const upsertMap = new Map<string, PackV2BytesEntryInput & { readonly key: Uint8Array }>();
  if (options.upserts) {
    for (const u of options.upserts) {
      const item = u as PackV2BytesEntryInput;
      const k = normalizeBytesKey(item.key);
      const hk = bytesKeyMapKey(k);
      upsertMap.set(hk, { ...item, key: k });
      deleteHexSet.delete(hk);
    }
  }

  const finalEntries: Array<PackV2BytesEntryInput & { readonly key: Uint8Array }> = [];
  for (const baseEntry of rawDump.bytesEntries ?? []) {
    const hk = bytesKeyMapKey(baseEntry.key);
    if (baseEntry.tombstone) {
      if (preserveTombstones && !deleteHexSet.has(hk) && !upsertMap.has(hk)) {
        finalEntries.push({ key: baseEntry.key, tombstone: true });
      }
      continue;
    }
    if (deleteHexSet.has(hk)) {
      deletedEntries += 1;
      continue;
    }
    if (upsertMap.has(hk)) continue;

    reusedEntries += 1;
    if (baseHeader.mode === MODE_INDEXED) {
      const rawBlob = await readBaseBlob(baseEntry.offset, baseEntry.length);
      reusedRawBytes += rawBlob.byteLength;
      if (canZeroRecompress) {
        finalEntries.push({
          key: baseEntry.key,
          value: rawBlob,
          precompressed: payloadCompression !== "none",
        });
      } else {
        const decomp = await decompressBytes(
          rawBlob,
          baseHeader.payloadCompression,
          DEFAULT_MAX_DECOMPRESSED_BYTES,
          options.encodeOptions?.codecs,
        );
        finalEntries.push({ key: baseEntry.key, value: decomp, precompressed: false });
      }
    } else {
      const val = baseEntry.rawValue ?? new Uint8Array(0);
      reusedRawBytes += val.byteLength;
      finalEntries.push({ key: baseEntry.key, value: val, precompressed: false });
    }
  }

  for (const u of upsertMap.values()) {
    upsertedEntries += 1;
    finalEntries.push(u);
  }

  finalEntries.sort((a, b) => compareBytes(a.key, b.key));

  const resolvedMetadata =
    options.encodeOptions?.metadata !== undefined ? options.encodeOptions.metadata : baseMetadata ?? undefined;

  const bytes = await encodePackV2(finalEntries, {
    ...options.encodeOptions,
    metadata: resolvedMetadata,
    keyMode: "bytes",
    keyKind: options.encodeOptions?.keyKind ?? baseHeader.keyKind,
    payloadCompression,
    wholePackMaxBytes: forceIndexed ? 0 : options.encodeOptions?.wholePackMaxBytes,
  });

  return {
    bytes,
    header: decodeAnyHeader(bytes),
    stats: {
      totalEntries: finalEntries.length,
      reusedEntries,
      upsertedEntries,
      deletedEntries,
      reusedRawBytes,
      zeroRecompress: canZeroRecompress,
    },
  };
}
