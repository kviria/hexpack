import { InvalidPackError } from "./errors.js";
import { ByteReader, ByteWriter } from "./varint.js";

/**
 * Encode 1 or more raw item payloads into a single uncompressed `HPK2` Solid Block frame:
 * `[itemCount: varint][itemLen_0: varint]...[itemLen_{n-1}: varint][itemBytes_0]...[itemBytes_{n-1}]`.
 *
 * Grouping Hilbert-adjacent small entries into one compressed solid block improves compression
 * ratio by 18–50% on small/sparse entries while allowing multi-entry neighborhood queries to
 * fetch and decompress an entire cluster in a single HTTP Range GET.
 */
export function encodeSolidBlock(items: readonly Uint8Array[]): Uint8Array {
  const count = items.length;
  if (count === 0) {
    throw new InvalidPackError("HPK2 solid block must contain at least 1 item");
  }
  let payloadTotal = 0;
  for (let i = 0; i < count; i += 1) {
    payloadTotal += items[i]!.byteLength;
  }
  const w = new ByteWriter(payloadTotal + count * 4 + 8);
  w.varint(count);
  for (let i = 0; i < count; i += 1) {
    w.varint(items[i]!.byteLength);
  }
  for (let i = 0; i < count; i += 1) {
    const item = items[i]!;
    if (item.byteLength > 0) w.bytes(item);
  }
  return w.finish();
}

/**
 * Decode and strictly validate an uncompressed `HPK2` Solid Block frame into zero-copy
 * `Uint8Array` views backed by `bytes`.
 */
export function decodeSolidBlock(bytes: Uint8Array): readonly Uint8Array[] {
  if (bytes.byteLength === 0) {
    throw new InvalidPackError("HPK2 solid block is empty");
  }
  const r = new ByteReader(bytes);
  const count = r.varint();
  if (count === 0) {
    throw new InvalidPackError("HPK2 solid block itemCount must be >= 1");
  }
  if (count > r.remaining) {
    throw new InvalidPackError(
      `HPK2 solid block itemCount (${count}) exceeds buffer capacity (${r.remaining} bytes)`,
    );
  }

  const lengths = new Array<number>(count);
  let totalPayload = 0;
  for (let i = 0; i < count; i += 1) {
    const len = r.varint();
    totalPayload += len;
    if (totalPayload > r.remaining) {
      throw new InvalidPackError(
        `HPK2 solid block payload length (${totalPayload}) exceeds remaining buffer (${r.remaining} bytes)`,
      );
    }
    lengths[i] = len;
  }

  if (totalPayload !== r.remaining) {
    throw new InvalidPackError(
      `HPK2 solid block size mismatch (expected ${totalPayload} payload bytes, remaining ${r.remaining})`,
    );
  }

  const items = new Array<Uint8Array>(count);
  for (let i = 0; i < count; i += 1) {
    items[i] = r.slice(lengths[i]!);
  }
  return items;
}
