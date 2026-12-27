import { HexPackError } from "./errors.js";
import type { RangePlanOptions, RangeSpan } from "./types.js";

const DEFAULT_MAX_GAP_BYTES = 16 * 1024;
const DEFAULT_MAX_REQUESTS = 4;
const DEFAULT_MAX_SPAN_BYTES = 2 * 1024 * 1024;

interface MutableSpan {
  offset: number;
  end: number;
}

/**
 * Coalesce a set of requested byte spans into a bounded list of non-overlapping,
 * physically ascending HTTP Range requests.
 *
 * 1. Deduplicates identical and overlapping/adjacent spans.
 * 2. Merges neighboring spans whose gap is `<= maxGapBytes` within `maxSpanBytes`.
 * 3. If the remaining span count still exceeds `maxRequests`, greedily merges the
 *    smallest remaining gap first while respecting `maxSpanBytes`.
 */
export function planRanges(
  spans: readonly RangeSpan[],
  options?: RangePlanOptions,
): RangeSpan[] {
  const maxGapBytes = options?.maxGapBytes ?? DEFAULT_MAX_GAP_BYTES;
  const maxRequests = options?.maxRequests ?? DEFAULT_MAX_REQUESTS;
  const maxSpanBytes = options?.maxSpanBytes ?? DEFAULT_MAX_SPAN_BYTES;

  if (!Number.isSafeInteger(maxGapBytes) || maxGapBytes < 0) {
    throw new HexPackError("INVALID_ARGUMENT", `maxGapBytes must be >= 0, got ${maxGapBytes}`);
  }
  if (!Number.isInteger(maxRequests) || maxRequests < 1) {
    throw new HexPackError("INVALID_ARGUMENT", `maxRequests must be >= 1, got ${maxRequests}`);
  }
  if (!Number.isSafeInteger(maxSpanBytes) || maxSpanBytes < 1) {
    throw new HexPackError("INVALID_ARGUMENT", `maxSpanBytes must be >= 1, got ${maxSpanBytes}`);
  }

  if (spans.length === 0) return [];

  const sorted: MutableSpan[] = [];
  for (const s of spans) {
    if (s.length <= 0) continue;
    if (!Number.isSafeInteger(s.offset) || s.offset < 0 || !Number.isSafeInteger(s.length)) {
      throw new HexPackError("INVALID_ARGUMENT", `Invalid range span [${s.offset}, +${s.length})`);
    }
    sorted.push({ offset: s.offset, end: s.offset + s.length });
  }
  if (sorted.length === 0) return [];

  sorted.sort((a, b) => a.offset - b.offset || b.end - a.end);

  // Pass 1: collapse identical and overlapping spans, and merge touching spans (0 gap)
  // only while combined length stays within maxSpanBytes (prevents unbounded reads in verify/batch).
  const collapsed: MutableSpan[] = [sorted[0]!];
  for (let i = 1; i < sorted.length; i += 1) {
    const cur = sorted[i]!;
    const prev = collapsed[collapsed.length - 1]!;
    if (cur.offset < prev.end) {
      if (cur.end > prev.end) prev.end = cur.end;
    } else if (cur.offset === prev.end && cur.end - prev.offset <= maxSpanBytes) {
      prev.end = cur.end;
    } else {
      collapsed.push(cur);
    }
  }

  // Pass 2: merge gaps <= maxGapBytes if combined span stays within maxSpanBytes.
  const merged: MutableSpan[] = [collapsed[0]!];
  for (let i = 1; i < collapsed.length; i += 1) {
    const cur = collapsed[i]!;
    const prev = merged[merged.length - 1]!;
    const gap = cur.offset - prev.end;
    const combinedLen = cur.end - prev.offset;
    if (gap <= maxGapBytes && combinedLen <= maxSpanBytes) {
      prev.end = cur.end;
    } else {
      merged.push(cur);
    }
  }

  // Pass 3: if still above maxRequests, merge smallest gaps first while respecting maxSpanBytes.
  while (merged.length > maxRequests) {
    let bestIdx = -1;
    let bestGap = Infinity;
    for (let i = 0; i < merged.length - 1; i += 1) {
      const left = merged[i]!;
      const right = merged[i + 1]!;
      const combinedLen = right.end - left.offset;
      if (combinedLen > maxSpanBytes) continue;
      const gap = right.offset - left.end;
      if (gap < bestGap) {
        bestGap = gap;
        bestIdx = i;
      }
    }
    if (bestIdx < 0) break;
    merged[bestIdx]!.end = merged[bestIdx + 1]!.end;
    merged.splice(bestIdx + 1, 1);
  }

  return merged.map((s) => ({ offset: s.offset, length: s.end - s.offset }));
}
