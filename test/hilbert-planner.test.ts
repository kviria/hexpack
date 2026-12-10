import { describe, expect, it } from "vitest";
import {
  hilbertToXY,
  latLngToHilbert,
  latLngToMorton,
  planRanges,
  xyToHilbert,
  xyToMorton,
} from "../src/index.js";

describe("2D Hilbert & Morton curves", () => {
  it("is an exact bijection with Manhattan step-1 adjacency for orders 1..6", () => {
    for (let order = 1; order <= 6; order += 1) {
      const n = 1 << order;
      const total = n * n;
      const seen = new Uint8Array(total);

      let prevX = -1;
      let prevY = -1;
      for (let d = 0; d < total; d += 1) {
        const [x, y] = hilbertToXY(order, d);
        expect(xyToHilbert(order, x, y)).toBe(d);
        seen[y * n + x] = 1;
        if (d > 0) {
          const manhattan = Math.abs(x - prevX) + Math.abs(y - prevY);
          expect(manhattan).toBe(1);
        }
        prevX = x;
        prevY = y;
      }

      for (let i = 0; i < total; i += 1) {
        expect(seen[i]).toBe(1);
      }
    }
  });

  it("handles order 20 (> 2^32 Hilbert indices) without 32-bit overflow", () => {
    const order = 20;
    const samples: Array<[number, number]> = [
      [0, 0],
      [1, 0],
      [1048575, 1048575],
      [1048575, 0],
      [0, 1048575],
      [524288, 524287],
      [712345, 319876],
    ];
    for (const [x, y] of samples) {
      const d = xyToHilbert(order, x, y);
      expect(Number.isSafeInteger(d)).toBe(true);
      expect(hilbertToXY(order, d)).toEqual([x, y]);
    }
    const maxCorner = xyToHilbert(order, 1048575, 0);
    expect(maxCorner).toBeGreaterThan(0xffffffff);
  });

  it("quantizes WGS 84 coordinates consistently for Hilbert and Morton", () => {
    const hSf = latLngToHilbert(37.7749, -122.4194, 16);
    const mSf = latLngToMorton(37.7749, -122.4194, 16);
    expect(Number.isSafeInteger(hSf)).toBe(true);
    expect(Number.isSafeInteger(mSf)).toBe(true);
    expect(xyToMorton(4, 3, 2)).toBe(13);
  });
});

describe("planRanges multi-span coalescer", () => {
  it("deduplicates, collapses overlaps, and merges gaps <= maxGapBytes", () => {
    const planned = planRanges(
      [
        { offset: 500, length: 100 },
        { offset: 100, length: 50 },
        { offset: 100, length: 50 }, // duplicate
        { offset: 140, length: 30 }, // overlaps [100, 150) -> [100, 170)
        { offset: 200, length: 50 }, // gap 30 <= 64 -> merges to [100, 250)
        { offset: 1000, length: 100 }, // gap 400 from 600
      ],
      { maxGapBytes: 64, maxRequests: 4 },
    );

    expect(planned).toEqual([
      { offset: 100, length: 150 },
      { offset: 500, length: 100 },
      { offset: 1000, length: 100 },
    ]);
  });

  it("greedily merges smallest gaps first when exceeding maxRequests", () => {
    const planned = planRanges(
      [
        { offset: 0, length: 10 },
        { offset: 1000, length: 10 }, // gap 990
        { offset: 1100, length: 10 }, // gap 90  (smallest!)
        { offset: 3000, length: 10 }, // gap 1890
      ],
      { maxGapBytes: 0, maxRequests: 3 },
    );

    expect(planned).toEqual([
      { offset: 0, length: 10 },
      { offset: 1000, length: 110 },
      { offset: 3000, length: 10 },
    ]);
  });

  it("respects maxSpanBytes ceiling even when spans exceed maxRequests", () => {
    const planned = planRanges(
      [
        { offset: 0, length: 100 },
        { offset: 500, length: 100 },
        { offset: 1000, length: 100 },
      ],
      { maxGapBytes: 1000, maxRequests: 1, maxSpanBytes: 700 },
    );

    expect(planned).toEqual([
      { offset: 0, length: 600 },
      { offset: 1000, length: 100 },
    ]);
  });
});
