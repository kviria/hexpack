import { HexPackError } from "./errors.js";
import { DEFAULT_HILBERT_ORDER } from "./types.js";

const MIN_ORDER = 1;
const MAX_ORDER = 20;

function validateOrder(order: number): number {
  if (!Number.isInteger(order) || order < MIN_ORDER || order > MAX_ORDER) {
    throw new HexPackError(
      "INVALID_ARGUMENT",
      `Hilbert/Morton order must be an integer in [${MIN_ORDER}, ${MAX_ORDER}], got ${order}`,
    );
  }
  return order;
}

/**
 * Map integer grid coordinates `(x, y)` in `[0, 2^order - 1]^2` to their exact 2D Hilbert curve distance.
 * Uses safe IEEE-754 integer arithmetic for `d` so orders up to 20 (`2^40`) never suffer 32-bit wraparound.
 */
export function xyToHilbert(order: number, x: number, y: number): number {
  const n = 1 << validateOrder(order);
  if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x >= n || y >= n) {
    throw new HexPackError(
      "INVALID_ARGUMENT",
      `Grid coordinates (${x}, ${y}) out of range [0, ${n - 1}]`,
    );
  }

  let cx = x;
  let cy = y;
  let d = 0;

  for (let s = n >>> 1; s > 0; s >>>= 1) {
    const rx = (cx & s) !== 0 ? 1 : 0;
    const ry = (cy & s) !== 0 ? 1 : 0;
    d += s * s * ((3 * rx) ^ ry);
    if (ry === 0) {
      if (rx === 1) {
        cx = n - 1 - cx;
        cy = n - 1 - cy;
      }
      const tmp = cx;
      cx = cy;
      cy = tmp;
    }
  }
  return d;
}

/** Inverse of `xyToHilbert`: map a 2D Hilbert distance `d` back to integer grid coordinates `[x, y]`. */
export function hilbertToXY(order: number, d: number): readonly [x: number, y: number] {
  const n = 1 << validateOrder(order);
  const maxD = n * n;
  if (!Number.isSafeInteger(d) || d < 0 || d >= maxD) {
    throw new HexPackError(
      "INVALID_ARGUMENT",
      `Hilbert distance ${d} out of range [0, ${maxD - 1}]`,
    );
  }

  let t = d;
  let x = 0;
  let y = 0;

  for (let s = 1; s < n; s <<= 1) {
    const rx = Math.floor(t / 2) % 2;
    const ry = (t % 2) ^ rx;
    if (ry === 0) {
      if (rx === 1) {
        x = s - 1 - x;
        y = s - 1 - y;
      }
      const tmp = x;
      x = y;
      y = tmp;
    }
    x += s * rx;
    y += s * ry;
    t = Math.floor(t / 4);
  }
  return [x, y];
}

/** Quantize WGS 84 `(lat, lng)` onto an equirectangular `[0, 2^order - 1]^2` grid. */
export function latLngToGrid(
  lat: number,
  lng: number,
  order = DEFAULT_HILBERT_ORDER,
): readonly [x: number, y: number] {
  if (!Number.isFinite(lat) || !Number.isFinite(lng)) {
    throw new HexPackError("INVALID_ARGUMENT", `Coordinates must be finite numbers, got (${lat}, ${lng})`);
  }
  const n = 1 << validateOrder(order);
  const maxCoord = n - 1;
  const clampedLng = Math.max(-180, Math.min(180, lng));
  const clampedLat = Math.max(-90, Math.min(90, lat));
  const x = Math.min(maxCoord, Math.max(0, Math.floor(((clampedLng + 180) / 360) * n)));
  const y = Math.min(maxCoord, Math.max(0, Math.floor(((clampedLat + 90) / 180) * n)));
  return [x, y];
}

/** Map WGS 84 `(lat, lng)` directly to a 2D Hilbert curve index. */
export function latLngToHilbert(lat: number, lng: number, order = DEFAULT_HILBERT_ORDER): number {
  const [x, y] = latLngToGrid(lat, lng, order);
  return xyToHilbert(order, x, y);
}

/** Map integer grid coordinates `(x, y)` to a 2D Morton (Z-order) index (useful for locality benchmarks). */
export function xyToMorton(order: number, x: number, y: number): number {
  const validOrder = validateOrder(order);
  const n = 1 << validOrder;
  if (!Number.isInteger(x) || !Number.isInteger(y) || x < 0 || y < 0 || x >= n || y >= n) {
    throw new HexPackError(
      "INVALID_ARGUMENT",
      `Grid coordinates (${x}, ${y}) out of range [0, ${n - 1}]`,
    );
  }
  let code = 0;
  let bitWeight = 1;
  for (let i = 0; i < validOrder; i += 1) {
    if (((x >>> i) & 1) !== 0) code += bitWeight;
    bitWeight *= 2;
    if (((y >>> i) & 1) !== 0) code += bitWeight;
    bitWeight *= 2;
  }
  return code;
}

/** Map WGS 84 `(lat, lng)` to a 2D Morton (Z-order) index. */
export function latLngToMorton(lat: number, lng: number, order = DEFAULT_HILBERT_ORDER): number {
  const [x, y] = latLngToGrid(lat, lng, order);
  return xyToMorton(order, x, y);
}
