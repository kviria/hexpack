export type HexPackErrorCode =
  | "INVALID_PACK"
  | "STALE_PACK"
  | "DECOMPRESSION_LIMIT"
  | "UNSUPPORTED_COMPRESSION"
  | "NETWORK_ERROR"
  | "INVALID_ARGUMENT";

export class HexPackError extends Error {
  readonly code: HexPackErrorCode;

  constructor(code: HexPackErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "HexPackError";
    this.code = code;
  }
}

export class InvalidPackError extends HexPackError {
  constructor(message: string, options?: ErrorOptions) {
    super("INVALID_PACK", message, options);
    this.name = "InvalidPackError";
  }
}

export class StalePackError extends HexPackError {
  readonly expectedEtag: string | undefined;
  readonly actualEtag: string | undefined;

  constructor(message: string, expectedEtag?: string, actualEtag?: string) {
    super("STALE_PACK", message);
    this.name = "StalePackError";
    this.expectedEtag = expectedEtag;
    this.actualEtag = actualEtag;
  }
}

export class DecompressionLimitError extends HexPackError {
  readonly limitBytes: number;

  constructor(limitBytes: number) {
    super(
      "DECOMPRESSION_LIMIT",
      `Decompressed payload exceeded safety limit of ${limitBytes} bytes`,
    );
    this.name = "DecompressionLimitError";
    this.limitBytes = limitBytes;
  }
}

export class UnsupportedCompressionError extends HexPackError {
  readonly compressionId: number;

  constructor(compressionId: number, detail?: string) {
    super(
      "UNSUPPORTED_COMPRESSION",
      detail ?? `Unsupported compression codec id: ${compressionId}`,
    );
    this.name = "UnsupportedCompressionError";
    this.compressionId = compressionId;
  }
}

export class NetworkError extends HexPackError {
  readonly status: number | undefined;

  constructor(message: string, status?: number, options?: ErrorOptions) {
    super("NETWORK_ERROR", message, options);
    this.name = "NetworkError";
    this.status = status;
  }
}
