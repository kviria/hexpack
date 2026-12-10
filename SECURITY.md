# Security Policy

## Supported Versions

Security fixes are released for the latest minor version of `@kviria/hexpack`.

## Threat Model & Built-In Defenses

Because `@kviria/hexpack` parses untrusted binary archives and remote HTTP byte ranges, the decoder enforces:

- **CRC32 header, metadata, and root-directory integrity verification** before trusting offsets.
- **Strict bounds & monotonicity checks** on all offsets, lengths, varints, and directory keys (preventing integer overflow, out-of-bounds slices, and directory pointer cycles).
- **Streaming decompression bomb protection** (`maxDecompressedBytes` cancels `DecompressionStream` immediately without buffering unbounded output).
- **ETag consistency checks** (`StalePackError`) against mid-read remote archive replacement.
- **Zero runtime dependencies**, minimizing supply-chain attack surface.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately via GitHub Security Advisories for `Kviria/hexpack` rather than opening a public issue. Include a minimal reproduction input (such as a malformed `.hpk` buffer or HTTP sequence) and expected vs. observed behavior.
