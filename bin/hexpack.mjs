#!/usr/bin/env node
import { resolve } from "node:path";
import { HexPackReader } from "../dist/esm/index.js";
import { fileSource } from "../dist/esm/node.js";

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(2)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function printUsage() {
  console.log(
    [
      "Usage:",
      "  hexpack inspect <file.hpk> [--json]",
      "  hexpack verify  <file.hpk> [--deep] [--json]",
      "  hexpack --help",
    ].join("\n"),
  );
}

async function openFileReader(filePath) {
  const source = fileSource(resolve(filePath));
  const reader = HexPackReader.fromSource(source);
  return { source, reader };
}

async function cmdInspect(filePath, asJson) {
  const { source, reader } = await openFileReader(filePath);
  try {
    const header = await reader.getHeader();
    let metadata = null;
    let rawMetaBytes = null;
    if (header.metadataLength > 0) {
      rawMetaBytes = await reader.getRawMetadata();
      try {
        metadata = rawMetaBytes ? JSON.parse(new TextDecoder().decode(rawMetaBytes)) : null;
      } catch {
        metadata = { binaryBytes: rawMetaBytes?.byteLength ?? 0 };
      }
    }
    const dedupPct =
      header.entryCount > 0
        ? ((1 - header.uniquePayloadCount / header.entryCount) * 100).toFixed(1)
        : "0.0";

    if (asJson) {
      console.log(JSON.stringify({ header, metadata }, null, 2));
      return;
    }

    const modeLabel = header.mode === 0 ? "0 (WHOLE — 1 GET)" : "1 (INDEXED — ranged)";
    const flagsList = [];
    if (header.clustered) flagsList.push("CLUSTERED");
    if (header.deduplicated) flagsList.push("DEDUPLICATED");
    if (header.hasLeafDirs) flagsList.push("HAS_LEAF_DIRS");

    console.log(`Archive:      ${filePath}`);
    console.log(`Format:       ${header.magic} v${header.version}`);
    console.log(`Mode:         ${modeLabel}`);
    console.log(`Flags:        ${flagsList.length > 0 ? flagsList.join(" | ") : "none"}`);
    console.log(`Key kind:     ${header.keyKindName} (${header.keyKind})`);
    console.log(`Entries:      ${header.entryCount.toLocaleString()} logical / ${header.uniquePayloadCount.toLocaleString()} unique (${dedupPct}% dedup)`);
    console.log(`Compression:  internal=${header.internalCompression}, payload=${header.payloadCompression}`);
    console.log(`Total size:   ${formatBytes(header.totalArchiveBytes)} (${header.totalArchiveBytes} B)`);
    console.log(`Sections:`);
    console.log(`  header      0 .. 96 (96 B, crc32=0x${header.headerCrc32.toString(16).padStart(8, "0")})`);
    if (header.metadataLength > 0) {
      console.log(
        `  metadata    ${header.metadataOffset} .. ${header.metadataOffset + header.metadataLength} (${formatBytes(header.metadataLength)}, crc32=0x${header.metadataCrc32.toString(16).padStart(8, "0")})`,
      );
    }
    console.log(
      `  ${header.mode === 0 ? "wholeBody" : "rootDir  "}   ${header.rootDirOffset} .. ${header.rootDirOffset + header.rootDirLength} (${formatBytes(header.rootDirLength)}, crc32=0x${header.rootDirCrc32.toString(16).padStart(8, "0")})`,
    );
    if (header.leafDirsLength > 0) {
      console.log(
        `  leafDirs    ${header.leafDirsOffset} .. ${header.leafDirsOffset + header.leafDirsLength} (${formatBytes(header.leafDirsLength)})`,
      );
    }
    if (header.dataLength > 0) {
      console.log(
        `  data        ${header.dataOffset} .. ${header.dataOffset + header.dataLength} (${formatBytes(header.dataLength)})`,
      );
    }
    if (metadata !== null) {
      console.log(`Metadata:     ${JSON.stringify(metadata)}`);
    }
  } finally {
    await source.close();
  }
}

async function cmdVerify(filePath, deep, asJson) {
  const { source, reader } = await openFileReader(filePath);
  try {
    const report = await reader.verify({ deep });
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      const verdict = report.valid ? "PASS" : "FAIL";
      console.log(
        `[${verdict}] ${filePath} (mode=${report.header.mode}, entries=${report.verifiedEntries}/${report.header.entryCount}, root=${report.rootEntryCount}, leaves=${report.leafDirectoryCount}, deep=${deep})`,
      );
      for (const issue of report.issues) {
        console.error(`  - ${issue}`);
      }
    }
    if (!report.valid) {
      process.exitCode = 1;
    }
  } finally {
    await source.close();
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    printUsage();
    return;
  }

  const command = args[0];
  const filePath = args.find((a, idx) => idx > 0 && !a.startsWith("-"));
  const asJson = args.includes("--json");
  const deep = args.includes("--deep");

  if (!filePath) {
    console.error("Error: missing <file.hpk> path.");
    printUsage();
    process.exitCode = 2;
    return;
  }

  try {
    if (command === "inspect") {
      await cmdInspect(filePath, asJson);
    } else if (command === "verify") {
      await cmdVerify(filePath, deep, asJson);
    } else {
      console.error(`Error: unknown command "${command}".`);
      printUsage();
      process.exitCode = 2;
    }
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  }
}

await main();
