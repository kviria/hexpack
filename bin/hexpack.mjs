#!/usr/bin/env node
import { resolve } from "node:path";
import { formatKeyHex, HexPackReader, HexPackV2Reader } from "../dist/esm/index.js";
import { fileSource } from "../dist/esm/node.js";

const DIFF_SAMPLE_LIMIT = 10;
const DIFF_CONTENT_BATCH = 256;

function formatBytes(n) {
  const abs = Math.abs(n);
  const sign = n < 0 ? "-" : "";
  if (abs < 1024) return `${sign}${abs} B`;
  if (abs < 1024 * 1024) return `${sign}${(abs / 1024).toFixed(2)} KiB`;
  if (abs < 1024 * 1024 * 1024) return `${sign}${(abs / (1024 * 1024)).toFixed(2)} MiB`;
  return `${sign}${(abs / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function bytesEqual(a, b) {
  if (a === b) return true;
  if (!a || !b || a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function printUsage() {
  console.log(
    [
      "Usage:",
      "  hexpack inspect <file.hpk> [--json]",
      "  hexpack verify  <file.hpk> [--deep] [--json]",
      "  hexpack diff    <a.hpk> <b.hpk> [--content] [--json]",
      "  hexpack --help",
    ].join("\n"),
  );
}

async function openFileReader(filePath) {
  const source = fileSource(resolve(filePath));
  const reader = HexPackReader.fromSource(source);
  return { source, reader };
}

async function openFileReaderV2(filePath) {
  const source = fileSource(resolve(filePath));
  const reader = new HexPackV2Reader(source);
  return { source, reader };
}

async function cmdInspect(filePath, asJson) {
  const { source, reader } = await openFileReaderV2(filePath);
  try {
    const header = await reader.getHeader();
    let metadata = null;
    let rawMetaBytes = null;
    if (header.metadataLength > 0) {
      rawMetaBytes = await reader.getMetadataBytes();
      try {
        metadata = rawMetaBytes ? JSON.parse(new TextDecoder().decode(rawMetaBytes)) : null;
      } catch {
        metadata = { binaryBytes: rawMetaBytes?.byteLength ?? 0 };
      }
    }
    const liveEntries = header.entryCount - header.tombstoneCount;
    const dedupPct =
      liveEntries > 0
        ? ((1 - header.uniquePayloadCount / liveEntries) * 100).toFixed(1)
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
    if (header.hasFilter) flagsList.push("HAS_FILTER");
    if (header.hasTombstones) flagsList.push("HAS_TOMBSTONES");

    console.log(`Archive:      ${filePath}`);
    console.log(`Format:       ${header.magic} v${header.version}`);
    console.log(`Mode:         ${modeLabel}`);
    console.log(`Flags:        ${flagsList.length > 0 ? flagsList.join(" | ") : "none"}`);
    console.log(`Key mode:     ${header.keyMode} / kind=${header.keyKindName} (${header.keyKind})`);
    console.log(
      `Entries:      ${header.entryCount.toLocaleString()} logical / ${header.uniquePayloadCount.toLocaleString()} unique (${dedupPct}% dedup${header.tombstoneCount > 0 ? `, ${header.tombstoneCount.toLocaleString()} tombstones` : ""})`,
    );
    console.log(`Compression:  internal=${header.internalCompression}, payload=${header.payloadCompression}`);
    console.log(`Total size:   ${formatBytes(header.totalArchiveBytes)} (${header.totalArchiveBytes} B)`);
    console.log(`Dir prefetch: >= ${formatBytes(header.directoryEndOffset)} (${header.directoryEndOffset} B for 1-GET dir)`);
    console.log(`Sections:`);
    console.log(
      `  header      0 .. ${header.headerBytes} (${header.headerBytes} B, crc32=0x${header.headerCrc32.toString(16).padStart(8, "0")})`,
    );
    if (header.metadataLength > 0) {
      console.log(
        `  metadata    ${header.metadataOffset} .. ${header.metadataOffset + header.metadataLength} (${formatBytes(header.metadataLength)}, crc32=0x${header.metadataCrc32.toString(16).padStart(8, "0")})`,
      );
    }
    if (header.filterLength > 0) {
      console.log(
        `  filter      ${header.filterOffset} .. ${header.filterOffset + header.filterLength} (${formatBytes(header.filterLength)}, crc32=0x${header.filterCrc32.toString(16).padStart(8, "0")})`,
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
  const { source, reader } = await openFileReaderV2(filePath);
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

async function cmdDiff(fileA, fileB, checkContent, asJson) {
  const openA = await openFileReader(fileA);
  const openB = await openFileReader(fileB);
  try {
    const [headerA, headerB] = await Promise.all([
      openA.reader.getHeader(),
      openB.reader.getHeader(),
    ]);

    const iterA = openA.reader.keys();
    const iterB = openB.reader.keys();
    let nextA = await iterA.next();
    let nextB = await iterB.next();

    let added = 0;
    let removed = 0;
    let common = 0;
    let modified = 0;
    let unchanged = 0;
    const sampleAdded = [];
    const sampleRemoved = [];
    const sampleModified = [];
    let commonBatch = [];

    const flushContentBatch = async () => {
      if (commonBatch.length === 0) return;
      const [resA, resB] = await Promise.all([
        openA.reader.getMany(commonBatch),
        openB.reader.getMany(commonBatch),
      ]);
      for (const k of commonBatch) {
        const valA = resA.values.get(k) ?? null;
        const valB = resB.values.get(k) ?? null;
        if (bytesEqual(valA, valB)) {
          unchanged += 1;
        } else {
          modified += 1;
          if (sampleModified.length < DIFF_SAMPLE_LIMIT) {
            sampleModified.push(formatKeyHex(k));
          }
        }
      }
      commonBatch = [];
    };

    while (!nextA.done || !nextB.done) {
      if (nextA.done) {
        added += 1;
        if (sampleAdded.length < DIFF_SAMPLE_LIMIT) sampleAdded.push(formatKeyHex(nextB.value));
        nextB = await iterB.next();
      } else if (nextB.done) {
        removed += 1;
        if (sampleRemoved.length < DIFF_SAMPLE_LIMIT) sampleRemoved.push(formatKeyHex(nextA.value));
        nextA = await iterA.next();
      } else if (nextA.value < nextB.value) {
        removed += 1;
        if (sampleRemoved.length < DIFF_SAMPLE_LIMIT) sampleRemoved.push(formatKeyHex(nextA.value));
        nextA = await iterA.next();
      } else if (nextB.value < nextA.value) {
        added += 1;
        if (sampleAdded.length < DIFF_SAMPLE_LIMIT) sampleAdded.push(formatKeyHex(nextB.value));
        nextB = await iterB.next();
      } else {
        common += 1;
        if (checkContent) {
          commonBatch.push(nextA.value);
          if (commonBatch.length >= DIFF_CONTENT_BATCH) {
            await flushContentBatch();
          }
        }
        nextA = await iterA.next();
        nextB = await iterB.next();
      }
    }

    if (checkContent) {
      await flushContentBatch();
    }

    const sizeDeltaBytes = headerB.totalArchiveBytes - headerA.totalArchiveBytes;
    const entryDelta = headerB.entryCount - headerA.entryCount;
    const identical = added === 0 && removed === 0 && (!checkContent || modified === 0);

    const report = {
      identical,
      contentChecked: checkContent,
      fileA,
      fileB,
      header: {
        modeA: headerA.mode,
        modeB: headerB.mode,
        entriesA: headerA.entryCount,
        entriesB: headerB.entryCount,
        entryDelta,
        uniqueA: headerA.uniquePayloadCount,
        uniqueB: headerB.uniquePayloadCount,
        bytesA: headerA.totalArchiveBytes,
        bytesB: headerB.totalArchiveBytes,
        sizeDeltaBytes,
        payloadCompressionA: headerA.payloadCompression,
        payloadCompressionB: headerB.payloadCompression,
      },
      keys: {
        added,
        removed,
        common,
        ...(checkContent ? { modified, unchanged } : {}),
        sampleAdded,
        sampleRemoved,
        ...(checkContent ? { sampleModified } : {}),
      },
    };

    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
      return;
    }

    const deltaSign = sizeDeltaBytes > 0 ? "+" : "";
    const entrySign = entryDelta > 0 ? "+" : "";
    console.log(`Archive A:    ${fileA} (mode=${headerA.mode}, ${headerA.entryCount.toLocaleString()} entries, ${formatBytes(headerA.totalArchiveBytes)})`);
    console.log(`Archive B:    ${fileB} (mode=${headerB.mode}, ${headerB.entryCount.toLocaleString()} entries, ${formatBytes(headerB.totalArchiveBytes)})`);
    console.log(`Delta:        entries ${entrySign}${entryDelta.toLocaleString()}, size ${deltaSign}${formatBytes(sizeDeltaBytes)} (${deltaSign}${sizeDeltaBytes} B)`);
    console.log(`Keys:         +${added.toLocaleString()} added, -${removed.toLocaleString()} removed, ${common.toLocaleString()} common`);
    if (checkContent) {
      console.log(`Payloads:     ${modified.toLocaleString()} modified, ${unchanged.toLocaleString()} unchanged`);
    }
    console.log(`Verdict:      ${identical ? "IDENTICAL" : "DIFFERENT"} (${checkContent ? "keys + payloads" : "keys only"})`);
    if (sampleAdded.length > 0) {
      console.log(`Added sample:    ${sampleAdded.join(", ")}`);
    }
    if (sampleRemoved.length > 0) {
      console.log(`Removed sample:  ${sampleRemoved.join(", ")}`);
    }
    if (checkContent && sampleModified.length > 0) {
      console.log(`Modified sample: ${sampleModified.join(", ")}`);
    }
  } finally {
    await Promise.all([openA.source.close(), openB.source.close()]);
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    printUsage();
    return;
  }

  const command = args[0];
  const positional = args.filter((a, idx) => idx > 0 && !a.startsWith("-"));
  const asJson = args.includes("--json");
  const deep = args.includes("--deep");
  const checkContent = args.includes("--content");

  try {
    if (command === "inspect") {
      if (!positional[0]) {
        console.error("Error: missing <file.hpk> path.");
        printUsage();
        process.exitCode = 2;
        return;
      }
      await cmdInspect(positional[0], asJson);
    } else if (command === "verify") {
      if (!positional[0]) {
        console.error("Error: missing <file.hpk> path.");
        printUsage();
        process.exitCode = 2;
        return;
      }
      await cmdVerify(positional[0], deep, asJson);
    } else if (command === "diff") {
      if (!positional[0] || !positional[1]) {
        console.error("Error: diff requires two archive paths: hexpack diff <a.hpk> <b.hpk>.");
        printUsage();
        process.exitCode = 2;
        return;
      }
      await cmdDiff(positional[0], positional[1], checkContent, asJson);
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
