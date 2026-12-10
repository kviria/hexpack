import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { encodePack } from "../src/index.js";

const CLI_PATH = resolve("bin/hexpack.mjs");
const enc = new TextEncoder();

describe("CLI: hexpack inspect & verify", () => {
  it("inspects and deep-verifies Mode 0 and 2-level Mode 1 archives and rejects corruption", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hexpack-cli-"));
    try {
      const m0Path = join(dir, "small.hpk");
      const m1Path = join(dir, "large.hpk");
      const badPath = join(dir, "corrupt.hpk");

      const m0 = await encodePack(
        [
          { key: "8928308280fffff", value: enc.encode("sf") },
          { key: "8928308280bffff", value: enc.encode("sf") },
        ],
        { keyKind: "h3", metadata: { tag: "cli-test" } },
      );
      writeFileSync(m0Path, m0);

      const m1 = await encodePack(
        Array.from({ length: 300 }, (_, i) => ({
          key: 0x892830000000000n + BigInt(i * 19),
          value: enc.encode(`val-${i}-${"z".repeat(40)}`),
          coord: [37.7 + (i % 20) * 0.002, -122.4 + Math.floor(i / 20) * 0.002],
        })),
        { wholePackMaxBytes: 0, rootDirBudgetBytes: 256, leafTargetEntries: 64 },
      );
      writeFileSync(m1Path, m1);

      const bad = m0.slice();
      bad[20] = bad[20]! ^ 0xff;
      writeFileSync(badPath, bad);

      // inspect text & JSON
      const inspectOut = execFileSync(process.execPath, [CLI_PATH, "inspect", m0Path], {
        encoding: "utf8",
      });
      expect(inspectOut).toContain("HPK1 v1");
      expect(inspectOut).toContain("50.0% dedup");
      expect(inspectOut).toContain('"tag":"cli-test"');

      const inspectJson = JSON.parse(
        execFileSync(process.execPath, [CLI_PATH, "inspect", m1Path, "--json"], {
          encoding: "utf8",
        }),
      );
      expect(inspectJson.header.mode).toBe(1);
      expect(inspectJson.header.hasLeafDirs).toBe(true);

      // verify --deep PASS
      const verifyOut = execFileSync(
        process.execPath,
        [CLI_PATH, "verify", m1Path, "--deep"],
        { encoding: "utf8" },
      );
      expect(verifyOut).toContain("[PASS]");
      expect(verifyOut).toContain("entries=300/300");

      // verify corrupt FAIL (exit code 1)
      let exitCode = 0;
      try {
        execFileSync(process.execPath, [CLI_PATH, "verify", badPath], { encoding: "utf8", stdio: "pipe" });
      } catch (err) {
        exitCode = (err as { status?: number }).status ?? 1;
      }
      expect(exitCode).toBe(1);

      // diff: identical archive
      const diffSame = JSON.parse(
        execFileSync(process.execPath, [CLI_PATH, "diff", m0Path, m0Path, "--content", "--json"], {
          encoding: "utf8",
        }),
      );
      expect(diffSame.identical).toBe(true);
      expect(diffSame.keys.added).toBe(0);
      expect(diffSame.keys.removed).toBe(0);
      expect(diffSame.keys.common).toBe(2);
      expect(diffSame.keys.modified).toBe(0);
      expect(diffSame.keys.unchanged).toBe(2);

      // diff: modified payload + added/removed keys across two archives
      const m0NextPath = join(dir, "small-next.hpk");
      const m0Next = await encodePack(
        [
          { key: "8928308280fffff", value: enc.encode("sf-updated") }, // modified payload
          { key: "89283082807ffff", value: enc.encode("oakland") }, // added key
          // 8928308280bffff removed
        ],
        { keyKind: "h3" },
      );
      writeFileSync(m0NextPath, m0Next);

      const diffText = execFileSync(
        process.execPath,
        [CLI_PATH, "diff", m0Path, m0NextPath, "--content"],
        { encoding: "utf8" },
      );
      expect(diffText).toContain("+1 added, -1 removed, 1 common");
      expect(diffText).toContain("1 modified, 0 unchanged");
      expect(diffText).toContain("Verdict:      DIFFERENT");

      const diffJson = JSON.parse(
        execFileSync(
          process.execPath,
          [CLI_PATH, "diff", m0Path, m0NextPath, "--content", "--json"],
          { encoding: "utf8" },
        ),
      );
      expect(diffJson.identical).toBe(false);
      expect(diffJson.keys.added).toBe(1);
      expect(diffJson.keys.removed).toBe(1);
      expect(diffJson.keys.common).toBe(1);
      expect(diffJson.keys.modified).toBe(1);
      expect(diffJson.keys.unchanged).toBe(0);
      expect(diffJson.keys.sampleAdded).toEqual(["89283082807ffff"]);
      expect(diffJson.keys.sampleRemoved).toEqual(["8928308280bffff"]);
      expect(diffJson.keys.sampleModified).toEqual(["8928308280fffff"]);

      // diff: missing second path -> exit code 2
      let usageExit = 0;
      try {
        execFileSync(process.execPath, [CLI_PATH, "diff", m0Path], { encoding: "utf8", stdio: "pipe" });
      } catch (err) {
        usageExit = (err as { status?: number }).status ?? 1;
      }
      expect(usageExit).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
