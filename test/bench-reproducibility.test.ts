import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BENCH_SCRIPT = path.join(ROOT, "bench", "run.mjs");

interface TimingStats {
  n: number;
  mean: number;
  sd: number;
  ci95: number;
  p50: number;
  p95: number;
  p99: number;
}

interface BenchReport {
  schema: string;
  parityPassed: boolean;
  meta: { seed: number; quick: boolean };
  workloads: {
    randomAndNearby: {
      layoutComparison: Array<{
        layout: string;
        totalRequests: number;
        totalFetchedBytes: number;
        totalUsefulBytes: number;
        aggregateReadAmp: number;
        latencyMs: TimingStats | null;
      }>;
      matrix: Array<{
        dataset: string;
        directoryLevels: number;
        archiveBytes: number;
        regimes: Record<
          string,
          {
            requests: number;
            fetchedBytes: number;
            usefulBytes: number;
            latencyMs: TimingStats;
          }
        >;
      }>;
    };
    disjointSubranges: {
      archiveBytes: number;
      cases: Array<{
        case: string;
        rangeReadsPerCall: number;
        fetchedBytesPerCall: number;
        usefulBytesPerCall: number;
        readAmplification: number;
        contentDigest: string;
        latencyMs: TimingStats;
      }>;
    };
    scans: {
      archiveBytes: number;
      clusterScan: { requests: number; fetchedBytes: number; entriesRead: number; latencyMs: TimingStats };
      leafBoundaryScan: { requests: number; fetchedBytes: number; emptyGapCount: number; latencyMs: TimingStats };
      sequentialSweep: { windows: number; entriesRead: number; requests: number; fetchedBytes: number; latencyMs: TimingStats };
      repeatedEvictionPressure: {
        requests: number;
        fetchedBytes: number;
        cacheStats: { hits: number; misses: number; evictions: number };
        latencyMs: TimingStats;
      };
    };
    concurrentReads: {
      sharedReader: { requests: number; fetchedBytes: number; bufferIsolationPassed: boolean; latencyMs: TimingStats };
      independentReaders: {
        coldWaveRequests: number;
        warmWaveRequests: number;
        inFlightReadsSavedBySharedReader: number;
        coldLatencyMs: TimingStats;
        warmLatencyMs: TimingStats;
      };
      cancellation: { abortedRejected: number; liveSucceeded: number; isolationPassed: boolean };
      etagRotationRetry: { staleCallbacks: number; bypassReads: number; gen2ParityPassed: boolean; latencyMs: TimingStats };
    };
    archiveBuilds: {
      mode0Whole: { archiveBytes: number; readBackValid: boolean; buildMs: TimingStats };
      mode1Indexed2Level: { archiveBytes: number; leafDirsLength: number; readBackValid: boolean; buildMs: TimingStats };
      precompressedVsRaw: { rawArchiveBytes: number; precompressedArchiveBytes: number; readBackValid: boolean; precompressedBuildMs: TimingStats };
      diskSpooledWrite: { archiveBytes: number; leftoverTempFiles: number; readBackValid: boolean; buildMs: TimingStats };
    };
  };
}

function runQuickBench(): BenchReport {
  const stdout = execFileSync(process.execPath, [BENCH_SCRIPT, "--quick", "--json"], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
  return JSON.parse(stdout) as BenchReport;
}

function stripTimings(report: BenchReport): Record<string, unknown> {
  const { randomAndNearby, disjointSubranges, scans, concurrentReads, archiveBuilds } = report.workloads;
  return {
    schema: report.schema,
    parityPassed: report.parityPassed,
    seed: report.meta.seed,
    layoutComparison: randomAndNearby.layoutComparison.map((r) => ({
      layout: r.layout,
      totalRequests: r.totalRequests,
      totalFetchedBytes: r.totalFetchedBytes,
      totalUsefulBytes: r.totalUsefulBytes,
      aggregateReadAmp: r.aggregateReadAmp,
    })),
    matrix: randomAndNearby.matrix.map((m) => ({
      dataset: m.dataset,
      directoryLevels: m.directoryLevels,
      archiveBytes: m.archiveBytes,
      regimes: Object.fromEntries(
        Object.entries(m.regimes).map(([name, val]) => [
          name,
          {
            requests: val.requests,
            fetchedBytes: val.fetchedBytes,
            usefulBytes: val.usefulBytes,
          },
        ]),
      ),
    })),
    disjointSubranges: {
      archiveBytes: disjointSubranges.archiveBytes,
      cases: disjointSubranges.cases.map((c) => ({
        case: c.case,
        rangeReadsPerCall: c.rangeReadsPerCall,
        fetchedBytesPerCall: c.fetchedBytesPerCall,
        usefulBytesPerCall: c.usefulBytesPerCall,
        readAmplification: c.readAmplification,
        contentDigest: c.contentDigest,
      })),
    },
    scans: {
      archiveBytes: scans.archiveBytes,
      clusterScan: {
        requests: scans.clusterScan.requests,
        fetchedBytes: scans.clusterScan.fetchedBytes,
        entriesRead: scans.clusterScan.entriesRead,
      },
      leafBoundaryScan: {
        requests: scans.leafBoundaryScan.requests,
        fetchedBytes: scans.leafBoundaryScan.fetchedBytes,
        emptyGapCount: scans.leafBoundaryScan.emptyGapCount,
      },
      sequentialSweep: {
        windows: scans.sequentialSweep.windows,
        entriesRead: scans.sequentialSweep.entriesRead,
        requests: scans.sequentialSweep.requests,
        fetchedBytes: scans.sequentialSweep.fetchedBytes,
      },
      repeatedEvictionPressure: {
        requests: scans.repeatedEvictionPressure.requests,
        fetchedBytes: scans.repeatedEvictionPressure.fetchedBytes,
        cacheStats: scans.repeatedEvictionPressure.cacheStats,
      },
    },
    concurrentReads: {
      sharedReader: {
        requests: concurrentReads.sharedReader.requests,
        fetchedBytes: concurrentReads.sharedReader.fetchedBytes,
        bufferIsolationPassed: concurrentReads.sharedReader.bufferIsolationPassed,
      },
      independentReaders: {
        coldWaveRequests: concurrentReads.independentReaders.coldWaveRequests,
        warmWaveRequests: concurrentReads.independentReaders.warmWaveRequests,
      },
      cancellation: concurrentReads.cancellation,
      etagRotationRetry: {
        staleCallbacks: concurrentReads.etagRotationRetry.staleCallbacks,
        bypassReads: concurrentReads.etagRotationRetry.bypassReads,
        gen2ParityPassed: concurrentReads.etagRotationRetry.gen2ParityPassed,
      },
    },
    archiveBuilds: {
      mode0Bytes: archiveBuilds.mode0Whole.archiveBytes,
      mode1Bytes: archiveBuilds.mode1Indexed2Level.archiveBytes,
      rawBytes: archiveBuilds.precompressedVsRaw.rawArchiveBytes,
      precompressedBytes: archiveBuilds.precompressedVsRaw.precompressedArchiveBytes,
      spooledBytes: archiveBuilds.diskSpooledWrite.archiveBytes,
      leftoverTempFiles: archiveBuilds.diskSpooledWrite.leftoverTempFiles,
    },
  };
}

describe("synthetic benchmark reproducibility & parity", () => {
  it("produces identical read counts, byte totals, and content digests across back-to-back runs", () => {
    const run1 = runQuickBench();
    const run2 = runQuickBench();

    expect(run1.parityPassed).toBe(true);
    expect(run2.parityPassed).toBe(true);
    expect(stripTimings(run1)).toEqual(stripTimings(run2));

    // Verify key invariants across all five synthetic workloads.
    for (const ds of run1.workloads.randomAndNearby.matrix) {
      expect(ds.regimes.prefix_hit_random?.requests).toBe(0);
      expect(ds.regimes.fully_warm_nearby?.requests).toBe(0);
      expect(ds.regimes.cold_open_random?.latencyMs.n).toBeGreaterThan(0);
      expect(Number.isFinite(ds.regimes.cold_open_random?.latencyMs.ci95)).toBe(true);
    }
    expect(run1.workloads.scans.repeatedEvictionPressure.cacheStats.evictions).toBeGreaterThan(0);
    expect(run1.workloads.concurrentReads.independentReaders.inFlightReadsSavedBySharedReader).toBeGreaterThan(0);
    expect(run1.workloads.concurrentReads.cancellation.abortedRejected).toBe(4);
    expect(run1.workloads.concurrentReads.cancellation.liveSucceeded).toBe(4);
    expect(run1.workloads.concurrentReads.etagRotationRetry.staleCallbacks).toBeGreaterThanOrEqual(1);
    expect(run1.workloads.archiveBuilds.diskSpooledWrite.leftoverTempFiles).toBe(0);
    expect(run1.workloads.archiveBuilds.diskSpooledWrite.readBackValid).toBe(true);
  }, 30_000);
});
