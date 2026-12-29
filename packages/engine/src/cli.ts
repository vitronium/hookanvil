#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CLI_EXIT_CODES,
  DEFAULT_ACK_TIMEOUT_MS,
  DEFAULT_CONCURRENCY,
  DEFAULT_DB_PATH,
  DEFAULT_SEED,
  DEFAULT_SERVER_HOST,
  DEFAULT_SERVER_PORT,
  HOOKANVIL_VERSION,
  SANDBOX_DEFAULT_PRIMARY_SECRET,
  SANDBOX_DEFAULT_SECONDARY_SECRET,
  SCENARIO_SPECS_BY_ID,
  isFaultBugId,
  isPillarId,
  isProviderId,
  isScenarioId,
  type BenchSuiteId,
  type CliExitCode,
  type PillarId,
  type ProviderId,
  type RunDetail,
  type ScenarioId,
} from '@hookanvil/shared';
import { runBenchmarks } from './benchmarks.js';
import { generateJUnitXml } from './junit.js';
import { CampaignRunner } from './scheduler.js';
import { HookanvilError, shellQuote } from './security.js';
import { createHookanvilServer, type HookanvilServerHandle } from './server.js';
import { HookanvilStorage } from './storage.js';

interface ParsedArgs {
  command: string | null;
  flags: Map<string, string | boolean>;
}

function parseCliArgs(argv: string[]): ParsedArgs {
  const flags = new Map<string, string | boolean>();
  let command: string | null = null;

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (!token.startsWith('-')) {
      if (command === null) command = token;
      continue;
    }

    const eqIdx = token.indexOf('=');
    if (eqIdx !== -1) {
      const key = token.slice(0, eqIdx).replace(/^--+/, '');
      const val = token.slice(eqIdx + 1);
      flags.set(key, val);
      continue;
    }

    const key = token.replace(/^--+/, '');
    const next = argv[i + 1];
    if (
      key === 'allow-remote' ||
      key === 'no-persist' ||
      key === 'fail-on-miss' ||
      key === 'help' ||
      key === 'h' ||
      key === 'version' ||
      key === 'v'
    ) {
      flags.set(key, true);
    } else if (next !== undefined && !next.startsWith('--')) {
      flags.set(key, next);
      i++;
    } else {
      flags.set(key, true);
    }
  }

  return { command, flags };
}

function getStringFlag(flags: Map<string, string | boolean>, name: string): string | undefined {
  const v = flags.get(name);
  return typeof v === 'string' ? v : undefined;
}

function getBoolFlag(flags: Map<string, string | boolean>, name: string): boolean {
  return flags.get(name) === true || flags.get(name) === 'true' || flags.get(name) === '1';
}

function printHelp(): void {
  process.stdout.write(`Hookanvil v${HOOKANVIL_VERSION} — Local-first deterministic webhook chaos engine

Usage:
  hookanvil serve [options]
    --port <number>          HTTP port (default: ${DEFAULT_SERVER_PORT}, env: HOOKANVIL_PORT)
    --host <string>          Bind host (default: ${DEFAULT_SERVER_HOST}, env: HOOKANVIL_HOST)
    --db <path>              SQLite database path (default: ${DEFAULT_DB_PATH}, env: HOOKANVIL_DB_PATH)
    --sandbox-port <number>  Optional standalone sandbox listener port
    --allow-remote           Allow non-loopback targets (env: HOOKANVIL_ALLOW_REMOTE=1)

  hookanvil run [options]
    --target <url>           Target webhook URL or sandbox:vulnerable | sandbox:hardened | sandbox:fault:<bugId>
    --provider <id>          stripe | github | shopify | slack | standard-webhooks | linear | custom
    --suite <scenarioId>     stripe-checkout | github-pr | ecommerce-order | slack-events | standard-invoice | custom-replay
    --secret <string>        Signing secret (prefer env HOOKANVIL_SECRET or --secret-file)
    --secret-file <path>     Read signing secret from local file
    --secondary-secret <s>   Rotated secondary secret (env: HOOKANVIL_SECONDARY_SECRET)
    --state-probe <url>      Optional StateProbeSnapshot GET endpoint
    --seed <uint32>          Deterministic PRNG seed (default: ${DEFAULT_SEED})
    --concurrency <2..100>   Barrier burst concurrency (default: ${DEFAULT_CONCURRENCY})
    --timeout <ms>           ACK latency budget in ms (default: ${DEFAULT_ACK_TIMEOUT_MS})
    --pillars <csv>          Subset of pillars (e.g. P1_CRYPTO,P2_CONCURRENCY)
    --junit <filePath>       Write JUnit XML report
    --json <filePath|->      Write full JSON run detail ('-' for stdout)
    --db <path>              SQLite DB path (default: ${DEFAULT_DB_PATH})
    --no-persist             Use ephemeral :memory: SQLite database
    --allow-remote           Allow non-loopback targets (env: HOOKANVIL_ALLOW_REMOTE=1)

  hookanvil bench [options]
    --suite <id>             all | skew | throughput | campaign | accuracy (default: all)
    --seed <uint32>          Deterministic PRNG seed (default: ${DEFAULT_SEED})
    --json <filePath|->      Write JSON benchmark report ('-' for stdout)
    --fail-on-miss           Exit 1 if accuracy matrix is not 100% TP / 0% FP
`);
}

function writeFileEnsuringDir(filePath: string, content: string): void {
  const abs = path.resolve(filePath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
}

function printRunSummary(detail: RunDetail, targetArg: string): void {
  const r = detail.run;
  process.stdout.write(
    `\nHookanvil Campaign ${r.verdict ?? 'ERROR'} | Score: ${r.score ?? 0}/100 | Provider: ${r.provider} | Scenario: ${r.scenarioId} | Seed: ${r.seed} | Duration: ${r.durationMs ?? 0}ms\n`
  );
  process.stdout.write(
    `Target: ${r.targetUrl} | Deliveries: ${r.totalDeliveries} | Passed: ${r.passedInvariants} | Failed: ${r.failedInvariants} | Warn: ${r.warnInvariants}\n\n`
  );

  for (const pillar of detail.pillars) {
    const tag = pillar.status.toUpperCase().padEnd(4);
    process.stdout.write(
      `  [${tag}] ${pillar.pillarId.padEnd(20)} ${String(pillar.score).padStart(3)}/100  (${pillar.summary})\n`
    );
  }

  const failures = detail.invariants.filter((i) => i.status === 'fail');
  if (failures.length > 0) {
    process.stdout.write(`\nFailed Invariants (${failures.length}):\n`);
    for (const inv of failures) {
      process.stdout.write(`  - ${inv.invariantId} [${inv.pillarId}] ${inv.title}\n`);
      process.stdout.write(`      Expected: ${inv.expected}\n`);
      process.stdout.write(`      Actual:   ${inv.actual}\n`);
      if (inv.remediation) {
        process.stdout.write(`      Fix:      ${inv.remediation}\n`);
      }
    }
    process.stdout.write(
      `\nDeterministic Replay (secret redacted):\n  HOOKANVIL_SECRET="$HOOKANVIL_SECRET" hookanvil run --target ${shellQuote(targetArg)} --provider ${r.provider} --suite ${r.scenarioId} --seed ${r.seed} --concurrency ${r.config.concurrency} --timeout ${r.config.ackTimeoutMs}\n`
    );
  }
}

export async function executeCli(argv: string[]): Promise<CliExitCode> {
  const { command, flags } = parseCliArgs(argv);

  if (getBoolFlag(flags, 'version') || getBoolFlag(flags, 'v')) {
    process.stdout.write(`hookanvil ${HOOKANVIL_VERSION}\n`);
    return CLI_EXIT_CODES.PASS;
  }

  if (!command || getBoolFlag(flags, 'help') || getBoolFlag(flags, 'h')) {
    printHelp();
    return command ? CLI_EXIT_CODES.PASS : CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
  }

  // ---------------------------------------------------------------------------
  // 1. hookanvil serve
  // ---------------------------------------------------------------------------
  if (command === 'serve') {
    const host = getStringFlag(flags, 'host') ?? process.env['HOOKANVIL_HOST'] ?? DEFAULT_SERVER_HOST;
    const portRaw = getStringFlag(flags, 'port') ?? process.env['HOOKANVIL_PORT'] ?? String(DEFAULT_SERVER_PORT);
    const port = Number(portRaw);
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      process.stderr.write(`Error: invalid --port '${portRaw}'.\n`);
      return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
    }

    const dbPath = getStringFlag(flags, 'db') ?? process.env['HOOKANVIL_DB_PATH'] ?? DEFAULT_DB_PATH;
    const allowRemote =
      getBoolFlag(flags, 'allow-remote') || process.env['HOOKANVIL_ALLOW_REMOTE'] === '1';

    const sandboxPortRaw = getStringFlag(flags, 'sandbox-port');
    let sandboxPort: number | undefined;
    if (sandboxPortRaw !== undefined) {
      sandboxPort = Number(sandboxPortRaw);
      if (!Number.isInteger(sandboxPort) || sandboxPort < 0 || sandboxPort > 65535) {
        process.stderr.write(`Error: invalid --sandbox-port '${sandboxPortRaw}'.\n`);
        return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
      }
    }

    if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') {
      process.stderr.write(
        `[SECURITY WARNING] Binding Hookanvil to non-loopback host '${host}'. Ensure host firewall/Docker port mapping restricts exposure to 127.0.0.1.\n`
      );
    }
    if (allowRemote) {
      process.stderr.write(
        `[SECURITY WARNING] Remote outbound targets enabled (--allow-remote). Cloud metadata & link-local ranges remain permanently blocked.\n`
      );
    }

    const handle = await createHookanvilServer({
      host,
      port,
      sandboxPort,
      dbPath,
      allowRemote,
    });

    process.stdout.write(`Hookanvil v${HOOKANVIL_VERSION} listening on ${handle.origin} (bind ${host}:${handle.port})\n`);
    process.stdout.write(`SQLite WAL ledger: ${dbPath}\n`);
    if (handle.sandboxPort !== null) {
      process.stdout.write(`Standalone sandbox listener: http://127.0.0.1:${handle.sandboxPort}\n`);
    }

    await new Promise<void>((resolve) => {
      const shutdown = () => {
        process.stdout.write('\nShutting down Hookanvil gracefully...\n');
        void handle.close().finally(() => resolve());
      };
      process.once('SIGINT', shutdown);
      process.once('SIGTERM', shutdown);
    });

    return CLI_EXIT_CODES.PASS;
  }

  // ---------------------------------------------------------------------------
  // 2. hookanvil run
  // ---------------------------------------------------------------------------
  if (command === 'run') {
    const targetArg = getStringFlag(flags, 'target');
    if (!targetArg) {
      process.stderr.write('Error: --target is required.\n');
      return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
    }

    const suiteRaw = getStringFlag(flags, 'suite') ?? 'stripe-checkout';
    if (!isScenarioId(suiteRaw)) {
      process.stderr.write(`Error: invalid --suite '${suiteRaw}'.\n`);
      return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
    }
    const scenarioId: ScenarioId = suiteRaw;

    const providerRaw =
      getStringFlag(flags, 'provider') ?? SCENARIO_SPECS_BY_ID[scenarioId].defaultProvider;
    if (!isProviderId(providerRaw)) {
      process.stderr.write(`Error: invalid --provider '${providerRaw}'.\n`);
      return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
    }
    const provider: ProviderId = providerRaw;

    const seedRaw = getStringFlag(flags, 'seed');
    const seed = seedRaw !== undefined ? Number(seedRaw) : DEFAULT_SEED;
    const concurrencyRaw = getStringFlag(flags, 'concurrency');
    const concurrency = concurrencyRaw !== undefined ? Number(concurrencyRaw) : DEFAULT_CONCURRENCY;
    const timeoutRaw = getStringFlag(flags, 'timeout');
    const ackTimeoutMs = timeoutRaw !== undefined ? Number(timeoutRaw) : DEFAULT_ACK_TIMEOUT_MS;

    const pillarsRaw = getStringFlag(flags, 'pillars');
    let enabledPillars: PillarId[] | undefined;
    if (pillarsRaw) {
      const parsed: PillarId[] = [];
      for (const item of pillarsRaw.split(',')) {
        const t = item.trim();
        if (!t) continue;
        if (!isPillarId(t)) {
          process.stderr.write(`Error: invalid pillar '${t}' in --pillars.\n`);
          return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
        }
        parsed.push(t);
      }
      if (parsed.length === 0) {
        process.stderr.write('Error: --pillars must specify at least one pillar.\n');
        return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
      }
      enabledPillars = parsed;
    }

    const isSandboxShorthand = targetArg.startsWith('sandbox:');
    let secret = getStringFlag(flags, 'secret') ?? process.env['HOOKANVIL_SECRET'];
    const secretFile = getStringFlag(flags, 'secret-file');
    if (!secret && secretFile) {
      try {
        secret = fs.readFileSync(path.resolve(secretFile), 'utf8').trim();
      } catch (err) {
        process.stderr.write(
          `Error: failed to read --secret-file '${secretFile}': ${err instanceof Error ? err.message : String(err)}\n`
        );
        return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
      }
    }
    if (!secret && isSandboxShorthand) {
      secret = SANDBOX_DEFAULT_PRIMARY_SECRET;
    }
    if (!secret) {
      process.stderr.write(
        'Error: signing secret is required via HOOKANVIL_SECRET, --secret-file, or --secret.\n'
      );
      return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
    }

    let secondarySecret =
      getStringFlag(flags, 'secondary-secret') ?? process.env['HOOKANVIL_SECONDARY_SECRET'] ?? null;
    if (!secondarySecret && isSandboxShorthand) {
      secondarySecret = SANDBOX_DEFAULT_SECONDARY_SECRET;
    }

    const allowRemote =
      getBoolFlag(flags, 'allow-remote') || process.env['HOOKANVIL_ALLOW_REMOTE'] === '1';
    const noPersist = getBoolFlag(flags, 'no-persist');
    const dbPath = noPersist
      ? ':memory:'
      : getStringFlag(flags, 'db') ?? process.env['HOOKANVIL_DB_PATH'] ?? DEFAULT_DB_PATH;

    let ephemeralServer: HookanvilServerHandle | null = null;
    let resolvedTargetUrl = targetArg;
    let stateProbeUrl = getStringFlag(flags, 'state-probe') ?? null;

    const storage = new HookanvilStorage(dbPath);
    try {
      if (isSandboxShorthand) {
        ephemeralServer = await createHookanvilServer({
          port: 0,
          storage,
          disableRateLimits: true,
          disableConcurrencyCap: true,
        });
        const modeSpec = targetArg.slice('sandbox:'.length);
        if (modeSpec === 'vulnerable' || modeSpec === 'hardened') {
          resolvedTargetUrl = `${ephemeralServer.origin}/sandbox/${modeSpec}/${provider}`;
        } else if (modeSpec.startsWith('fault:')) {
          const bugId = modeSpec.slice('fault:'.length);
          if (!isFaultBugId(bugId)) {
            process.stderr.write(`Error: unknown sandbox fault bugId '${bugId}'.\n`);
            return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
          }
          resolvedTargetUrl = `${ephemeralServer.origin}/sandbox/fault/${bugId}/${provider}`;
        } else {
          process.stderr.write(
            `Error: invalid sandbox shorthand '${targetArg}'. Use sandbox:vulnerable, sandbox:hardened, or sandbox:fault:<bugId>.\n`
          );
          return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
        }
      }

      const runner =
        ephemeralServer?.runner ??
        new CampaignRunner({
          storage,
          allowRemote,
          localOrigin: `http://127.0.0.1:${DEFAULT_SERVER_PORT}`,
          disableConcurrencyCap: true,
        });

      const detail = await runner.runCampaign({
        provider,
        scenarioId,
        targetUrl: resolvedTargetUrl,
        stateProbeUrl,
        secret,
        secondarySecret,
        seed,
        concurrency,
        ackTimeoutMs,
        enabledPillars,
      });

      const junitOut = getStringFlag(flags, 'junit');
      if (junitOut) {
        writeFileEnsuringDir(junitOut, generateJUnitXml(detail));
      }

      const jsonFlag = flags.get('json');
      const jsonToStdout = jsonFlag === true || jsonFlag === '-';
      const jsonFilePath = typeof jsonFlag === 'string' && jsonFlag !== '-' ? jsonFlag : undefined;
      if (jsonToStdout) {
        process.stdout.write(`${JSON.stringify(detail, null, 2)}\n`);
      } else {
        if (jsonFilePath) {
          writeFileEnsuringDir(jsonFilePath, JSON.stringify(detail, null, 2));
        }
        printRunSummary(detail, targetArg);
      }

      if (detail.run.verdict === 'PASS') return CLI_EXIT_CODES.PASS;
      if (detail.run.verdict === 'FAIL') return CLI_EXIT_CODES.INVARIANT_FAILURE;
      return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
    } catch (err) {
      if (err instanceof HookanvilError) {
        process.stderr.write(`Error [${err.code}]: ${err.message}\n`);
      } else {
        process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      }
      return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
    } finally {
      if (ephemeralServer) {
        await ephemeralServer.close();
      }
      storage.close();
    }
  }

  // ---------------------------------------------------------------------------
  // 3. hookanvil bench
  // ---------------------------------------------------------------------------
  if (command === 'bench') {
    const suiteRaw = getStringFlag(flags, 'suite') ?? 'all';
    const validSuites = new Set<BenchSuiteId>(['all', 'skew', 'throughput', 'campaign', 'accuracy']);
    if (!validSuites.has(suiteRaw as BenchSuiteId)) {
      process.stderr.write(`Error: invalid --suite '${suiteRaw}'. Expected all|skew|throughput|campaign|accuracy.\n`);
      return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
    }
    const suite = suiteRaw as BenchSuiteId;
    const seedRaw = getStringFlag(flags, 'seed');
    const seed = seedRaw !== undefined ? Number(seedRaw) : DEFAULT_SEED;
    const failOnMiss = getBoolFlag(flags, 'fail-on-miss');
    const jsonFlag = flags.get('json');
    const jsonToStdout = jsonFlag === true || jsonFlag === '-';
    const jsonFilePath = typeof jsonFlag === 'string' && jsonFlag !== '-' ? jsonFlag : undefined;

    try {
      const report = await runBenchmarks(suite, seed);

      if (jsonToStdout) {
        process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      } else {
        if (jsonFilePath) {
          writeFileEnsuringDir(jsonFilePath, JSON.stringify(report, null, 2));
        }
        process.stdout.write(`\nHookanvil Benchmarks (v${report.version}, Node ${report.nodeVersion}, seed=${report.seed})\n`);
        if (report.skew) {
          process.stdout.write('\n[1] Burst Launch Skew:\n');
          for (const lvl of report.skew.levels) {
            process.stdout.write(
              `  N=${String(lvl.concurrency).padStart(3)} | p50=${lvl.p50SkewUs}us p95=${lvl.p95SkewUs}us p99=${lvl.p99SkewUs}us max=${lvl.maxSkewUs}us\n`
            );
          }
        }
        if (report.throughput) {
          process.stdout.write('\n[2] Signing & Loopback Delivery Throughput:\n');
          for (const r of report.throughput.results) {
            process.stdout.write(
              `  ${String(r.payloadBytes / 1024).padStart(3)} KiB | sign=${r.signingOpsPerSec} ops/s | deliver=${r.signedDeliveriesPerSec} req/s (p50=${r.p50DeliveryMs}ms, p95=${r.p95DeliveryMs}ms)\n`
            );
          }
        }
        if (report.campaign) {
          process.stdout.write('\n[3] Campaign + SQLite Persistence Overhead:\n');
          process.stdout.write(
            `  deliveries=${report.campaign.totalDeliveries} | wall=${report.campaign.wallClockMs}ms | sqlite=${report.campaign.sqlitePersistMs}ms (${report.campaign.perDeliveryPersistUs}us/delivery)\n`
          );
        }
        if (report.accuracy) {
          const a = report.accuracy;
          process.stdout.write('\n[4] Fault-Detection Accuracy Matrix (8 single-bug + hardened):\n');
          for (const row of a.matrix) {
            const mark = row.matched ? 'OK  ' : 'MISS';
            process.stdout.write(
              `  [${mark}] ${row.target.padEnd(22)} verdict=${row.verdict.padEnd(4)} failedPillars=[${row.actualFailingPillars.join(',')}]\n`
            );
          }
          process.stdout.write(
            `  Summary: TP=${a.truePositives}/8 FP=${a.falsePositives} FN=${a.falseNegatives} precision=${a.precision} recall=${a.recall} allMatched=${String(a.allMatched)}\n`
          );
        }
      }

      if (failOnMiss && report.accuracy && !report.accuracy.allMatched) {
        return CLI_EXIT_CODES.INVARIANT_FAILURE;
      }
      return CLI_EXIT_CODES.PASS;
    } catch (err) {
      process.stderr.write(`Benchmark error: ${err instanceof Error ? err.message : String(err)}\n`);
      return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
    }
  }

  process.stderr.write(`Error: unknown command '${command}'. Run 'hookanvil --help'.\n`);
  return CLI_EXIT_CODES.CONFIG_OR_RUNTIME_ERROR;
}

// Run when invoked directly as CLI entrypoint
const isMainModule = (() => {
  if (!process.argv[1]) return false;
  try {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMainModule) {
  void executeCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
