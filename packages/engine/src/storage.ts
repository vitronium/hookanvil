import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  DeliveryRecord,
  InboxCaptureDetail,
  InboxCaptureSummary,
  InboxChannelSummary,
  InvariantResult,
  ListInboxResponse,
  ListRunsResponse,
  PillarResult,
  ProviderId,
  RunDetail,
  RunMetrics,
  RunStatus,
  RunSummary,
  RunVerdict,
  SanitizedRunConfig,
  ScenarioId,
  SignatureMeta,
  StateProbeSnapshot,
} from '@hookanvil/shared';
import {
  SECURITY_LIMITS,
  redactHeaders,
  safeJsonParse,
} from './security.js';

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS runs (
  id                     TEXT PRIMARY KEY,
  label                  TEXT,
  status                 TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
  verdict                TEXT CHECK (verdict IN ('PASS', 'FAIL', 'ERROR')),
  score                  INTEGER,
  provider               TEXT NOT NULL,
  scenario_id            TEXT NOT NULL,
  target_url             TEXT NOT NULL,
  state_probe_url        TEXT,
  seed                   INTEGER NOT NULL,
  secret_fingerprint     TEXT NOT NULL,
  secret_prefix          TEXT NOT NULL,
  has_secondary_secret   INTEGER NOT NULL DEFAULT 0 CHECK (has_secondary_secret IN (0, 1)),
  source_capture_id      TEXT,
  config_json            TEXT NOT NULL,
  metrics_json           TEXT,
  state_probe_json       TEXT,
  error_json             TEXT,
  duration_ms            INTEGER,
  created_at             TEXT NOT NULL,
  started_at             TEXT,
  finished_at            TEXT
);

CREATE TABLE IF NOT EXISTS deliveries (
  id                     TEXT PRIMARY KEY,
  run_id                 TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  pillar_id              TEXT NOT NULL,
  probe_kind             TEXT NOT NULL,
  probe_label            TEXT NOT NULL,
  sequence_index         INTEGER NOT NULL,
  event_id               TEXT NOT NULL,
  event_type             TEXT NOT NULL,
  causal_entity_id       TEXT,
  causal_seq             INTEGER,
  expected_causal_seq    INTEGER,
  is_out_of_order        INTEGER NOT NULL DEFAULT 0 CHECK (is_out_of_order IN (0, 1)),
  burst_group_id         TEXT,
  retry_chain_id         TEXT,
  retry_attempt          INTEGER NOT NULL DEFAULT 0,
  aborted_mid_response   INTEGER NOT NULL DEFAULT 0 CHECK (aborted_mid_response IN (0, 1)),
  started_offset_us      INTEGER NOT NULL,
  launch_skew_us         INTEGER,
  latency_us             INTEGER NOT NULL,
  status_code            INTEGER,
  network_error          TEXT,
  request_method         TEXT NOT NULL DEFAULT 'POST',
  request_url            TEXT NOT NULL,
  request_headers_json   TEXT NOT NULL,
  request_body_raw       TEXT NOT NULL,
  response_headers_json  TEXT,
  response_body_raw      TEXT,
  signature_meta_json    TEXT NOT NULL,
  created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pillar_results (
  id                     TEXT PRIMARY KEY,
  run_id                 TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  pillar_id              TEXT NOT NULL,
  status                 TEXT NOT NULL CHECK (status IN ('pass', 'fail', 'warn', 'skip')),
  score                  INTEGER NOT NULL,
  passed_count           INTEGER NOT NULL,
  failed_count           INTEGER NOT NULL,
  warn_count             INTEGER NOT NULL,
  skip_count             INTEGER NOT NULL,
  summary                TEXT NOT NULL,
  UNIQUE (run_id, pillar_id)
);

CREATE TABLE IF NOT EXISTS invariants (
  id                         TEXT PRIMARY KEY,
  run_id                     TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  pillar_id                  TEXT NOT NULL,
  invariant_id               TEXT NOT NULL,
  title                      TEXT NOT NULL,
  status                     TEXT NOT NULL CHECK (status IN ('pass', 'fail', 'warn', 'skip')),
  expected                   TEXT NOT NULL,
  actual                     TEXT NOT NULL,
  remediation                TEXT,
  related_delivery_ids_json  TEXT NOT NULL,
  UNIQUE (run_id, invariant_id)
);

CREATE TABLE IF NOT EXISTS inbox_captures (
  id                     TEXT PRIMARY KEY,
  channel                TEXT NOT NULL,
  method                 TEXT NOT NULL,
  path                   TEXT NOT NULL,
  query_json             TEXT NOT NULL,
  headers_json           TEXT NOT NULL,
  raw_body               TEXT NOT NULL,
  byte_length            INTEGER NOT NULL,
  content_type           TEXT,
  detected_provider      TEXT,
  source_ip              TEXT,
  received_at            TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_created_at ON runs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_runs_provider ON runs(provider);
CREATE INDEX IF NOT EXISTS idx_deliveries_run_seq ON deliveries(run_id, sequence_index ASC);
CREATE INDEX IF NOT EXISTS idx_deliveries_run_pillar ON deliveries(run_id, pillar_id);
CREATE INDEX IF NOT EXISTS idx_invariants_run_pillar ON invariants(run_id, pillar_id);
CREATE INDEX IF NOT EXISTS idx_inbox_channel_received ON inbox_captures(channel, received_at DESC);
`;

export interface CreateRunRowInput {
  id: string;
  config: SanitizedRunConfig;
  status: RunStatus;
  createdAt: string;
  startedAt?: string | null;
}

export interface CompleteRunRowInput {
  runId: string;
  status: 'completed' | 'failed';
  verdict: RunVerdict;
  score: number | null;
  metrics: RunMetrics | null;
  stateProbe: StateProbeSnapshot | null;
  error: { code: string; message: string } | null;
  durationMs: number;
  finishedAt: string;
}

export interface InsertInboxCaptureInput {
  id: string;
  channel: string;
  method: string;
  path: string;
  query: Record<string, string>;
  headers: Record<string, string>;
  rawBody: string;
  byteLength: number;
  contentType: string | null;
  detectedProvider: ProviderId | null;
  sourceIp: string | null;
  receivedAt: string;
}

interface RawRunRow {
  id: string;
  label: string | null;
  status: RunStatus;
  verdict: RunVerdict | null;
  score: number | null;
  provider: ProviderId;
  scenario_id: ScenarioId;
  target_url: string;
  state_probe_url: string | null;
  seed: number;
  secret_fingerprint: string;
  secret_prefix: string;
  has_secondary_secret: number;
  source_capture_id: string | null;
  config_json: string;
  metrics_json: string | null;
  state_probe_json: string | null;
  error_json: string | null;
  duration_ms: number | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  total_deliveries?: number;
  passed_invariants?: number;
  failed_invariants?: number;
  warn_invariants?: number;
}

export class HookanvilStorage {
  public readonly dbPath: string;
  private readonly db: DatabaseSync;
  private readonly journalMode: string;
  private closed = false;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      const dir = path.dirname(path.resolve(dbPath));
      fs.mkdirSync(dir, { recursive: true });
    }

    this.db = new DatabaseSync(dbPath);
    const modeRow = this.db.prepare('PRAGMA journal_mode = WAL').get() as
      | { journal_mode?: string }
      | undefined;
    this.journalMode = modeRow?.journal_mode ?? (dbPath === ':memory:' ? 'memory' : 'wal');
    this.db.exec('PRAGMA synchronous = NORMAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec(SCHEMA_SQL);

    // Best-effort 0600 permissions on POSIX systems (SEC-06)
    if (dbPath !== ':memory:' && process.platform !== 'win32') {
      try {
        fs.chmodSync(dbPath, 0o600);
      } catch {
        // Ignore on filesystems that do not support chmod
      }
    }
  }

  getHealth(): { ok: boolean; mode: string; path: string } {
    try {
      this.db.prepare('SELECT 1 AS ok').get();
      return { ok: true, mode: this.journalMode, path: this.dbPath };
    } catch {
      return { ok: false, mode: this.journalMode, path: this.dbPath };
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }

  // ---------------------------------------------------------------------------
  // Runs CRUD
  // ---------------------------------------------------------------------------

  createRun(input: CreateRunRowInput): void {
    // Strip any accidental secret fields defensively before serialization (SEC-06)
    const sanitizedConfig: SanitizedRunConfig = {
      provider: input.config.provider,
      scenarioId: input.config.scenarioId,
      targetUrl: input.config.targetUrl,
      stateProbeUrl: input.config.stateProbeUrl,
      sandboxResetUrl: input.config.sandboxResetUrl,
      seed: input.config.seed,
      concurrency: input.config.concurrency,
      ackTimeoutMs: input.config.ackTimeoutMs,
      replayWindowSec: input.config.replayWindowSec,
      enabledPillars: [...input.config.enabledPillars],
      hasSecondarySecret: input.config.hasSecondarySecret,
      secretPrefix: input.config.secretPrefix,
      secretFingerprint: input.config.secretFingerprint,
      customSigner: input.config.customSigner,
      sourceCaptureId: input.config.sourceCaptureId,
      label: input.config.label,
    };

    const stmt = this.db.prepare(`
      INSERT INTO runs (
        id, label, status, verdict, score, provider, scenario_id,
        target_url, state_probe_url, seed, secret_fingerprint, secret_prefix,
        has_secondary_secret, source_capture_id, config_json,
        created_at, started_at
      ) VALUES (?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run(
      input.id,
      sanitizedConfig.label,
      input.status,
      sanitizedConfig.provider,
      sanitizedConfig.scenarioId,
      sanitizedConfig.targetUrl,
      sanitizedConfig.stateProbeUrl,
      sanitizedConfig.seed,
      sanitizedConfig.secretFingerprint,
      sanitizedConfig.secretPrefix,
      sanitizedConfig.hasSecondarySecret ? 1 : 0,
      sanitizedConfig.sourceCaptureId,
      JSON.stringify(sanitizedConfig),
      input.createdAt,
      input.startedAt ?? null
    );

    // Prune oldest runs beyond MAX_STORED_RUNS (SEC-11)
    this.db
      .prepare(`
        DELETE FROM runs
        WHERE id NOT IN (
          SELECT id FROM runs ORDER BY created_at DESC LIMIT ?
        )
      `)
      .run(SECURITY_LIMITS.MAX_STORED_RUNS);
  }

  markRunStarted(runId: string, startedAt: string): void {
    this.db
      .prepare(`UPDATE runs SET status = 'running', started_at = ? WHERE id = ?`)
      .run(startedAt, runId);
  }

  completeRun(input: CompleteRunRowInput): void {
    this.db
      .prepare(`
        UPDATE runs
        SET status = ?, verdict = ?, score = ?, metrics_json = ?,
            state_probe_json = ?, error_json = ?, duration_ms = ?, finished_at = ?
        WHERE id = ?
      `)
      .run(
        input.status,
        input.verdict,
        input.score,
        input.metrics ? JSON.stringify(input.metrics) : null,
        input.stateProbe ? JSON.stringify(input.stateProbe) : null,
        input.error ? JSON.stringify(input.error) : null,
        input.durationMs,
        input.finishedAt,
        input.runId
      );
  }

  insertDeliveries(deliveries: DeliveryRecord[]): void {
    if (deliveries.length === 0) return;
    const stmt = this.db.prepare(`
      INSERT INTO deliveries (
        id, run_id, pillar_id, probe_kind, probe_label, sequence_index,
        event_id, event_type, causal_entity_id, causal_seq, expected_causal_seq,
        is_out_of_order, burst_group_id, retry_chain_id, retry_attempt,
        aborted_mid_response, started_offset_us, launch_skew_us, latency_us,
        status_code, network_error, request_method, request_url,
        request_headers_json, request_body_raw, response_headers_json,
        response_body_raw, signature_meta_json, created_at
      ) VALUES (
        ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
      )
    `);

    this.db.exec('BEGIN');
    try {
      for (const d of deliveries) {
        stmt.run(
          d.id,
          d.runId,
          d.pillarId,
          d.probeKind,
          d.probeLabel,
          d.sequenceIndex,
          d.eventId,
          d.eventType,
          d.causalEntityId,
          d.causalSeq,
          d.expectedCausalSeq,
          d.isOutOfOrder ? 1 : 0,
          d.burstGroupId,
          d.retryChainId,
          d.retryAttempt,
          d.abortedMidResponse ? 1 : 0,
          d.startedOffsetUs,
          d.launchSkewUs,
          d.latencyUs,
          d.statusCode,
          d.networkError,
          d.requestMethod,
          d.requestUrl,
          JSON.stringify(redactHeaders(d.requestHeaders)),
          d.requestBodyRaw,
          d.responseHeaders ? JSON.stringify(redactHeaders(d.responseHeaders)) : null,
          d.responseBodyRaw,
          JSON.stringify(d.signatureMeta),
          d.createdAt
        );
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  upsertPillarAndInvariants(pillar: PillarResult, invariants: InvariantResult[]): void {
    const pillarStmt = this.db.prepare(`
      INSERT INTO pillar_results (
        id, run_id, pillar_id, status, score, passed_count, failed_count, warn_count, skip_count, summary
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(run_id, pillar_id) DO UPDATE SET
        status = excluded.status,
        score = excluded.score,
        passed_count = excluded.passed_count,
        failed_count = excluded.failed_count,
        warn_count = excluded.warn_count,
        skip_count = excluded.skip_count,
        summary = excluded.summary
    `);

    const invStmt = this.db.prepare(`
      INSERT INTO invariants (
        id, run_id, pillar_id, invariant_id, title, status, expected, actual, remediation, related_delivery_ids_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(run_id, invariant_id) DO UPDATE SET
        status = excluded.status,
        expected = excluded.expected,
        actual = excluded.actual,
        remediation = excluded.remediation,
        related_delivery_ids_json = excluded.related_delivery_ids_json
    `);

    this.db.exec('BEGIN');
    try {
      pillarStmt.run(
        pillar.id,
        pillar.runId,
        pillar.pillarId,
        pillar.status,
        pillar.score,
        pillar.passedCount,
        pillar.failedCount,
        pillar.warnCount,
        pillar.skipCount,
        pillar.summary
      );
      for (const inv of invariants) {
        invStmt.run(
          inv.id,
          inv.runId,
          inv.pillarId,
          inv.invariantId,
          inv.title,
          inv.status,
          inv.expected,
          inv.actual,
          inv.remediation,
          JSON.stringify(inv.relatedDeliveryIds)
        );
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  private mapRunSummary(row: RawRunRow): RunSummary {
    const metrics = row.metrics_json ? safeJsonParse<RunMetrics>(row.metrics_json) : null;
    return {
      id: row.id,
      label: row.label,
      status: row.status,
      verdict: row.verdict,
      score: row.score,
      provider: row.provider,
      scenarioId: row.scenario_id,
      targetUrl: row.target_url,
      stateProbeUrl: row.state_probe_url,
      seed: row.seed,
      secretPrefix: row.secret_prefix,
      secretFingerprint: row.secret_fingerprint,
      hasSecondarySecret: row.has_secondary_secret === 1,
      sourceCaptureId: row.source_capture_id,
      totalDeliveries: Number(row.total_deliveries ?? metrics?.totalDeliveries ?? 0),
      passedInvariants: Number(row.passed_invariants ?? 0),
      failedInvariants: Number(row.failed_invariants ?? 0),
      warnInvariants: Number(row.warn_invariants ?? 0),
      p50LatencyMs: metrics ? metrics.p50LatencyMs : null,
      p95LatencyMs: metrics ? metrics.p95LatencyMs : null,
      duplicateSideEffects: metrics ? metrics.duplicateSideEffects : null,
      durationMs: row.duration_ms,
      createdAt: row.created_at,
      startedAt: row.started_at,
      finishedAt: row.finished_at,
    };
  }

  listRuns(opts: {
    limit?: number;
    offset?: number;
    provider?: string;
    status?: string;
  } = {}): ListRunsResponse {
    const limit = Math.min(200, Math.max(1, opts.limit ?? 50));
    const offset = Math.max(0, opts.offset ?? 0);

    const conditions: string[] = [];
    const params: (string | number)[] = [];
    if (opts.provider) {
      conditions.push('r.provider = ?');
      params.push(opts.provider);
    }
    if (opts.status) {
      conditions.push('r.status = ?');
      params.push(opts.status);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM runs r ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(`
        SELECT r.*,
          (SELECT COUNT(*) FROM deliveries d WHERE d.run_id = r.id) AS total_deliveries,
          (SELECT COUNT(*) FROM invariants i WHERE i.run_id = r.id AND i.status = 'pass') AS passed_invariants,
          (SELECT COUNT(*) FROM invariants i WHERE i.run_id = r.id AND i.status = 'fail') AS failed_invariants,
          (SELECT COUNT(*) FROM invariants i WHERE i.run_id = r.id AND i.status = 'warn') AS warn_invariants
        FROM runs r
        ${whereClause}
        ORDER BY r.created_at DESC
        LIMIT ? OFFSET ?
      `)
      .all(...params, limit, offset) as unknown as RawRunRow[];

    return {
      runs: rows.map((r) => this.mapRunSummary(r)),
      total: Number(totalRow.cnt),
    };
  }

  getRunDetail(runId: string): RunDetail | null {
    const row = this.db
      .prepare(`
        SELECT r.*,
          (SELECT COUNT(*) FROM deliveries d WHERE d.run_id = r.id) AS total_deliveries,
          (SELECT COUNT(*) FROM invariants i WHERE i.run_id = r.id AND i.status = 'pass') AS passed_invariants,
          (SELECT COUNT(*) FROM invariants i WHERE i.run_id = r.id AND i.status = 'fail') AS failed_invariants,
          (SELECT COUNT(*) FROM invariants i WHERE i.run_id = r.id AND i.status = 'warn') AS warn_invariants
        FROM runs r
        WHERE r.id = ?
      `)
      .get(runId) as RawRunRow | undefined;

    if (!row) return null;

    const summary = this.mapRunSummary(row);
    const config = safeJsonParse<SanitizedRunConfig>(row.config_json);
    const metrics = row.metrics_json ? safeJsonParse<RunMetrics>(row.metrics_json) : null;
    const stateProbeSnapshot = row.state_probe_json
      ? safeJsonParse<StateProbeSnapshot>(row.state_probe_json)
      : null;
    const error = row.error_json
      ? safeJsonParse<{ code: string; message: string }>(row.error_json)
      : null;

    const pillarRows = this.db
      .prepare(`SELECT * FROM pillar_results WHERE run_id = ? ORDER BY pillar_id ASC`)
      .all(runId) as unknown as Array<{
      id: string;
      run_id: string;
      pillar_id: PillarResult['pillarId'];
      status: PillarResult['status'];
      score: number;
      passed_count: number;
      failed_count: number;
      warn_count: number;
      skip_count: number;
      summary: string;
    }>;

    const pillars: PillarResult[] = pillarRows.map((p) => ({
      id: p.id,
      runId: p.run_id,
      pillarId: p.pillar_id,
      status: p.status,
      score: p.score,
      passedCount: p.passed_count,
      failedCount: p.failed_count,
      warnCount: p.warn_count,
      skipCount: p.skip_count,
      summary: p.summary,
    }));

    const invRows = this.db
      .prepare(`SELECT * FROM invariants WHERE run_id = ? ORDER BY invariant_id ASC`)
      .all(runId) as unknown as Array<{
      id: string;
      run_id: string;
      pillar_id: InvariantResult['pillarId'];
      invariant_id: InvariantResult['invariantId'];
      title: string;
      status: InvariantResult['status'];
      expected: string;
      actual: string;
      remediation: string | null;
      related_delivery_ids_json: string;
    }>;

    const invariants: InvariantResult[] = invRows.map((i) => ({
      id: i.id,
      runId: i.run_id,
      pillarId: i.pillar_id,
      invariantId: i.invariant_id,
      title: i.title,
      status: i.status,
      expected: i.expected,
      actual: i.actual,
      remediation: i.remediation,
      relatedDeliveryIds: safeJsonParse<string[]>(i.related_delivery_ids_json),
    }));

    const dlvRows = this.db
      .prepare(`SELECT * FROM deliveries WHERE run_id = ? ORDER BY sequence_index ASC`)
      .all(runId) as unknown as Array<{
      id: string;
      run_id: string;
      pillar_id: DeliveryRecord['pillarId'];
      probe_kind: DeliveryRecord['probeKind'];
      probe_label: string;
      sequence_index: number;
      event_id: string;
      event_type: string;
      causal_entity_id: string | null;
      causal_seq: number | null;
      expected_causal_seq: number | null;
      is_out_of_order: number;
      burst_group_id: string | null;
      retry_chain_id: string | null;
      retry_attempt: number;
      aborted_mid_response: number;
      started_offset_us: number;
      launch_skew_us: number | null;
      latency_us: number;
      status_code: number | null;
      network_error: string | null;
      request_method: string;
      request_url: string;
      request_headers_json: string;
      request_body_raw: string;
      response_headers_json: string | null;
      response_body_raw: string | null;
      signature_meta_json: string;
      created_at: string;
    }>;

    const deliveries: DeliveryRecord[] = dlvRows.map((d) => ({
      id: d.id,
      runId: d.run_id,
      pillarId: d.pillar_id,
      probeKind: d.probe_kind,
      probeLabel: d.probe_label,
      sequenceIndex: d.sequence_index,
      eventId: d.event_id,
      eventType: d.event_type,
      causalEntityId: d.causal_entity_id,
      causalSeq: d.causal_seq,
      expectedCausalSeq: d.expected_causal_seq,
      isOutOfOrder: d.is_out_of_order === 1,
      burstGroupId: d.burst_group_id,
      retryChainId: d.retry_chain_id,
      retryAttempt: d.retry_attempt,
      abortedMidResponse: d.aborted_mid_response === 1,
      startedOffsetUs: d.started_offset_us,
      launchSkewUs: d.launch_skew_us,
      latencyUs: d.latency_us,
      statusCode: d.status_code,
      networkError: d.network_error,
      requestMethod: d.request_method,
      requestUrl: d.request_url,
      requestHeaders: safeJsonParse<Record<string, string>>(d.request_headers_json),
      requestBodyRaw: d.request_body_raw,
      responseHeaders: d.response_headers_json
        ? safeJsonParse<Record<string, string>>(d.response_headers_json)
        : null,
      responseBodyRaw: d.response_body_raw,
      signatureMeta: safeJsonParse<SignatureMeta>(d.signature_meta_json),
      createdAt: d.created_at,
    }));

    return {
      run: {
        ...summary,
        config,
        error,
      },
      pillars,
      invariants,
      deliveries,
      stateProbeSnapshot,
      metrics,
    };
  }

  getDelivery(runId: string, deliveryId: string): DeliveryRecord | null {
    const detail = this.getRunDetail(runId);
    if (!detail) return null;
    return detail.deliveries.find((d) => d.id === deliveryId) ?? null;
  }

  deleteRun(runId: string): boolean {
    const result = this.db.prepare(`DELETE FROM runs WHERE id = ?`).run(runId);
    return Number(result.changes) > 0;
  }

  // ---------------------------------------------------------------------------
  // Inbox Capture CRUD + Ring-Buffer Eviction (SEC-11)
  // ---------------------------------------------------------------------------

  insertInboxCapture(input: InsertInboxCaptureInput): void {
    const sanitizedHeaders = redactHeaders(input.headers);
    this.db.exec('BEGIN');
    try {
      this.db
        .prepare(`
          INSERT INTO inbox_captures (
            id, channel, method, path, query_json, headers_json, raw_body,
            byte_length, content_type, detected_provider, source_ip, received_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `)
        .run(
          input.id,
          input.channel,
          input.method,
          input.path,
          JSON.stringify(input.query),
          JSON.stringify(sanitizedHeaders),
          input.rawBody,
          input.byteLength,
          input.contentType,
          input.detectedProvider,
          input.sourceIp,
          input.receivedAt
        );

      // Evict oldest per-channel beyond MAX_STORED_INBOX_PER_CHANNEL (100)
      this.db
        .prepare(`
          DELETE FROM inbox_captures
          WHERE channel = ? AND id NOT IN (
            SELECT id FROM inbox_captures WHERE channel = ? ORDER BY received_at DESC, rowid DESC LIMIT ?
          )
        `)
        .run(input.channel, input.channel, SECURITY_LIMITS.MAX_STORED_INBOX_PER_CHANNEL);

      // Evict oldest globally beyond MAX_STORED_INBOX_TOTAL (500)
      this.db
        .prepare(`
          DELETE FROM inbox_captures
          WHERE id NOT IN (
            SELECT id FROM inbox_captures ORDER BY received_at DESC, rowid DESC LIMIT ?
          )
        `)
        .run(SECURITY_LIMITS.MAX_STORED_INBOX_TOTAL);

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  listInboxCaptures(opts: { channel?: string; limit?: number } = {}): ListInboxResponse {
    const limit = Math.min(200, Math.max(1, opts.limit ?? 50));

    const channelRows = this.db
      .prepare(`
        SELECT channel, COUNT(*) AS cnt, MAX(received_at) AS latest
        FROM inbox_captures
        GROUP BY channel
        ORDER BY latest DESC
      `)
      .all() as unknown as Array<{ channel: string; cnt: number; latest: string }>;

    const channels: InboxChannelSummary[] = channelRows.map((c) => ({
      channel: c.channel,
      count: Number(c.cnt),
      latestReceivedAt: c.latest,
    }));

    const whereClause = opts.channel ? 'WHERE channel = ?' : '';
    const params: (string | number)[] = opts.channel ? [opts.channel] : [];

    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM inbox_captures ${whereClause}`)
      .get(...params) as { cnt: number };

    const captureRows = this.db
      .prepare(`
        SELECT id, channel, method, path, byte_length, content_type, detected_provider, received_at
        FROM inbox_captures
        ${whereClause}
        ORDER BY received_at DESC, rowid DESC
        LIMIT ?
      `)
      .all(...params, limit) as unknown as Array<{
      id: string;
      channel: string;
      method: string;
      path: string;
      byte_length: number;
      content_type: string | null;
      detected_provider: ProviderId | null;
      received_at: string;
    }>;

    const captures: InboxCaptureSummary[] = captureRows.map((r) => ({
      id: r.id,
      channel: r.channel,
      method: r.method,
      path: r.path,
      byteLength: r.byte_length,
      contentType: r.content_type,
      detectedProvider: r.detected_provider,
      receivedAt: r.received_at,
    }));

    return {
      channels,
      captures,
      total: Number(totalRow.cnt),
    };
  }

  getInboxCapture(id: string): InboxCaptureDetail | null {
    const row = this.db
      .prepare(`SELECT * FROM inbox_captures WHERE id = ?`)
      .get(id) as
      | {
          id: string;
          channel: string;
          method: string;
          path: string;
          query_json: string;
          headers_json: string;
          raw_body: string;
          byte_length: number;
          content_type: string | null;
          detected_provider: ProviderId | null;
          source_ip: string | null;
          received_at: string;
        }
      | undefined;

    if (!row) return null;

    let parsedJson: unknown | null = null;
    if (row.raw_body.trim().length > 0) {
      try {
        parsedJson = safeJsonParse<unknown>(row.raw_body);
      } catch {
        parsedJson = null;
      }
    }

    return {
      id: row.id,
      channel: row.channel,
      method: row.method,
      path: row.path,
      byteLength: row.byte_length,
      contentType: row.content_type,
      detectedProvider: row.detected_provider,
      receivedAt: row.received_at,
      query: safeJsonParse<Record<string, string>>(row.query_json),
      headers: safeJsonParse<Record<string, string>>(row.headers_json),
      rawBody: row.raw_body,
      parsedJson,
      sourceIp: row.source_ip,
    };
  }

  deleteInboxCapture(id: string): boolean {
    const res = this.db.prepare(`DELETE FROM inbox_captures WHERE id = ?`).run(id);
    return Number(res.changes) > 0;
  }
}
