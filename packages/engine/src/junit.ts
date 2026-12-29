import {
  PILLAR_SPECS_BY_ID,
  type CurlReproducerResponse,
  type DeliveryRecord,
  type RunDetail,
} from '@hookanvil/shared';
import { isSensitiveHeader, shellQuote } from './security.js';

function escapeXml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/**
 * Generates CI-compatible JUnit XML with one <testsuite> per pillar and
 * one <testcase> per invariant (CONTRACTS.md Section 3.2).
 * Never includes raw signing secrets or sensitive auth headers.
 */
export function generateJUnitXml(detail: RunDetail): string {
  const totalTimeSec = ((detail.run.durationMs ?? 0) / 1000).toFixed(3);
  const totalTests = detail.invariants.length;
  const totalFailures = detail.invariants.filter((i) => i.status === 'fail').length;
  const totalSkipped = detail.invariants.filter((i) => i.status === 'skip').length;

  const lines: string[] = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="hookanvil" tests="${totalTests}" failures="${totalFailures}" skipped="${totalSkipped}" time="${totalTimeSec}">`,
  ];

  for (const pillar of detail.pillars) {
    const pillarInvs = detail.invariants.filter((i) => i.pillarId === pillar.pillarId);
    const pillarFailures = pillarInvs.filter((i) => i.status === 'fail').length;
    const pillarSkipped = pillarInvs.filter((i) => i.status === 'skip').length;
    const pillarSpec = PILLAR_SPECS_BY_ID[pillar.pillarId];
    const suiteName = `${pillar.pillarId} (${pillarSpec.name})`;

    lines.push(
      `  <testsuite name="${escapeXml(suiteName)}" tests="${pillarInvs.length}" failures="${pillarFailures}" skipped="${pillarSkipped}" timestamp="${escapeXml(detail.run.createdAt)}">`
    );

    for (const inv of pillarInvs) {
      const className = `hookanvil.${inv.pillarId}`;
      const caseName = `${inv.invariantId}: ${inv.title}`;
      if (inv.status === 'pass') {
        lines.push(`    <testcase classname="${escapeXml(className)}" name="${escapeXml(caseName)}" />`);
      } else if (inv.status === 'skip') {
        lines.push(`    <testcase classname="${escapeXml(className)}" name="${escapeXml(caseName)}">`);
        lines.push(`      <skipped message="${escapeXml(inv.actual)}" />`);
        lines.push(`    </testcase>`);
      } else if (inv.status === 'warn') {
        lines.push(`    <testcase classname="${escapeXml(className)}" name="${escapeXml(caseName)}">`);
        lines.push(`      <system-out>${escapeXml(`WARN: Expected ${inv.expected}; Actual ${inv.actual}`)}</system-out>`);
        lines.push(`    </testcase>`);
      } else {
        const failureMsg = `Expected ${inv.expected}; got ${inv.actual}`;
        const bodyLines = [
          `Invariant: ${inv.invariantId} (${inv.title})`,
          `Expected: ${inv.expected}`,
          `Actual: ${inv.actual}`,
          ...(inv.remediation ? [`Remediation: ${inv.remediation}`] : []),
          `Run ID: ${detail.run.id} | Seed: ${detail.run.seed} | Provider: ${detail.run.provider}`,
        ].join('\n');
        lines.push(`    <testcase classname="${escapeXml(className)}" name="${escapeXml(caseName)}">`);
        lines.push(
          `      <failure message="${escapeXml(failureMsg)}" type="InvariantFailure">${escapeXml(bodyLines)}</failure>`
        );
        lines.push(`    </testcase>`);
      }
    }

    lines.push('  </testsuite>');
  }

  lines.push('</testsuites>');
  return `${lines.join('\n')}\n`;
}

/**
 * Generates a strictly POSIX single-quote escaped `curl` command reproducing the exact
 * wire delivery without ever emitting raw secrets or sensitive auth tokens (SEC-07).
 */
export function generateSafeCurlReproducer(
  runId: string,
  delivery: DeliveryRecord,
  includeSecretPlaceholder = true
): CurlReproducerResponse {
  const parts: string[] = [
    `curl -i -X ${shellQuote(delivery.requestMethod)} ${shellQuote(delivery.requestUrl)}`,
  ];

  const notes: string[] = [];
  if (includeSecretPlaceholder) {
    notes.push(
      'Signature header uses the exact computed MAC from this delivery. Raw signing secret is redacted ($HOOKANVIL_SECRET / $WEBHOOK_SECRET).'
    );
  }

  let redactedAnyAuth = false;
  for (const [name, value] of Object.entries(delivery.requestHeaders)) {
    if (isSensitiveHeader(name) || value === '[REDACTED]') {
      redactedAnyAuth = true;
      parts.push(`  -H ${shellQuote(`${name}: [REDACTED]`)}`);
    } else {
      parts.push(`  -H ${shellQuote(`${name}: ${value}`)}`);
    }
  }

  if (redactedAnyAuth) {
    notes.push(
      'Sensitive authentication headers were replaced with [REDACTED]. Supply $TARGET_AUTH_HEADER manually if required.'
    );
  }

  if (delivery.requestBodyRaw.length > 0) {
    parts.push(`  --data-raw ${shellQuote(delivery.requestBodyRaw)}`);
  }

  return {
    runId,
    deliveryId: delivery.id,
    command: parts.join(' \\\n'),
    notes,
  };
}
