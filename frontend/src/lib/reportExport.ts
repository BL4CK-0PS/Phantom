import type {
  Enrichment,
  Investigation,
  InvestigationGraph,
  PhantomEvent,
  RiskAssessment,
  SensorHealth,
} from './types';
import {
  EVIDENCE_LABELS,
  SENSOR_LABELS,
  SENSOR_STATUS_LABELS,
  eventCommand,
  eventHeadline,
  formatConfidence,
  formatDateTime,
  isTimeWindowMethod,
  qualityFlagItems,
} from './format';

export interface ReportSummaryItemInput {
  id: string;
  evidenceKind: 'observed' | 'inferred' | 'predicted';
  claim: string;
  supportingEventIds: string[];
  note?: string;
}

export interface AttackContextItemInput {
  tactic: string;
  evidenceKind: 'observed' | 'inferred' | 'predicted';
  source: string;
}

export interface InvestigationReportInput {
  investigation: Investigation;
  summaryItems: ReportSummaryItemInput[];
  attackContext: AttackContextItemInput[];
  graph: InvestigationGraph;
  events: PhantomEvent[];
  sensors: SensorHealth[];
  risk: RiskAssessment | null;
  enrichment: Enrichment | null;
  quarantinedCount: number;
  exportedAt?: string;
}

export interface GroundedInvestigationReport {
  schemaVersion: string;
  exportedAt: string;
  investigation: Investigation;
  summaryItems: ReportSummaryItemInput[];
  attackContext: AttackContextItemInput[];
  riskAssessment: {
    score: number | null;
    level: string | null;
    rulesVersion?: string;
    assessedAt?: string;
    rules: RiskAssessment['rules'];
  } | null;
  confidenceAssessment: {
    value: number | null;
    tier?: string | null;
    factors: string[];
  } | null;
  correlationQuality: {
    strongLinkCount: number;
    timeWindowLinkCount: number;
    links: Array<{
      id: string;
      relation: string;
      method: string;
      confidence: number;
      supportingEventIds: string[];
      limitations?: string;
    }>;
  };
  events: Array<{
    id: string;
    timestamp: string;
    evidenceType: PhantomEvent['evidenceType'];
    eventType: PhantomEvent['eventType'];
    headline: string;
    command?: string;
    sensor: PhantomEvent['source'];
    provenance: PhantomEvent['provenance'];
    qualityFlags: ReturnType<typeof qualityFlagItems>;
  }>;
  enrichmentContext: Enrichment | null;
  sensorHealth: SensorHealth[];
  quarantinedCount: number;
}

export function buildGroundedReport(input: InvestigationReportInput): GroundedInvestigationReport {
  const correlationLinks = input.graph.edges
    .filter((edge) => typeof edge.method === 'string' && typeof edge.confidence === 'number')
    .map((edge) => ({
      id: edge.id,
      relation: edge.relation,
      method: edge.method!,
      confidence: edge.confidence!,
      supportingEventIds: edge.supportingEventIds,
      limitations: edge.limitations,
    }));

  const strongLinkCount = correlationLinks.filter(
    (link) => !isTimeWindowMethod(link.method),
  ).length;
  const timeWindowLinkCount = correlationLinks.filter((link) =>
    isTimeWindowMethod(link.method),
  ).length;

  return {
    schemaVersion: '1.0',
    exportedAt: input.exportedAt ?? new Date().toISOString(),
    investigation: input.investigation,
    summaryItems: input.summaryItems,
    attackContext: input.attackContext,
    riskAssessment: input.risk
      ? {
          score: input.risk.score,
          level: input.risk.level,
          rulesVersion: input.risk.rulesVersion,
          assessedAt: input.risk.assessedAt,
          rules: input.risk.rules,
        }
      : null,
    confidenceAssessment: input.risk
      ? {
          value: input.risk.confidence,
          tier: input.risk.confidenceTier ?? null,
          factors: input.risk.confidenceFactors ?? [],
        }
      : null,
    correlationQuality: {
      strongLinkCount,
      timeWindowLinkCount,
      links: correlationLinks,
    },
    events: input.events.map((event) => ({
      id: event.id,
      timestamp: event.timestamp,
      evidenceType: event.evidenceType,
      eventType: event.eventType,
      headline: eventHeadline(event),
      command: eventCommand(event),
      sensor: event.source,
      provenance: event.provenance,
      qualityFlags: qualityFlagItems(event.quality),
    })),
    enrichmentContext: input.enrichment,
    sensorHealth: input.sensors,
    quarantinedCount: input.quarantinedCount,
  };
}

function sanitizeInline(value: string): string {
  return value.replace(/[\r\n\t]+/g, ' ').replace(/\|/g, '\\|');
}

/**
 * Formats an evidence-grounded Markdown report. Keeps observed, inferred and
 * predicted labels explicit, keeps risk and confidence separate, and presents
 * MISP enrichment as context rather than evidence.
 */
export function formatReportMarkdown(input: InvestigationReportInput): string {
  const report = buildGroundedReport(input);
  const lines: string[] = [
    `# PHANTOM Investigation Report: ${sanitizeInline(report.investigation.title)}`,
    '',
    `- **Investigation ID:** \`${report.investigation.id}\``,
    `- **Status:** ${report.investigation.status}`,
    `- **Updated:** ${formatDateTime(report.investigation.updatedAt)}`,
    `- **Exported:** ${formatDateTime(report.exportedAt)}`,
    '',
    '## Evidence-Grounded Summary',
    '',
  ];

  if (report.summaryItems.length === 0) {
    lines.push('No summary claims recorded.');
  } else {
    for (const item of report.summaryItems) {
      lines.push(
        `- **[${EVIDENCE_LABELS[item.evidenceKind]}]** ${sanitizeInline(item.claim)} (supporting: ${item.supportingEventIds.map((id) => `\`${id}\``).join(', ') || 'none'})`,
      );
      if (item.note) {
        lines.push(`  - Note: ${sanitizeInline(item.note)}`);
      }
    }
  }

  lines.push('', '## Risk & Confidence (Reported Separately)', '');
  if (!report.riskAssessment || !report.confidenceAssessment) {
    lines.push('No risk or confidence assessment has been computed yet.');
  } else {
    lines.push(
      `- **Risk:** ${report.riskAssessment.level ?? 'not assessed'} (score: ${report.riskAssessment.score ?? 'n/a'}${report.riskAssessment.rulesVersion ? `, ruleset: ${report.riskAssessment.rulesVersion}` : ''})`,
    );
    for (const rule of report.riskAssessment.rules) {
      lines.push(
        `  - \`${rule.ruleId ?? 'rule'}\`: ${sanitizeInline(rule.rule)} (+${rule.points ?? 0} pts; evidence: ${rule.evidenceIds.map((id) => `\`${id}\``).join(', ')})`,
      );
    }
    const confValue =
      report.confidenceAssessment.value === null
        ? 'not reported'
        : formatConfidence(report.confidenceAssessment.value);
    lines.push(`- **Confidence:** ${confValue}`);
    for (const factor of report.confidenceAssessment.factors) {
      lines.push(`  - ${sanitizeInline(factor)}`);
    }
  }

  lines.push('', '## ATT&CK Context', '');
  if (report.attackContext.length === 0) {
    lines.push('No ATT&CK context attached to events in this investigation.');
  } else {
    for (const item of report.attackContext) {
      lines.push(
        `- **[${EVIDENCE_LABELS[item.evidenceKind]}]** ${sanitizeInline(item.tactic)} — source: ${sanitizeInline(item.source)}`,
      );
    }
  }

  lines.push('', '## Correlation Quality', '');
  lines.push(
    `- Strong links: ${report.correlationQuality.strongLinkCount}`,
    `- Time-window links: ${report.correlationQuality.timeWindowLinkCount}`,
  );
  for (const link of report.correlationQuality.links) {
    lines.push(
      `- \`${link.id}\` (${link.relation}, method \`${link.method}\`, ${formatConfidence(link.confidence)}): supporting ${link.supportingEventIds.map((id) => `\`${id}\``).join(', ')}${link.limitations ? ` — Limitation: ${sanitizeInline(link.limitations)}` : ''}`,
    );
  }

  lines.push('', '## Evidence Timeline & Provenance', '');
  if (report.events.length === 0) {
    lines.push('No events in investigation.');
  } else {
    lines.push('| Timestamp | Evidence Type | Event | Sensor | Raw Ref | Quality |');
    lines.push('|---|---|---|---|---|---|');
    for (const ev of report.events) {
      const qualityText =
        ev.qualityFlags.length > 0
          ? ev.qualityFlags.map((f) => (f.detail ? `${f.label}: ${f.detail}` : f.label)).join('; ')
          : 'ok';
      lines.push(
        `| ${formatDateTime(ev.timestamp)} | ${EVIDENCE_LABELS[ev.evidenceType]} | ${sanitizeInline(ev.headline)} (\`${ev.id}\`) | ${SENSOR_LABELS[ev.sensor.sensor]} (\`${ev.sensor.sensorId}\`) | \`${ev.provenance.rawEventRef}\` | ${sanitizeInline(qualityText)} |`,
      );
    }
  }

  lines.push('', '## Enrichment Context (Not Evidence)', '');
  if (!report.enrichmentContext) {
    lines.push('No enrichment context attached.');
  } else {
    lines.push(
      `- Provider: ${report.enrichmentContext.provider}`,
      `- Matched: ${report.enrichmentContext.matched ? 'yes' : 'no'}`,
      `- MISP events: ${report.enrichmentContext.mispEventIds.join(', ') || 'none'}`,
      `- Tags: ${report.enrichmentContext.tags.join(', ') || 'none'}`,
    );
  }

  lines.push('', '## Sensor Health & Ingestion Quality', '');
  lines.push(`- Quarantined inputs (24h): ${report.quarantinedCount}`);
  for (const sensor of report.sensorHealth) {
    lines.push(
      `- ${SENSOR_LABELS[sensor.sensor]} (\`${sensor.sensorId}\`): ${SENSOR_STATUS_LABELS[sensor.status]}${sensor.lastSeen ? ` (last seen ${formatDateTime(sensor.lastSeen)})` : ''}`,
    );
  }

  return `${lines.join('\n')}\n`;
}

export function triggerFileDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
