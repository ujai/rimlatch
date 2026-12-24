import { RULES } from "./rules.js";
import type { Finding, Report } from "./types.js";

export const VERSION = "0.1.2";
export const FORMATS = ["text", "markdown", "sarif", "json"] as const;
export type Format = (typeof FORMATS)[number];

const HOMEPAGE = "https://github.com/ujai/rimlatch";

function summary(report: Report): string {
  const open = report.findings.filter((f) => !f.suppressed);
  const blocking = open.filter((f) => f.severity === "block").length;
  const suppressed = report.findings.length - open.length;
  const scope = report.probe
    ? `probe of ${report.probe.finalUrl}`
    : report.ratchet
      ? `ratchet vs ${report.base}`
      : report.base
        ? `no lockfile at ${report.base}: ratchet skipped`
        : "no --base: ratchet skipped";
  return `${blocking} blocking, ${open.length - blocking} for review, ${suppressed} suppressed (${scope})`;
}

const label = (f: Finding): string => (f.suppressed ? "suppressed" : f.severity);

function text(report: Report): string {
  const lines = report.findings.map((f) => {
    const note = f.suppressed ? ` [suppressed until ${f.suppressed.expires}: ${f.suppressed.reason}]` : "";
    return `${label(f).toUpperCase().padEnd(10)} ${f.rule.padEnd(9)} ${f.target}\n           ${f.message}${note}`;
  });
  return [`rimlatch: ${report.status.toUpperCase()} - ${summary(report)}`, ...lines].join("\n") + "\n";
}

const cell = (value: string): string => value.replaceAll("|", "\\|").replaceAll("\n", " ");

function markdown(report: Report): string {
  const icon = { pass: "✅", review: "🟡", block: "❌" }[report.status];
  const lines = [`## ${icon} rimlatch: ${report.status}`, "", summary(report), ""];
  if (report.findings.length > 0) {
    lines.push("| Severity | Rule | Target | Finding |", "| --- | --- | --- | --- |");
    for (const f of report.findings) {
      const note = f.suppressed ? ` _(suppressed until ${f.suppressed.expires}: ${f.suppressed.reason})_` : "";
      lines.push(`| ${label(f)} | \`${f.rule}\` | \`${cell(f.target)}\` | ${cell(f.message)}${cell(note)} |`);
    }
    lines.push("");
  }
  return lines.join("\n");
}

function sarif(report: Report): string {
  const ruleIds = Object.keys(RULES);
  return `${JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "rimlatch",
              version: VERSION,
              informationUri: HOMEPAGE,
              rules: ruleIds.map((id) => ({
                id,
                shortDescription: { text: RULES[id].title },
                defaultConfiguration: { level: RULES[id].severity === "block" ? "error" : "warning" },
              })),
            },
          },
          results: report.findings.map((f) => ({
            ruleId: f.rule,
            ruleIndex: ruleIds.indexOf(f.rule),
            level: f.severity === "block" ? "error" : "warning",
            message: { text: `${f.target}: ${f.message}` },
            ...(f.file ? { locations: [{ physicalLocation: { artifactLocation: { uri: f.file, uriBaseId: "%SRCROOT%" } } }] } : {}),
            ...(f.suppressed ? { suppressions: [{ kind: "external", justification: f.suppressed.reason }] } : {}),
          })),
        },
      ],
    },
    null,
    2,
  )}\n`;
}

export function formatReport(report: Report, format: Format): string {
  switch (format) {
    case "text":
      return text(report);
    case "markdown":
      return markdown(report);
    case "sarif":
      return sarif(report);
    case "json":
      return `${JSON.stringify(report, null, 2)}\n`;
  }
}
