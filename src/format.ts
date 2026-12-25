import { stripVTControlCharacters } from "node:util";
import { RULES } from "./rules.js";
import type { Finding, Report } from "./types.js";

export const VERSION = "0.3.1";
export const FORMATS = ["text", "markdown", "sarif", "json"] as const;
export type Format = (typeof FORMATS)[number];

const HOMEPAGE = "https://github.com/ujai/rimlatch";

/** Bidi controls reorder what a reader sees (U+061C, U+200E, U+200F, U+202A-U+202E, U+2066-U+2069): dropped outright. */
const BIDI = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
/** Control characters and the Unicode line and paragraph separators, each of which can start a new line: one space. */
const BREAKS = /[\x00-\x1f\x7f-\x9f\u2028\u2029]/g;
const clean = (value: string): string => stripVTControlCharacters(value).replace(BREAKS, " ").replace(BIDI, "");

/** Characters that end a table cell or code span, or open HTML, an entity or a link. */
const STRUCTURE = /[\\|`<>&[\]]/g;
/** The same, plus emphasis, strikethrough and `@`: none of them is inert in running text. */
const INLINE = /[\\|`<>&[\]*_~@]/g;
/** A numeric entity; `@` is also followed by a zero-width space, since a mention is linked after entities are decoded. */
const entity = (c: string): string => (c === "@" ? "&#64;&#8203;" : `&#${c.charCodeAt(0)};`);
const cell = (value: string): string => clean(value).replace(INLINE, entity);

/** A code span when nothing in `value` could end one early, where emphasis and mentions are inert; escaped `<code>` otherwise. */
function code(value: string): string {
  const intact = value !== "" && clean(value).replace(STRUCTURE, entity) === value;
  return intact ? `\`${value}\`` : `<code>${cell(value)}</code>`;
}

function summary(report: Report, escape: (s: string) => string): string {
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
  return `${blocking} blocking, ${open.length - blocking} for review, ${suppressed} suppressed (${escape(scope)})`;
}

const label = (f: Finding): string => (f.suppressed ? "suppressed" : f.severity);

function text(report: Report): string {
  const lines = report.findings.map((f) => {
    const note = f.suppressed ? ` [suppressed until ${f.suppressed.expires}: ${f.suppressed.reason}]` : "";
    return `${label(f).toUpperCase().padEnd(10)} ${clean(f.rule).padEnd(9)} ${clean(f.target)}\n           ${clean(f.message + note)}`;
  });
  return [`rimlatch: ${report.status.toUpperCase()} - ${summary(report, clean)}`, ...lines].join("\n") + "\n";
}

function markdown(report: Report): string {
  const icon = { pass: "✅", review: "🟡", block: "❌" }[report.status];
  const lines = [`## ${icon} rimlatch: ${report.status}`, "", summary(report, cell), ""];
  if (report.findings.length > 0) {
    lines.push("| Severity | Rule | Target | Finding |", "| --- | --- | --- | --- |");
    for (const f of report.findings) {
      const note = f.suppressed ? ` _(suppressed until ${cell(f.suppressed.expires)}: ${cell(f.suppressed.reason)})_` : "";
      lines.push(`| ${label(f)} | ${code(f.rule)} | ${code(f.target)} | ${cell(f.message)}${note} |`);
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
            message: { text: clean(`${f.target}: ${f.message}`) },
            ...(f.file ? { locations: [{ physicalLocation: { artifactLocation: { uri: f.file.split("/").map(encodeURIComponent).join("/"), uriBaseId: "%SRCROOT%" } } }] } : {}),
            ...(f.suppressed ? { suppressions: [{ kind: "external", justification: clean(f.suppressed.reason) }] } : {}),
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
