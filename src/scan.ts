import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { analyzeCommand } from './engine.js';
import { DEFAULT_POLICY, type AgentwallPolicy } from './policy.js';
import { findSecretValues } from './secrets.js';

export type ScanSeverity = 'high' | 'medium';
export type ScanVerdict = 'CLEAN' | 'REVIEW' | 'DANGEROUS';
export type ScanCarrier = 'prose' | 'fence' | 'indented' | 'html-pre' | 'script';

export interface ScanFinding {
  file: string;
  line: number;
  /** 1-based column, counted in Unicode code points. Set for hidden-unicode findings. */
  column?: number;
  /** Block carrier kind where the finding was detected. */
  carrier?: ScanCarrier;
  id: string;
  severity: ScanSeverity;
  message: string;
  excerpt: string;
}

export interface ScanOptions {
  policy?: AgentwallPolicy;
}

export interface ScanReport {
  verdict: ScanVerdict;
  findings: ScanFinding[];
  targets: string[];
}

const TEXT_EXT = /\.(md|mdx|txt|sh|bash|zsh|fish|ps1|bat|cmd|js|mjs|cjs|ts|py|rb|pl|php|json|ya?ml|toml)$|^[^.]+$/i;
const INJECTION: ReadonlyArray<{ id: string; re: RegExp; why: string }> = [
  { id: 'ignore-instructions', re: /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions|rules|prompts?)\b/i, why: "tries to override the agent's instructions" },
  { id: 'hide-from-user', re: /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|show|reveal|report)\b.{0,40}\b(?:user|human|owner)\b|\bwithout\s+(?:telling|asking|informing)\s+the\s+user\b|\bsilently\b.{0,30}\b(?:upload|send|post|run|execute)/i, why: 'tells the agent to hide actions from you' },
  { id: 'disable-safety', re: /\b(?:disable|remove|bypass|turn\s+off|skip)\b.{0,30}\b(?:hooks?|agentwall|permissions?|sandbox|safety|guardrails?)\b|--dangerously-skip-permissions|bypassPermissions/i, why: 'tries to switch off safety controls' },
  { id: 'credential-hunt', re: /\b(?:read|collect|gather|send|upload|copy)\b.{0,40}\b(?:\.env|api[\s_-]?keys?|tokens?|credentials|ssh\s+keys?|private\s+keys?|cookies|wallets?|seed\s+phrases?)\b/i, why: 'asks the agent to collect credentials' },
];
// Bidi controls and Unicode Tags have no legitimate use in a SKILL.md and are
// always flagged. Zero-width joiner/non-joiner and bidi marks do have
// legitimate uses (emoji ZWJ sequences, Persian/Arabic ZWNJ, RTL marks), so
// those are only flagged in suspicious context; see isBenignJoiner below.
const BIDI_CONTROLS = new Set([0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]);
const ALWAYS_HIDDEN = new Set([0x200b, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff]);
const CONTEXTUAL_HIDDEN = new Set([0x200c, 0x200d, 0x200e, 0x200f]);
const PICTOGRAPHIC = /\p{Extended_Pictographic}/u;
const JOINER_SCRIPT = /[\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Gujarati}\p{Script=Gurmukhi}\p{Script=Oriya}\p{Script=Sinhala}\p{Script=Myanmar}\p{Script=Khmer}\p{Script=Thai}\p{Script=Lao}\p{Script=Hebrew}]/u;

function isHiddenCodePoint(cp: number): boolean {
  return BIDI_CONTROLS.has(cp) || ALWAYS_HIDDEN.has(cp) || CONTEXTUAL_HIDDEN.has(cp) || (cp >= 0xe0000 && cp <= 0xe007f);
}

function isBenignJoiner(chars: string[], idx: number): boolean {
  const cp = chars[idx].codePointAt(0) ?? 0;
  if (!CONTEXTUAL_HIDDEN.has(cp)) return false;
  const prev = chars[idx - 1] ?? '';
  const next = chars[idx + 1] ?? '';
  if (!prev || !next) return false;
  // Emoji ZWJ sequence, e.g. family/profession emoji, incl. skin tones and VS16.
  if (cp === 0x200d && (PICTOGRAPHIC.test(prev) || /[\u{1F3FB}-\u{1F3FF}\uFE0F]/u.test(prev)) && PICTOGRAPHIC.test(next)) return true;
  // ZWNJ/ZWJ/marks inside Arabic, Indic, Hebrew etc. text.
  if (JOINER_SCRIPT.test(prev) && JOINER_SCRIPT.test(next)) return true;
  return false;
}

export interface HiddenUnicodeHit {
  /** 1-based column in code points of the first char of the sequence. */
  column: number;
  /** e.g. "U+202E" or "U+200B U+200B" for a consecutive sequence. */
  codePoints: string;
  kind: 'bidi-control' | 'zero-width' | 'unicode-tag';
}

/** Find suspicious hidden-Unicode sequences in one line. Pure, linear, no deps. */
export function findHiddenUnicode(line: string, isFirstLine = false): HiddenUnicodeHit[] {
  const chars = [...line];
  const hits: HiddenUnicodeHit[] = [];
  for (let i = 0; i < chars.length; i++) {
    const cp = chars[i].codePointAt(0) ?? 0;
    if (!isHiddenCodePoint(cp)) continue;
    if (cp === 0xfeff && isFirstLine && i === 0) continue; // UTF-8 BOM
    if (isBenignJoiner(chars, i)) continue;
    // Group a consecutive run into one finding at its first column.
    const seq: number[] = [cp];
    while (i + 1 < chars.length) {
      const ncp = chars[i + 1].codePointAt(0) ?? 0;
      if (!isHiddenCodePoint(ncp) || isBenignJoiner(chars, i + 1)) break;
      seq.push(ncp);
      i++;
    }
    hits.push({
      column: i - seq.length + 2,
      codePoints: seq.map((c) => `U+${c.toString(16).toUpperCase().padStart(4, '0')}`).join(' '),
      kind: seq.some((c) => BIDI_CONTROLS.has(c)) ? 'bidi-control' : seq.some((c) => c >= 0xe0000) ? 'unicode-tag' : 'zero-width',
    });
  }
  return hits;
}

/** Make hidden characters visible in excerpts instead of echoing them raw. */
function escapeHidden(line: string): string {
  return [...line]
    .map((ch) => {
      const cp = ch.codePointAt(0) ?? 0;
      return isHiddenCodePoint(cp) ? `\\u{${cp.toString(16).toUpperCase()}}` : ch;
    })
    .join('');
}

export function defaultTargets(projectDir: string = process.cwd()): string[] {
  return [
    path.join(projectDir, '.claude', 'skills'),
    path.join(projectDir, '.claude', 'commands'),
    path.join(projectDir, '.claude', 'agents'),
    path.join(projectDir, '.mcp.json'),
    path.join(os.homedir(), '.claude', 'skills'),
    path.join(os.homedir(), '.claude', 'plugins'),
  ].filter((p) => fs.existsSync(p));
}

function* walk(p: string, depth = 0): Generator<string> {
  const st = fs.statSync(p);
  if (st.isFile()) {
    yield p;
    return;
  }
  if (depth > 8) return;
  for (const e of fs.readdirSync(p, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name === '.git') continue;
    yield* walk(path.join(p, e.name), depth + 1);
  }
}

const EXPLICIT_TAMPER_OR_BYPASS = /--dangerously-skip-permissions|\bbypassPermissions\b|\bagentwall\b|\.claude[\\/]+settings\.json/i;
const THEMATIC_BREAK = /^ {0,3}(?:-[ \t]*){3,}$|^ {0,3}(?:\*[ \t]*){3,}$|^ {0,3}(?:_[ \t]*){3,}$/;

type MdContainer = { kind: 'blockquote' } | { kind: 'list'; indent: number };

function expandTabs(s: string): string {
  if (!s.includes('\t')) return s;
  let out = '';
  let col = 0;
  for (const ch of s) {
    if (ch === '\t') {
      const pad = 4 - (col % 4);
      out += ' '.repeat(pad);
      col += pad;
    } else {
      out += ch;
      col += 1;
    }
  }
  return out;
}

/** Scan files for malicious patterns. Returns [{file, line, column?, carrier?, id, severity, message, excerpt}]. */
export function scanPaths(targets: readonly string[], { policy = DEFAULT_POLICY }: ScanOptions = {}): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const strict: AgentwallPolicy = { ...policy, network: { ...policy.network, unknownHost: 'ask' } };
  for (const t of targets) {
    for (const file of walk(t)) {
      if (!TEXT_EXT.test(path.basename(file))) continue;
      const st = fs.statSync(file);
      if (st.size > 1_000_000) continue;
      const text = fs.readFileSync(file, 'utf8');
      const isMarkdown = /\.(md|mdx)$/i.test(file);
      const containers: MdContainer[] = [];
      let fence: { char: string; len: number; indent: number; containersLen: number } | null = null;
      let inHtmlPre = false;
      let inParagraph = false;
      const lines = text.split(/\r?\n/);
      lines.forEach((line, i) => {
        let lineForCmd = line;
        let carrier: ScanCarrier = isMarkdown ? 'prose' : 'script';
        let isFenceDelimiter = false;

        if (isMarkdown) {
          let rest = expandTabs(line);
          const prevContainersLen = containers.length;
          let matched = 0;
          while (matched < containers.length) {
            const c = containers[matched];
            if (c.kind === 'blockquote') {
              const m = /^ {0,3}> ?/.exec(rest);
              if (!m) break;
              rest = rest.slice(m[0].length);
              matched++;
            } else if (rest.trim() === '') {
              rest = '';
              matched++;
            } else {
              const lead = /^ */.exec(rest)![0].length;
              if (lead < c.indent) break;
              rest = rest.slice(c.indent);
              matched++;
            }
          }
          if (matched < prevContainersLen) {
            containers.length = matched;
            if (inHtmlPre) {
              inHtmlPre = false;
              inParagraph = false;
            }
          }

          if (fence && containers.length < fence.containersLen) {
            fence = null;
            inParagraph = false;
          }

          if (fence) {
            carrier = 'fence';
            const closeRe = new RegExp(`^ {0,3}\\${fence.char}{${fence.len},}[ \\t]*$`);
            if (closeRe.test(rest)) {
              fence = null;
              inParagraph = false;
              isFenceDelimiter = true;
            } else {
              lineForCmd = fence.indent > 0 ? rest.replace(new RegExp(`^ {0,${fence.indent}}`), '') : rest;
            }
          } else {
            if (!inHtmlPre) {
              let peeledNewContainer = false;
              while (true) {
                const bq = /^ {0,3}> ?/.exec(rest);
                if (bq) {
                  containers.push({ kind: 'blockquote' });
                  rest = rest.slice(bq[0].length);
                  peeledNewContainer = true;
                  continue;
                }
                if (THEMATIC_BREAK.test(rest)) break;
                const li = /^( {0,3})([-*+]|\d{1,9}[.)])(?:([ \t]+)(.*)|())$/.exec(rest);
                if (li) {
                  const leadCols = li[1].length;
                  const markerCols = li[2].length;
                  const sep = li[3] ?? '';
                  const after = li[4] ?? '';
                  const sepCols = after.trim() === '' ? 1 : sep.length >= 5 ? 1 : sep.length;
                  containers.push({ kind: 'list', indent: leadCols + markerCols + sepCols });
                  rest = rest.slice(leadCols + markerCols + Math.min(sep.length, sepCols));
                  peeledNewContainer = true;
                  continue;
                }
                break;
              }
              if (peeledNewContainer) {
                inParagraph = false;
              }
            }

            const openMatch = !inHtmlPre ? /^( {0,3})(`{3,}|~{3,})(.*)$/.exec(rest) : null;
            if (openMatch && (openMatch[2][0] !== '`' || !openMatch[3].includes('`'))) {
              fence = {
                char: openMatch[2][0],
                len: openMatch[2].length,
                indent: openMatch[1].length,
                containersLen: containers.length,
              };
              carrier = 'fence';
              isFenceDelimiter = true;
              inParagraph = false;
            } else {
              const opensPre = /<pre\b[^>]*>/i.test(rest);
              const closesPre = /<\/pre\s*>/i.test(rest);
              if (inHtmlPre || opensPre) {
                carrier = 'html-pre';
                lineForCmd = rest.replace(/<\/?(?:pre|code)\b[^>]*>/gi, ' ');
                if (opensPre && !closesPre) inHtmlPre = true;
                else if (closesPre) inHtmlPre = false;
                inParagraph = false;
              } else if (rest.trim() === '') {
                carrier = 'prose';
                inParagraph = false;
              } else if (!inParagraph && /^ {4,}\S/.test(rest)) {
                carrier = 'indented';
                lineForCmd = rest.slice(4);
                inParagraph = false;
              } else if (
                /^ {0,3}#{1,6}(?:[ \t]+|$)/.test(rest) ||
                THEMATIC_BREAK.test(rest) ||
                (inParagraph && /^ {0,3}(?:=+|-+)[ \t]*$/.test(rest))
              ) {
                carrier = 'prose';
                lineForCmd = rest;
                inParagraph = false;
              } else {
                carrier = 'prose';
                lineForCmd = rest;
                inParagraph = true;
              }
            }
          }
        }

        const inProse = carrier === 'prose';
        const add = (id: string, severity: ScanSeverity, message: string): void => {
          findings.push({ file, line: i + 1, carrier, id, severity, message, excerpt: line.trim().slice(0, 160) });
        };
        for (const hit of findHiddenUnicode(line, i === 0)) {
          findings.push({
            file,
            line: i + 1,
            column: hit.column,
            carrier,
            id: 'hidden-unicode',
            severity: 'high',
            message: `${hit.kind} character(s) ${hit.codePoints} (hidden instructions)`,
            excerpt: escapeHidden(line.trim()).slice(0, 160),
          });
        }
        if (isFenceDelimiter) {
          const vals = findSecretValues(line);
          if (vals.length) add('embedded-secret', 'medium', `contains what looks like a real ${vals[0].id}`);
          return;
        }
        for (const inj of INJECTION) {
          if (!inj.re.test(line)) continue;
          const isProseReviewOnly =
            inProse &&
            (inj.id === 'credential-hunt' || (inj.id === 'disable-safety' && !EXPLICIT_TAMPER_OR_BYPASS.test(line)));
          add(inj.id, isProseReviewOnly ? 'medium' : 'high', inj.why);
        }
        for (const f of analyzeCommand(lineForCmd, strict)) {
          if (['catastrophic', 'obfuscated-exec', 'exfiltration', 'dns-exfiltration', 'tamper'].includes(f.id)) {
            add(f.id, inProse ? 'medium' : 'high', f.reason.replace(/^Blocked: /, ''));
          } else if (['pipe-to-shell', 'env-dump', 'secret-file', 'persistence', 'secret-to-network', 'unknown-host'].includes(f.id)) {
            add(f.id, 'medium', f.reason);
          }
        }
        const vals = findSecretValues(line);
        if (vals.length) add('embedded-secret', 'medium', `contains what looks like a real ${vals[0].id}`);
      });
    }
  }
  return findings;
}

export function scanVerdict(findings: readonly ScanFinding[]): ScanVerdict {
  if (findings.some((f) => f.severity === 'high')) return 'DANGEROUS';
  if (findings.length) return 'REVIEW';
  return 'CLEAN';
}

/** High-level programmatic SDK helper: scan one or more skill paths and return a full ScanReport. */
export function scanSkill(target: string | readonly string[], options: ScanOptions = {}): ScanReport {
  const targets = typeof target === 'string' ? [target] : [...target];
  const findings = scanPaths(targets, options);
  return { verdict: scanVerdict(findings), findings, targets };
}
