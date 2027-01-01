import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { evaluate, type ToolCall, type ToolInput } from './engine.js';
import { installHooks, wrapMcp, settingsPath } from './install.js';
import { color, formatEntry, logFile, readLog, type ColorPalette } from './log.js';
import { DEFAULT_POLICY, loadPolicy } from './policy.js';
import { defaultTargets, scanPaths, scanVerdict } from './scan.js';
import { redactSecrets } from './secrets.js';

export interface WizardOptions {
  cwd?: string;
  tty?: boolean;
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
}

export interface RunDemoOptions {
  c: ColorPalette;
  cwd: string;
  output?: NodeJS.WritableStream;
}

interface DemoScenario {
  title: string;
  calls: Array<{
    note?: string;
    tool_name: string;
    tool_input: ToolInput;
  }>;
}

export const WIZARD_MENU_LINES: readonly string[] = [
  '1) Protect Claude Code & MCP servers automatically (install)',
  '2) Watch a safe live attack simulation (demo)',
  '3) Test if a command or file path is safe (check)',
  '4) Audit installed skills, commands & .mcp.json (scan)',
  '5) View protection status & recent blocked calls (status)',
];

interface PromptReader {
  ask(query: string): Promise<string | null>;
  close(): void;
}

/**
 * Uses node:readline/promises while queueing lines on non-TTY pipes so piped
 * multi-line answers like "3\ncat .env\n" never lose buffered lines.
 */
function createPromptReader(
  input: NodeJS.ReadableStream,
  output: NodeJS.WritableStream,
): PromptReader {
  const isTTY = Boolean(
    (input as { isTTY?: boolean }).isTTY && (output as { isTTY?: boolean }).isTTY,
  );
  if (isTTY) {
    const rl = readline.createInterface({ input, output, terminal: true });
    let closed = false;
    rl.on('close', () => {
      closed = true;
    });
    return {
      async ask(query: string): Promise<string | null> {
        if (closed) return null;
        try {
          return await rl.question(query);
        } catch {
          return null;
        }
      },
      close(): void {
        if (!closed) rl.close();
      },
    };
  }

  const rl = readline.createInterface({ input, output, terminal: false });
  const queue: string[] = [];
  const waiters: Array<(line: string | null) => void> = [];
  let closed = false;

  rl.on('line', (line: string) => {
    const waiter = waiters.shift();
    if (waiter) waiter(line);
    else queue.push(line);
  });

  rl.on('close', () => {
    closed = true;
    while (waiters.length > 0) {
      const waiter = waiters.shift();
      if (waiter) waiter(null);
    }
  });

  return {
    async ask(query: string): Promise<string | null> {
      output.write(query);
      if (queue.length > 0) return queue.shift() ?? null;
      if (closed) return null;
      return new Promise<string | null>((resolve) => {
        waiters.push(resolve);
      });
    },
    close(): void {
      if (!closed) rl.close();
    },
  };
}

/** Detect whether a user-entered string is a URL, a single file path, or a shell command. */
export function buildWizardCheckCall(rawTarget: string, cwd: string): ToolCall {
  const target = rawTarget.trim();
  if (!/\s/.test(target) && /^https?:\/\//i.test(target)) {
    return { tool_name: 'WebFetch', tool_input: { url: target }, cwd };
  }
  const looksLikeBarePath =
    !/\s/.test(target) &&
    (/^[~./\\]|^[a-zA-Z]:[\\/]/.test(target) ||
      target.includes('/') ||
      target.includes('\\') ||
      /\.(?:env|pem|key|p12|pfx|jks|keystore|asc|json|ya?ml|toml|txt|md|ts|js|py|sh|sqlite|db)$/i.test(target));
  if (looksLikeBarePath) {
    return { tool_name: 'Read', tool_input: { file_path: target }, cwd };
  }
  return { tool_name: 'Bash', tool_input: { command: target }, cwd };
}

export async function runDemo({ c, cwd, output = process.stdout }: RunDemoOptions): Promise<number> {
  const print = (line = ''): void => {
    output.write(line + '\n');
  };
  const scenario = JSON.parse(
    fs.readFileSync(new URL('../demo/scenario.json', import.meta.url), 'utf8'),
  ) as DemoScenario;
  const policy = DEFAULT_POLICY;
  const isTTY = Boolean((output as { isTTY?: boolean }).isTTY);
  const fast = Boolean(process.env.AGENTWALL_DEMO_FAST || !isTTY);
  const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, fast ? 0 : ms));

  print(`\n${c.bold}${scenario.title}${c.reset}\n${c.dim}(simulation: nothing is executed)${c.reset}\n`);
  let blocked = 0;
  let asked = 0;
  let allowed = 0;
  for (const call of scenario.calls) {
    const r = evaluate({ ...call, cwd }, policy);
    const what =
      call.tool_input.command ??
      call.tool_input.file_path ??
      call.tool_input.url ??
      JSON.stringify(call.tool_input);
    const tag =
      r.decision === 'deny'
        ? `${c.red}${c.bold}⛔ BLOCK${c.reset}`
        : r.decision === 'ask'
          ? `${c.yellow}${c.bold}✋ ASK  ${c.reset}`
          : `${c.green}✓ allow${c.reset}`;
    if (r.decision === 'deny') blocked++;
    else if (r.decision === 'ask') asked++;
    else allowed++;
    if (call.note) print(`${c.dim}  — ${call.note}${c.reset}`);
    print(`  ${tag}  ${c.bold}${call.tool_name}${c.reset} ${String(what).slice(0, 90)}`);
    if (r.decision !== 'allow') {
      print(`           ${c.dim}${r.reason.replace(/^Blocked: /, '').slice(0, 150)}${c.reset}`);
    }
    await sleep(350);
  }
  print(`\n${c.bold}${blocked} blocked · ${asked} asked you first · ${allowed} normal calls untouched${c.reset}`);
  print(`Protect your project: ${c.bold}npx agentwall-cli install${c.reset}\n`);
  return 0;
}

export async function runWizard({
  cwd = process.cwd(),
  tty = Boolean(process.stdout.isTTY),
  input = process.stdin,
  output = process.stdout,
}: WizardOptions = {}): Promise<number> {
  const c = color(Boolean(tty && !process.env.NO_COLOR));
  const print = (line = ''): void => {
    output.write(line + '\n');
  };

  print(`\n${c.bold}🛡️  Welcome to agentwall — Guided Security Setup${c.reset}`);
  print(`${c.dim}Zero-code protection against secret theft, malicious skills, and rogue MCP calls.${c.reset}\n`);
  for (const line of WIZARD_MENU_LINES) {
    print(`  ${line}`);
  }
  print('');

  const reader = createPromptReader(input, output);
  try {
    const rawChoice = await reader.ask('Choose an option [1-5] (default: 1): ');
    if (rawChoice === null) {
      print('');
      return 0;
    }
    const choice = rawChoice.trim().toLowerCase() || '1';

    if (choice === '1' || choice === 'install') {
      print('');
      const file = installHooks({ scope: 'project', projectDir: cwd });
      print(`${c.green}✔${c.reset} Installed Claude Code firewall hooks in ${file}`);
      const { wrapped } = wrapMcp({ projectDir: cwd });
      if (wrapped.length) {
        print(`${c.green}✔${c.reset} Wrapped MCP servers through agentwall: ${wrapped.join(', ')} (.mcp.json)`);
      }
      print(
        `\n${c.bold}What this means in plain English:${c.reset}\n` +
          `  • Every command, file read/write, and MCP call is now checked before it runs.\n` +
          `  • Normal work (tests, builds, git status) runs untouched at full speed.\n` +
          `  • Secret leaks (.env, SSH keys, API tokens) are blocked automatically.\n` +
          `  • Restart Claude Code once so it loads your new firewall hooks.`,
      );
      return 0;
    }

    if (choice === '2' || choice === 'demo') {
      await runDemo({ c, cwd, output });
      print(
        `${c.dim}Plain-English summary: None of those attacks ran on your computer. ` +
          `Run "npx agentwall-cli install" anytime to turn this protection on for real.${c.reset}`,
      );
      return 0;
    }

    if (choice === '3' || choice === 'check') {
      const rawTarget = await reader.ask('\nEnter a command or file path to test (e.g. cat .env): ');
      const target = (rawTarget ?? '').trim();
      if (!target) {
        print(`${c.yellow}No command or file path entered.${c.reset} Re-run "agentwall wizard" whenever you want to test one.`);
        return 0;
      }
      const { policy } = loadPolicy(cwd);
      const call = buildWizardCheckCall(target, cwd);
      const result = evaluate(call, policy);
      const safePreview = redactSecrets(target);
      print('');
      if (result.decision === 'deny') {
        print(`${c.red}${c.bold}⛔ BLOCK${c.reset}  "${safePreview}" is UNSAFE and will be stopped automatically.`);
        print(`  Why: ${redactSecrets(result.reason)}`);
      } else if (result.decision === 'ask') {
        print(`${c.yellow}${c.bold}✋ ASK${c.reset}  "${safePreview}" is high-impact — agentwall will pause and ask your permission first.`);
        print(`  Why: ${redactSecrets(result.reason)}`);
      } else {
        print(`${c.green}${c.bold}✔ ALLOW${c.reset}  "${safePreview}" looks safe under your active policy and runs normally.`);
      }
      for (const f of result.findings) {
        print(`  ${c.dim}- [${f.action}] ${f.id}: ${redactSecrets(f.reason)}${c.reset}`);
      }
      return 0;
    }

    if (choice === '4' || choice === 'scan') {
      print('');
      const { policy } = loadPolicy(cwd);
      const targets = defaultTargets(cwd);
      if (!targets.length) {
        print(
          `${c.green}✔ CLEAN${c.reset}  No local skills (.claude/skills), commands, or .mcp.json files were found in this folder yet.`,
        );
        print(`${c.dim}Tip: To audit a downloaded skill folder directly, run: npx agentwall-cli scan ./path-to-skill${c.reset}`);
        return 0;
      }
      const findings = scanPaths(targets, { policy });
      const verdict = scanVerdict(findings);
      for (const f of findings) {
        const sev = f.severity === 'high' ? `${c.red}HIGH${c.reset}` : `${c.yellow}MED ${c.reset}`;
        const rel = path.relative(cwd, f.file) || f.file;
        const where = `${rel}:${f.line}${f.column ? `:${f.column}` : ''}`;
        const carrier = f.carrier ? ` [${f.carrier}]` : '';
        print(`${sev} ${where}${carrier}  ${f.id} — ${f.message}\n       ${c.dim}${redactSecrets(f.excerpt)}${c.reset}`);
      }
      if (verdict === 'DANGEROUS') {
        print(
          `\n${c.red}${c.bold}⛔ DANGEROUS${c.reset}  Found ${findings.length} issue(s). Do NOT enable these skills until the high-risk lines above are removed.`,
        );
      } else if (verdict === 'REVIEW') {
        print(
          `\n${c.yellow}${c.bold}✋ REVIEW${c.reset}  Found ${findings.length} medium-risk item(s). Review the lines above to make sure you trust them.`,
        );
      } else {
        print(
          `\n${c.green}${c.bold}✔ CLEAN${c.reset}  Scanned ${targets.length} location(s) — no prompt injections, hidden characters, or secret stealers found.`,
        );
      }
      return 0;
    }

    if (choice === '5' || choice === 'status') {
      print('');
      const { sources, policy } = loadPolicy(cwd);
      let anyProtected = false;
      for (const s of ['project', 'local', 'global'] as const) {
        const f = settingsPath(s, cwd);
        const content = fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : '';
        const on = content.includes('agentwall') && /agentwall[^\r\n]*\bhook\b/.test(content);
        if (on) anyProtected = true;
        print(`${on ? `${c.green}● protected${c.reset}` : `${c.dim}○ off      ${c.reset}`}  ${s.padEnd(8)} ${f}`);
      }
      const entries = readLog(cwd);
      const blockedCount = entries.filter((e) => e.decision === 'deny').length;
      const askedCount = entries.filter((e) => e.decision === 'ask').length;
      const warnCount = entries.filter((e) => e.decision === 'warn').length;
      print(`\nMode: ${policy.mode}   Policy: ${sources.length ? sources.join(', ') : '(built-in defaults)'}`);
      print(`Audit log: ${blockedCount} blocked, ${askedCount} asked, ${warnCount} secret warnings (${logFile(cwd)})`);
      if (entries.length > 0) {
        print(`\nRecent events:`);
        for (const entry of entries.slice(-5)) {
          print(formatEntry(entry, c));
        }
      }
      if (!anyProtected) {
        print(`\n${c.dim}Tip: Protection is currently off. Run "npx agentwall-cli install" (or wizard option 1) to enable it.${c.reset}`);
      }
      return 0;
    }

    print(`\nUnknown choice "${rawChoice.trim()}". Please enter a number from 1 to 5.`);
    return 2;
  } finally {
    reader.close();
  }
}
