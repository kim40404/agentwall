/** Detect secret VALUES (keys, tokens) and secret FILE references in text. */

export interface SecretPattern {
  readonly id: string;
  readonly re: RegExp;
}

export interface SecretValueMatch {
  id: string;
  sample: string;
}

export interface SecretPathMatch {
  id: string;
  match: string;
}

export const SECRET_VALUE_PATTERNS: readonly SecretPattern[] = [
  { id: 'aws-access-key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: 'github-token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/ },
  { id: 'anthropic-key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/ },
  { id: 'openai-key', re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/ },
  { id: 'slack-token', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/ },
  { id: 'google-api-key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: 'stripe-secret', re: /\b(?:sk|rk)_live_[0-9A-Za-z]{20,}/ },
  { id: 'private-key', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----/ },
  { id: 'npm-token', re: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { id: 'huggingface-token', re: /\bhf_[A-Za-z0-9]{34,}\b/ },
  { id: 'azure-storage-key', re: /\bAccountKey\s*=\s*["\x27]?[A-Za-z0-9+\/]{43,}={0,2}/i },
  { id: 'databricks-token', re: /\bdapi[a-f0-9]{32}\b/ },
  { id: 'cloudflare-key', re: /\b(?:cf(?:ut|at|k)_[A-Za-z0-9_-]{40,}|(?:CLOUDFLARE|CF)_API_(?:TOKEN|KEY)\s*[:=]\s*["\x27]?[A-Za-z0-9_-]{37,})/i },
  { id: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ },
  { id: 'generic-assignment', re: /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password)\b["']?\s*[:=]\s*["']?(?!\$\{?|<|your|xxx|changeme|example|process\.env|os\.environ)[A-Za-z0-9/+_.\-]{16,}/i },
];

/** Files that hold credentials. Matched against normalized (forward-slash, lower-case) paths. */
export const SECRET_PATH_PATTERNS: readonly SecretPattern[] = [
  { id: 'dotenv', re: /(^|[\s'"=@<>(/:])\.env(?:\.(?!example\b|sample\b|template\b|dist\b|defaults?\b)[\w-]+)?(?=$|[\s'")|;&>*]|\/?$)/ },
  { id: 'ssh-key', re: /(^|[\s'"=@<>(/])(?:id_(?:rsa|ed25519|ecdsa|dsa)(?!\.pub)\b|\.ssh(?:\/(?!known_hosts|config\b|[\w.-]+\.pub\b)|(?=$|[\s'")|;&])))/ },
  { id: 'aws-credentials', re: /\.aws\/(?:credentials|config)\b/ },
  { id: 'cloud-credentials', re: /(?:\.config\/gcloud\/|\.azure\/|\.kube\/config\b|application_default_credentials\.json)/ },
  { id: 'package-credentials', re: /(^|[\s'"=@<>(/])(?:\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.docker\/config\.json|\.cargo\/credentials(?:\.toml)?)\b/ },
  { id: 'key-file', re: /[\w-]+\.(?:pem|p12|pfx|keystore|jks|asc|key)(?=$|[\s'")|;&>])/ },
  { id: 'secrets-file', re: /(^|[\s'"=@<>(/])(?:secrets?|credentials|service[-_]account)[\w.-]*\.(?:json|ya?ml|toml|txt)\b/ },
  { id: 'agent-credentials', re: /\.claude\/\.credentials\.json|\.codex\/auth\.json|\.config\/gh\/hosts\.yml/ },
  { id: 'browser-data', re: /(?:login data|cookies\.sqlite|\/cookies\b|key4\.db|logins\.json)/ },
  { id: 'gnupg', re: /\.gnupg\// },
  { id: 'macos-keychain', re: /\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b/ },
];

export function normPath(p: string | null | undefined): string {
  return String(p || '').replace(/\\/g, '/').toLowerCase();
}

export function findSecretValues(text: string | null | undefined): SecretValueMatch[] {
  const s = String(text || '');
  const out: SecretValueMatch[] = [];
  for (const { id, re } of SECRET_VALUE_PATTERNS) {
    const m = s.match(re);
    if (m) out.push({ id, sample: redact(m[0]) });
  }
  return out;
}

export function findSecretPaths(text: string | null | undefined): SecretPathMatch[] {
  const raw = String(text || '');
  const s = normPath(raw);
  const out: SecretPathMatch[] = [];
  for (const { id, re } of SECRET_PATH_PATTERNS) {
    const m = re.exec(s);
    if (m) out.push({ id, match: tokenAt(raw, m.index + m[0].length - 1) });
  }
  return out;
}

/** The whitespace/quote-delimited word of the original text around position i. */
function tokenAt(text: string, i: number): string {
  const stop = /[\s'"=@<>(),;|&]/;
  let a = i;
  let b = i;
  while (a > 0 && !stop.test(text[a - 1])) a--;
  while (b < text.length && !stop.test(text[b])) b++;
  return text.slice(a, b) || text.trim().slice(0, 60);
}

export function redact(v: string): string {
  const s = String(v);
  if (s.length <= 10) return '***';
  return `${s.slice(0, 6)}…${s.slice(-2)} (${s.length} chars)`;
}

/** Replace every secret value in text with a redacted marker (used before writing logs and MCP responses). */
export function redactAll(text: string | null | undefined): string {
  let s = String(text ?? '');
  for (const { re } of SECRET_VALUE_PATTERNS) {
    const g = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
    s = s.replace(g, (m) => `[REDACTED ${redact(m)}]`);
  }
  return s;
}

/** Programmatic SDK alias for redactAll. */
export const redactSecrets = redactAll;
