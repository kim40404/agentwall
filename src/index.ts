export {
  evaluate,
  evaluateToolCall,
  analyzeCommand,
  analyzeFileAccess,
  analyzeUrl,
  analyzeToolName,
  analyzeMcpInput,
  extractHosts,
  stripWriteTargets,
  type RuleMatch,
  type FileEditEntry,
  type ToolInput,
  type ToolCall,
  type ToolEvaluation,
  type AnalyzeFileAccessParams,
  type AnalyzeUrlOptions,
} from './engine.js';

export {
  POLICY_FILE,
  DEFAULT_POLICY,
  loadPolicy,
  globToRegex,
  hostAllowed,
  type PolicyMode,
  type ErrorMode,
  type DecisionAction,
  type NetworkPolicy,
  type ToolPolicyGlobs,
  type CustomRule,
  type AgentwallPolicy,
  type LoadPolicyOptions,
  type PolicyLoadResult,
  type GlobOptions,
} from './policy.js';

export {
  SECRET_VALUE_PATTERNS,
  SECRET_PATH_PATTERNS,
  normPath,
  findSecretValues,
  findSecretPaths,
  redact,
  redactAll,
  redactSecrets,
  type SecretPattern,
  type SecretValueMatch,
  type SecretPathMatch,
} from './secrets.js';

export {
  defaultTargets,
  findHiddenUnicode,
  scanPaths,
  scanVerdict,
  scanSkill,
  type HiddenUnicodeHit,
  type ScanCarrier,
  type ScanSeverity,
  type ScanVerdict,
  type ScanFinding,
  type ScanOptions,
  type ScanReport,
} from './scan.js';

export {
  handleHookEvent,
  readStdin,
  runHookCli,
  type HookEventName,
  type HookInput,
  type PreToolUseHookPayload,
  type PostToolUseHookPayload,
  type HookPayload,
  type HookOutput,
  type HandleHookOptions,
} from './hook.js';

export {
  createFilter,
  spawnMcpChild,
  runMcpProxy,
  type CreateFilterOptions,
  type ClientFilterResult,
  type McpFilter,
  type SpawnMcpOptions,
  type RunMcpProxyOptions,
} from './mcp-proxy.js';

export {
  SUPPORTED_MCP_PROTOCOLS,
  MCP_SERVER_TOOLS,
  handleMcpServerMessage,
  runMcpServer,
  type SupportedMcpProtocol,
  type McpServerOptions,
  type McpToolDefinition,
  type FirewallRuleDescriptor,
} from './mcp-server.js';

export {
  WIZARD_MENU_LINES,
  buildWizardCheckCall,
  runDemo,
  runWizard,
  type WizardOptions,
  type RunDemoOptions,
} from './wizard.js';

export {
  agentwallCommand,
  settingsPath,
  installHooks,
  uninstallHooks,
  wrapMcp,
  unwrapMcp,
  splitCommand,
  type HookScope,
  type AgentwallCommandOptions,
  type InstallHooksOptions,
  type UninstallHooksOptions,
  type WrapMcpOptions,
  type WrapMcpResult,
  type UnwrapMcpOptions,
  type UnwrapMcpResult,
} from './install.js';

export {
  logDir,
  logFile,
  writeLog,
  readLog,
  color,
  formatEntry,
  type AuditDecision,
  type AuditEventType,
  type AuditLogInput,
  type AuditLogEntry,
  type ColorPalette,
} from './log.js';

export {
  main,
  type CliOptions,
} from './cli.js';
