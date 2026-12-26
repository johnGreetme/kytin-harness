/**
 * Headless System 1 LLM Proposer Relay (`bdi/proposerRelay.ts`).
 *
 * Guarantees:
 *   1. Supports `proposeAgentStep` (alias `proposeStep`) and conversational `streamChatTurn`
 *      across `gemini`, `claude`, `grok`, `llama_server`, `vllm`, and offline `deterministic`
 *      (plus custom OpenAI-compatible BYOK endpoints).
 *   2. Enforces `assertOutboundUrlAllowed` (Strict Air-Gap Lock) BEFORE every network call.
 *   3. Decrypts BYOK keys strictly from `KytinSecretVault` and scrubs secrets from all
 *      streaming deltas, parsed responses, and thrown errors via `redactSecretValue`.
 *   4. Zero VS Code coupling, zero browser globals, and zero OpenClaw-style Hands.
 */

import { createAbortError } from '../common/fs.js';
import {
  isBdiToolName,
  isCloudBYOKProvider,
  isReadOnlyProbeToolName,
  READ_ONLY_PROBE_TOOLS,
  SUPPORTED_LLM_BACKENDS,
  type AirGapConfigSnapshot,
  type BdiToolName,
  type ChatProbeToolOutput,
  type ChatProbeToolRequest,
  type ChatStreamDelta,
  type ProposerStepOutput,
  type ProposerStepRequest,
  type ProposerStreamDelta,
  type ProviderChoice,
  type ReadOnlyProbeToolName,
  type StreamChatTurnRequest,
  type StreamChatTurnResult,
} from '../common/types.js';
import {
  AirGapEgressBlockedError,
  assertOutboundUrlAllowed,
} from '../security/airGapGuard.js';
import { KytinSecretVault, redactSecretValue } from '../security/secretVault.js';
import { DEFAULT_OBSERVATION_EXCERPT_TOTAL_BUDGET_CHARS } from './bdiLedger.js';

export class ProposerRelayError extends Error {
  public readonly statusCode?: number;
  public deniedToolName?: string;

  public constructor(message: string, statusCode?: number, deniedToolName?: string) {
    super(message);
    this.name = 'ProposerRelayError';
    this.statusCode = statusCode;
    if (deniedToolName !== undefined) {
      this.deniedToolName = deniedToolName;
    }
  }
}

export interface ProposerFetchInit {
  readonly method: 'POST' | 'GET';
  readonly headers: Record<string, string>;
  readonly body?: string;
  readonly signal?: AbortSignal;
}

export interface ProposerHeadersLike {
  get(name: string): string | null;
}

export interface ProposerStreamReaderLike {
  read(): Promise<{ done: boolean; value?: Uint8Array | string }>;
  releaseLock?(): void;
}

export interface ProposerBodyStreamLike {
  getReader?(): ProposerStreamReaderLike;
  [Symbol.asyncIterator]?(): AsyncIterator<Uint8Array | string>;
}

export interface ProposerHttpResponse {
  readonly ok: boolean;
  readonly status: number;
  readonly headers?: ProposerHeadersLike | Readonly<Record<string, string>>;
  readonly body?: ProposerBodyStreamLike | null;
  text(): Promise<string>;
}

export type ProposerFetchFn = (
  url: string,
  init: ProposerFetchInit,
) => Promise<ProposerHttpResponse>;

export type ProposerDeltaCallback = (delta: ProposerStreamDelta) => void;
export type ChatDeltaCallback = (delta: ChatStreamDelta) => void;

export type ChatProbeExecutorFn = (
  probe: ChatProbeToolRequest,
  signal?: AbortSignal,
) => Promise<ChatProbeToolOutput>;

export const MAX_CHAT_PROBE_ROUNDS = 4;

export interface ProposerRelayOptions {
  readonly secretVault: KytinSecretVault;
  readonly fetchImpl?: ProposerFetchFn;
  readonly defaultLlamaServerUrl?: string;
  readonly defaultVllmUrl?: string;
  readonly timeoutMs?: number;
  readonly defaultProbeExecutor?: ChatProbeExecutorFn;
  readonly getAirGapConfig?: () => AirGapConfigSnapshot;
}

const DEFAULT_MODELS: Record<ProviderChoice, string> = {
  gemini: 'gemini-2.5-pro',
  claude: 'claude-sonnet-4-20250514',
  grok: 'grok-3',
  llama_server: 'qwen2.5-coder-7b-instruct',
  vllm: 'Qwen/Qwen2.5-Coder-7B-Instruct',
  deterministic: 'kytin-deterministic-proposer',
};

const ALL_BDI_TOOL_NAMES: readonly BdiToolName[] = [
  'read_file',
  'list_dir',
  'grep_search',
  'run_terminal',
  'read_diagnostics',
  'find_symbols',
  'draft_patch',
  'apply_certified_patch',
];

export function buildProposerStepJsonSchema(
  allowedTools: readonly BdiToolName[],
  flavor: 'standard' | 'gemini' = 'standard',
): Record<string, unknown> {
  const effectiveAllowed = allowedTools.length > 0 ? [...allowedTools] : [...ALL_BDI_TOOL_NAMES];

  const hunkItemSchema: Record<string, unknown> = {
    type: 'object',
    properties: {
      search: { type: 'string', description: 'Exact existing text block to locate.' },
      replace: { type: 'string', description: 'Replacement text block.' },
      replaceAll: { type: 'boolean', description: 'Replace every occurrence when true.' },
    },
    required: ['search', 'replace'],
  };

  const operationItemSchema: Record<string, unknown> = {
    type: 'object',
    properties: {
      op: { type: 'string', enum: ['create', 'modify', 'rename', 'delete'] },
      path: { type: 'string' },
      newPath: { type: 'string' },
      content: { type: 'string' },
      edits: { type: 'array', items: hunkItemSchema },
    },
    required: ['op', 'path'],
  };

  const argsProperties: Record<string, unknown> = {
    path: { type: 'string', description: 'Workspace-relative target file or directory path.' },
    content: { type: 'string', description: 'Full file content for create or short-file modify.' },
    edits: {
      type: 'array',
      description: 'Surgical search/replace hunks for modifying existing files.',
      items: hunkItemSchema,
    },
    operations: {
      type: 'array',
      description: 'Multi-file atomic PatchManifest operations.',
      items: operationItemSchema,
    },
    query: { type: 'string', description: 'Regex or literal search query for grep_search.' },
    command: { type: 'string', description: 'Shell command for run_terminal.' },
    symbol: { type: 'string', description: 'Symbol query for find_symbols.' },
    startLine: { type: 'integer', description: '1-based start line for read_file.' },
    endLine: { type: 'integer', description: '1-based end line for read_file.' },
    maxResults: { type: 'integer', description: 'Maximum results to return.' },
    claims: { type: 'array', items: { type: 'string' } },
    sandbox_code: { type: 'string' },
    target_state: { type: 'string' },
  };

  const argsSchema: Record<string, unknown> =
    flavor === 'gemini'
      ? {
          type: 'object',
          properties: argsProperties,
        }
      : {
          type: 'object',
          properties: argsProperties,
          additionalProperties: true,
        };

  // CRITICAL: Keep `reasoning` BEFORE `hypothesis` and `toolCall` in both `properties`
  // and `required` so constrained decoders reason before committing to tool arguments.
  return {
    type: 'object',
    properties: {
      reasoning: {
        type: 'string',
        description:
          'Concise step-by-step reasoning grounded in recentObservations, Certified U rules, and ptsdAnchors before selecting toolCall.',
      },
      hypothesis: {
        type: 'object',
        properties: {
          claim: { type: 'string' },
          rationale: { type: 'string' },
        },
        required: ['claim', 'rationale'],
      },
      toolCall: {
        type: 'object',
        properties: {
          name: {
            type: 'string',
            enum: effectiveAllowed,
          },
          args: argsSchema,
        },
        required: ['name', 'args'],
      },
    },
    required: ['reasoning', 'hypothesis', 'toolCall'],
  };
}

const SYSTEM_PROMPT = [
  'You are the untrusted System 1 BDI Proposer inside Kytin Harness.',
  'Every claim you propose is recorded strictly as an untrusted HYPOTHESIS and audited by kytin-certifier (Z3 + CBF + Sandbox).',
  'Never repeat any UNSAT core hash listed in falsifiedCoreHashes, and respect all repo-specific failure lessons in ptsdAnchors.',
  'Select ONLY a tool listed in allowedTools for the current G(pi) activePolicy.',
  'Use fresh contentExcerpt snippets in recentObservations (read_file lines, grep matches, directory listings, and terminal stderr/stdout) to ground every patch.',
  'For draft_patch on existing files (> ~100 lines), prefer surgical hunks {"path":"rel/path","edits":[{"search":"exact old block","replace":"new block"}]} (or inside multi-file operations [{"op":"modify","path":"...","edits":[...]}]); use full-file "content" for new or short files.',
  'Respond with a single JSON object (or kytin_propose_step tool call) placing "reasoning" first:',
  '{"reasoning":"string","hypothesis":{"claim":"string","rationale":"string"},"toolCall":{"name":"read_file|list_dir|grep_search|run_terminal|read_diagnostics|find_symbols|draft_patch|apply_certified_patch","args":{}}}',
].join('\n');

const CHAT_ASK_SYSTEM_PROMPT = [
  'You are Kytin Harness in read-only Ask mode.',
  'Answer clearly and concisely in GitHub-Flavored Markdown grounded in workspace observations and locked rules.',
  'You are STRICTLY READ-ONLY: never propose file edits, shell commands, or mutating actions.',
  'If you need to inspect workspace files before answering, emit a ```kytin-probe JSON block requesting ONLY read-only tools from [read_file, list_dir, grep_search, read_diagnostics, find_symbols]:',
  '```kytin-probe',
  '{"probes":[{"name":"read_file","args":{"path":"src/index.ts"}}]}',
  '```',
].join('\n');

const CHAT_PLAN_SYSTEM_PROMPT = [
  'You are Kytin Harness in read-only Plan mode.',
  'Draft a clear, structured implementation plan in GitHub-Flavored Markdown (# Title, ## Summary, ## Affected Files, ## Verification Plan).',
  'Cross-check every step against the workspace Certified U locked rules and highlight any rule conflicts.',
  'You are STRICTLY READ-ONLY during planning: if you need workspace facts first, emit a ```kytin-probe block using ONLY [read_file, list_dir, grep_search, read_diagnostics, find_symbols].',
  'Optionally append a ```kytin-plan-meta JSON block at the end: {"title":"...","affectedPaths":["..."],"potentialRuleConflicts":["..."]}.',
].join('\n');

export function buildUserPromptPayload(
  request: ProposerStepRequest,
  secretsToScrub: readonly (string | null | undefined)[] = [],
  maxTotalExcerptChars = DEFAULT_OBSERVATION_EXCERPT_TOTAL_BUDGET_CHARS,
): string {
  const scrub = (value: string): string => redactSecretValue(value, ...secretsToScrub);

  let remainingExcerptBudget = Math.max(0, maxTotalExcerptChars);
  const sanitizedObservations = request.recentObservations.map((obs) => {
    const base = {
      id: obs.id,
      tool: obs.tool,
      summary: scrub(obs.summary),
      ...(obs.path !== undefined ? { path: obs.path } : {}),
      ...(obs.sha256 !== undefined ? { sha256: obs.sha256 } : {}),
      ...(obs.status !== undefined ? { status: obs.status } : {}),
    };

    if (
      obs.status === 'STALE' ||
      typeof obs.contentExcerpt !== 'string' ||
      obs.contentExcerpt.trim().length === 0 ||
      remainingExcerptBudget <= 0
    ) {
      return base;
    }

    const scrubbedExcerpt = scrub(obs.contentExcerpt);
    if (scrubbedExcerpt.length <= remainingExcerptBudget) {
      remainingExcerptBudget -= scrubbedExcerpt.length;
      return { ...base, contentExcerpt: scrubbedExcerpt };
    }

    if (remainingExcerptBudget >= 200) {
      const marker = '\n... [truncated to fit observation budget]';
      const room = Math.max(64, remainingExcerptBudget - marker.length);
      remainingExcerptBudget = 0;
      return {
        ...base,
        contentExcerpt: `${scrubbedExcerpt.slice(0, room)}${marker}`,
      };
    }

    return base;
  });

  const sanitizedAnchors = (request.ptsdAnchors ?? []).slice(0, 5).map((anchor) => ({
    invariantId: scrub(anchor.invariantId),
    file: scrub(anchor.file),
    lesson: scrub(anchor.lesson),
    streakCount: anchor.streakCount,
  }));

  return JSON.stringify({
    desire: scrub(request.desire),
    activePolicy: request.activePolicy,
    allowedTools: request.allowedTools,
    beliefSummary: request.beliefSummary.map((line) => scrub(line)),
    recentObservations: sanitizedObservations,
    falsifiedCoreHashes: request.falsifiedCoreHashes,
    ...(sanitizedAnchors.length > 0 ? { ptsdAnchors: sanitizedAnchors } : {}),
    stepIndex: request.stepIndex ?? 0,
    rejectionFeedback: request.rejectionFeedback ? scrub(request.rejectionFeedback) : null,
  });
}

function buildChatUserPromptPayload(
  request: StreamChatTurnRequest,
  probeOutputs: readonly ChatProbeToolOutput[],
): string {
  const sections: string[] = [];
  if (request.beliefSummary && request.beliefSummary.length > 0) {
    sections.push(`Locked Rules & Beliefs:\n${request.beliefSummary.join('\n')}`);
  }
  if (request.recentObservations && request.recentObservations.length > 0) {
    const obsLines = request.recentObservations.map(
      (o) => `- [${o.status ?? 'FRESH'}] (${o.tool}) ${o.summary}`,
    );
    sections.push(`Workspace Observations:\n${obsLines.join('\n')}`);
  }
  if (probeOutputs.length > 0) {
    const probeLines = probeOutputs.map(
      (p) => `### Probe (${p.name}): ${p.summary}\n${p.content}`,
    );
    sections.push(`Read-Only Probe Results:\n${probeLines.join('\n\n')}`);
  }
  sections.push(`User (${request.mode.toUpperCase()}):\n${request.prompt}`);
  return sections.join('\n\n');
}

function stripJsonCodeFences(raw: string): string {
  const trimmed = raw.trim();
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(trimmed);
  return fenced ? fenced[1]!.trim() : trimmed;
}

function readHeaderCaseInsensitive(
  headers: ProposerHttpResponse['headers'],
  name: string,
): string | null {
  if (!headers) {
    return null;
  }
  if (typeof (headers as ProposerHeadersLike).get === 'function') {
    return (headers as ProposerHeadersLike).get(name);
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers as Readonly<Record<string, string>>)) {
    if (k.toLowerCase() === target) {
      return v;
    }
  }
  return null;
}

function extractDeltaTextFromJsonLine(rawJson: string): string | null {
  const trimmed = rawJson.trim();
  if (!trimmed || trimmed === '[DONE]') {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object') {
    return null;
  }
  const obj = parsed as Record<string, unknown>;

  if (Array.isArray(obj['choices']) && obj['choices'].length > 0) {
    const choice0 = obj['choices'][0] as Record<string, unknown> | undefined;
    const delta = choice0?.['delta'] as Record<string, unknown> | undefined;
    if (typeof delta?.['content'] === 'string') {
      return delta['content'];
    }
    const msg = choice0?.['message'] as Record<string, unknown> | undefined;
    if (typeof msg?.['content'] === 'string') {
      return msg['content'];
    }
  }

  if (obj['delta'] && typeof obj['delta'] === 'object') {
    const deltaObj = obj['delta'] as Record<string, unknown>;
    if (typeof deltaObj['text'] === 'string') {
      return deltaObj['text'];
    }
    if (
      deltaObj['type'] === 'input_json_delta' &&
      typeof deltaObj['partial_json'] === 'string'
    ) {
      return deltaObj['partial_json'];
    }
  }
  if (obj['content_block'] && typeof obj['content_block'] === 'object') {
    const cb = obj['content_block'] as Record<string, unknown>;
    if (
      cb['type'] === 'tool_use' &&
      cb['input'] &&
      typeof cb['input'] === 'object' &&
      Object.keys(cb['input'] as Record<string, unknown>).length > 0
    ) {
      return JSON.stringify(cb['input']);
    }
    if (typeof cb['text'] === 'string' && cb['text'].length > 0) {
      return cb['text'];
    }
  }

  if (Array.isArray(obj['candidates']) && obj['candidates'].length > 0) {
    const cand0 = obj['candidates'][0] as Record<string, unknown> | undefined;
    const content = cand0?.['content'] as Record<string, unknown> | undefined;
    const parts = content?.['parts'];
    if (Array.isArray(parts) && parts.length > 0) {
      const texts: string[] = [];
      for (const p of parts) {
        if (p && typeof p === 'object') {
          const rec = p as Record<string, unknown>;
          if (typeof rec['text'] === 'string') {
            texts.push(rec['text']);
          }
        }
      }
      if (texts.length > 0) {
        return texts.join('');
      }
    }
  }

  if (typeof obj['response'] === 'string') {
    return obj['response'];
  }

  return null;
}

async function* iterateBodyChunks(body: ProposerBodyStreamLike): AsyncGenerator<string> {
  const decoder = new TextDecoder('utf-8');
  if (typeof body[Symbol.asyncIterator] === 'function') {
    for await (const chunk of body as AsyncIterable<Uint8Array | string>) {
      yield typeof chunk === 'string' ? chunk : decoder.decode(chunk, { stream: true });
    }
    const tail = decoder.decode();
    if (tail) {
      yield tail;
    }
    return;
  }

  if (typeof body.getReader === 'function') {
    const reader = body.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value !== undefined) {
          yield typeof value === 'string' ? value : decoder.decode(value, { stream: true });
        }
      }
      const tail = decoder.decode();
      if (tail) {
        yield tail;
      }
    } finally {
      reader.releaseLock?.();
    }
  }
}

function extractModelJsonText(envelope: unknown): unknown {
  if (!envelope || typeof envelope !== 'object') {
    return envelope;
  }
  const obj = envelope as Record<string, unknown>;

  if ('hypothesis' in obj && 'toolCall' in obj) {
    return obj;
  }

  if (Array.isArray(obj['choices']) && obj['choices'].length > 0) {
    const first = obj['choices'][0] as Record<string, unknown> | undefined;
    const message = first?.['message'] as Record<string, unknown> | undefined;
    if (typeof message?.['content'] === 'string') {
      return JSON.parse(stripJsonCodeFences(message['content']));
    }
  }

  if (Array.isArray(obj['content']) && obj['content'].length > 0) {
    // Prefer native Anthropic `tool_use` blocks (`kytin_propose_step`) over free-form thinking/text blocks
    for (const block of obj['content']) {
      if (block && typeof block === 'object') {
        const rec = block as Record<string, unknown>;
        if (rec['type'] === 'tool_use' && rec['input'] && typeof rec['input'] === 'object') {
          return rec['input'];
        }
      }
    }
    for (const block of obj['content']) {
      if (block && typeof block === 'object') {
        const rec = block as Record<string, unknown>;
        if (rec['type'] === 'text' && typeof rec['text'] === 'string') {
          return JSON.parse(stripJsonCodeFences(rec['text']));
        }
      }
    }
  }

  if (Array.isArray(obj['candidates']) && obj['candidates'].length > 0) {
    const cand = obj['candidates'][0] as Record<string, unknown> | undefined;
    const content = cand?.['content'] as Record<string, unknown> | undefined;
    const parts = content?.['parts'];
    if (Array.isArray(parts) && parts.length > 0) {
      const part0 = parts[0] as Record<string, unknown> | undefined;
      if (typeof part0?.['text'] === 'string') {
        return JSON.parse(stripJsonCodeFences(part0['text']));
      }
    }
  }

  return envelope;
}

function scrubUnknownObject(value: unknown, secret?: string): unknown {
  if (!secret) {
    return value;
  }
  if (typeof value === 'string') {
    return redactSecretValue(value, secret);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubUnknownObject(item, secret));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = scrubUnknownObject(v, secret);
    }
    return out;
  }
  return value;
}

export function parseProposerStepOutput(
  rawBody: string,
  secretToScrub?: string,
): ProposerStepOutput {
  let outerParsed: unknown;
  try {
    outerParsed = JSON.parse(stripJsonCodeFences(rawBody));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new ProposerRelayError(
      `Proposer response is not valid JSON: ${redactSecretValue(msg, secretToScrub)}`,
    );
  }

  let candidate: unknown;
  try {
    candidate = extractModelJsonText(outerParsed);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new ProposerRelayError(
      `Proposer inner content is not valid JSON: ${redactSecretValue(msg, secretToScrub)}`,
    );
  }

  if (!candidate || typeof candidate !== 'object') {
    throw new ProposerRelayError(
      'Proposer output must be a JSON object with hypothesis and toolCall.',
    );
  }

  const rec = candidate as Record<string, unknown>;
  const rawReasoning = typeof rec['reasoning'] === 'string' ? rec['reasoning'].trim() : '';
  const hyp = rec['hypothesis'];
  const tc = rec['toolCall'];

  if (!hyp || typeof hyp !== 'object') {
    throw new ProposerRelayError('Proposer output missing structured "hypothesis" object.');
  }
  const hypObj = hyp as Record<string, unknown>;
  const claim = typeof hypObj['claim'] === 'string' ? hypObj['claim'].trim() : '';
  const rawRationale = typeof hypObj['rationale'] === 'string' ? hypObj['rationale'].trim() : '';
  const rationale = rawRationale || rawReasoning;
  if (!claim) {
    throw new ProposerRelayError('Proposer output "hypothesis.claim" must be a non-empty string.');
  }

  if (!tc || typeof tc !== 'object') {
    throw new ProposerRelayError('Proposer output missing structured "toolCall" object.');
  }
  const tcObj = tc as Record<string, unknown>;
  const rawName = typeof tcObj['name'] === 'string' ? tcObj['name'].trim() : '';
  if (!isBdiToolName(rawName)) {
    throw new ProposerRelayError(
      `Proposer returned unsupported BDI tool "${redactSecretValue(rawName, secretToScrub)}".`,
    );
  }

  const rawArgs = tcObj['args'];
  if (
    rawArgs !== undefined &&
    (rawArgs === null || typeof rawArgs !== 'object' || Array.isArray(rawArgs))
  ) {
    throw new ProposerRelayError('Proposer "toolCall.args" must be a JSON key/value object.');
  }

  const safeArgs = (scrubUnknownObject(rawArgs ?? {}, secretToScrub) ?? {}) as Record<
    string,
    unknown
  >;

  return {
    ...(rawReasoning ? { reasoning: redactSecretValue(rawReasoning, secretToScrub) } : {}),
    hypothesis: {
      claim: redactSecretValue(claim, secretToScrub),
      rationale: redactSecretValue(rationale, secretToScrub),
    },
    toolCall: {
      name: rawName as BdiToolName,
      args: safeArgs,
    },
  };
}

interface RawExtractedChatPayload {
  readonly rawMarkdown: string;
  readonly rawToolCalls: ReadonlyArray<{
    readonly name: string;
    readonly args: Record<string, unknown>;
  }>;
}

function extractChatPayloadFromJsonEnvelope(rawBody: string): RawExtractedChatPayload | null {
  const trimmed = rawBody.trim();
  if (!trimmed.startsWith('{')) {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object') {
    return null;
  }
  const obj = parsed as Record<string, unknown>;
  const toolCalls: Array<{ name: string; args: Record<string, unknown> }> = [];
  const textParts: string[] = [];

  if ('probeRequests' in obj || 'markdown' in obj || ('toolCall' in obj && !('choices' in obj))) {
    if (typeof obj['markdown'] === 'string') {
      textParts.push(obj['markdown']);
    }
    if (Array.isArray(obj['probeRequests'])) {
      for (const item of obj['probeRequests']) {
        if (item && typeof item === 'object') {
          const rec = item as Record<string, unknown>;
          if (typeof rec['name'] === 'string') {
            const rawArgs = rec['args'];
            toolCalls.push({
              name: rec['name'],
              args:
                rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)
                  ? (rawArgs as Record<string, unknown>)
                  : {},
            });
          }
        }
      }
    }
    if (obj['toolCall'] && typeof obj['toolCall'] === 'object') {
      const tc = obj['toolCall'] as Record<string, unknown>;
      if (tc && typeof tc === 'object' && typeof tc['name'] === 'string') {
        const rawArgs = tc['args'];
        toolCalls.push({
          name: tc['name'],
          args:
            rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)
              ? (rawArgs as Record<string, unknown>)
              : {},
        });
      }
    }
    return { rawMarkdown: textParts.join('\n'), rawToolCalls: toolCalls };
  }

  if (Array.isArray(obj['choices']) && obj['choices'].length > 0) {
    const first = obj['choices'][0] as Record<string, unknown> | undefined;
    const message = first?.['message'] as Record<string, unknown> | undefined;
    if (typeof message?.['content'] === 'string') {
      textParts.push(message['content']);
    }
    if (Array.isArray(message?.['tool_calls'])) {
      for (const tc of message['tool_calls']) {
        if (tc && typeof tc === 'object') {
          const fn = (tc as Record<string, unknown>)['function'] as
            | Record<string, unknown>
            | undefined;
          if (typeof fn?.['name'] === 'string') {
            let fnArgs: Record<string, unknown> = {};
            if (typeof fn['arguments'] === 'string') {
              try {
                const parsedArgs = JSON.parse(fn['arguments']) as unknown;
                if (parsedArgs && typeof parsedArgs === 'object' && !Array.isArray(parsedArgs)) {
                  fnArgs = parsedArgs as Record<string, unknown>;
                }
              } catch {
                fnArgs = {};
              }
            } else if (fn['arguments'] && typeof fn['arguments'] === 'object') {
              fnArgs = fn['arguments'] as Record<string, unknown>;
            }
            toolCalls.push({ name: fn['name'], args: fnArgs });
          }
        }
      }
    }
    return { rawMarkdown: textParts.join('\n'), rawToolCalls: toolCalls };
  }

  if (Array.isArray(obj['content']) && obj['content'].length > 0) {
    for (const block of obj['content']) {
      if (block && typeof block === 'object') {
        const rec = block as Record<string, unknown>;
        if (rec['type'] === 'text' && typeof rec['text'] === 'string') {
          textParts.push(rec['text']);
        } else if (rec['type'] === 'tool_use' && typeof rec['name'] === 'string') {
          const inp = rec['input'];
          toolCalls.push({
            name: rec['name'],
            args:
              inp && typeof inp === 'object' && !Array.isArray(inp)
                ? (inp as Record<string, unknown>)
                : {},
          });
        }
      }
    }
    return { rawMarkdown: textParts.join('\n'), rawToolCalls: toolCalls };
  }

  if (Array.isArray(obj['candidates']) && obj['candidates'].length > 0) {
    const cand = obj['candidates'][0] as Record<string, unknown> | undefined;
    const content = cand?.['content'] as Record<string, unknown> | undefined;
    const parts = content?.['parts'];
    if (Array.isArray(parts)) {
      for (const p of parts) {
        if (p && typeof p === 'object') {
          const rec = p as Record<string, unknown>;
          if (typeof rec['text'] === 'string') {
            textParts.push(rec['text']);
          }
          if (rec['functionCall'] && typeof rec['functionCall'] === 'object') {
            const fc = rec['functionCall'] as Record<string, unknown>;
            if (typeof fc['name'] === 'string') {
              const rawArgs = fc['args'];
              toolCalls.push({
                name: fc['name'],
                args:
                  rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)
                    ? (rawArgs as Record<string, unknown>)
                    : {},
              });
            }
          }
        }
      }
    }
    return { rawMarkdown: textParts.join('\n'), rawToolCalls: toolCalls };
  }

  return null;
}

function inferAffectedPathsFromMarkdown(markdown: string): string[] {
  const found = new Set<string>();
  const backtickRe = /`([A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8})`/g;
  for (const match of markdown.matchAll(backtickRe)) {
    const candidate = (match[1] ?? '').trim().replace(/^\.\//, '');
    if (
      candidate &&
      !candidate.startsWith('/') &&
      !candidate.includes('..') &&
      !candidate.includes('://')
    ) {
      found.add(candidate);
    }
  }
  return Array.from(found);
}

function extractFirstMarkdownHeading(markdown: string, fallback: string): string {
  for (const rawLine of markdown.split(/\r?\n/)) {
    const m = /^#{1,3}\s+(.+?)\s*$/.exec(rawLine.trim());
    if (m && m[1]) {
      return m[1].replace(/^Plan:\s*/i, '').trim() || fallback;
    }
  }
  return fallback;
}

export function parseConversationalTurnOutput(
  rawBodyOrAccumulated: string,
  mode: 'ask' | 'plan',
  promptFallbackTitle: string,
  secretToScrub?: string,
  allowProbes = true,
): StreamChatTurnResult {
  const envelopeExtracted = extractChatPayloadFromJsonEnvelope(rawBodyOrAccumulated);
  let workingMarkdown = envelopeExtracted ? envelopeExtracted.rawMarkdown : rawBodyOrAccumulated;
  const rawCalls: Array<{ name: string; args: Record<string, unknown> }> = envelopeExtracted
    ? [...envelopeExtracted.rawToolCalls]
    : [];

  const probeBlockRe = /```kytin-probe\s*([\s\S]*?)```/gi;
  workingMarkdown = workingMarkdown.replace(probeBlockRe, (_full, inner: string) => {
    try {
      const parsed = JSON.parse(inner.trim()) as Record<string, unknown>;
      const list = Array.isArray(parsed['probes'])
        ? parsed['probes']
        : Array.isArray(parsed['probeRequests'])
          ? parsed['probeRequests']
          : parsed['name']
            ? [parsed]
            : [];
      for (const item of list) {
        if (item && typeof item === 'object') {
          const rec = item as Record<string, unknown>;
          if (typeof rec['name'] === 'string') {
            const a = rec['args'];
            rawCalls.push({
              name: rec['name'],
              args:
                a && typeof a === 'object' && !Array.isArray(a)
                  ? (a as Record<string, unknown>)
                  : {},
            });
          }
        }
      }
    } catch {
      // Strip malformed probe block safely
    }
    return '';
  });

  let explicitTitle: string | null = null;
  let explicitPaths: string[] | null = null;
  let explicitConflicts: string[] | undefined;

  const planMetaRe = /```kytin-plan-meta\s*([\s\S]*?)```/gi;
  workingMarkdown = workingMarkdown.replace(planMetaRe, (_full, inner: string) => {
    try {
      const parsed = JSON.parse(inner.trim()) as Record<string, unknown>;
      if (typeof parsed['title'] === 'string' && parsed['title'].trim()) {
        explicitTitle = parsed['title'].trim();
      }
      if (Array.isArray(parsed['affectedPaths'])) {
        explicitPaths = parsed['affectedPaths'].filter(
          (p): p is string => typeof p === 'string' && p.trim().length > 0,
        );
      }
      if (Array.isArray(parsed['potentialRuleConflicts'])) {
        explicitConflicts = parsed['potentialRuleConflicts'].filter(
          (c): c is string => typeof c === 'string' && c.trim().length > 0,
        );
      }
    } catch {
      // Ignore malformed metadata block
    }
    return '';
  });

  const trimmedBareJson = workingMarkdown.trim();
  if (trimmedBareJson.startsWith('{') && trimmedBareJson.endsWith('}')) {
    try {
      const bareObj = JSON.parse(trimmedBareJson) as Record<string, unknown>;
      const bareList = Array.isArray(bareObj['probeRequests'])
        ? bareObj['probeRequests']
        : Array.isArray(bareObj['probes'])
          ? bareObj['probes']
          : null;
      if (bareList) {
        for (const item of bareList) {
          if (item && typeof item === 'object') {
            const rec = item as Record<string, unknown>;
            if (typeof rec['name'] === 'string') {
              const a = rec['args'];
              rawCalls.push({
                name: rec['name'],
                args:
                  a && typeof a === 'object' && !Array.isArray(a)
                    ? (a as Record<string, unknown>)
                    : {},
              });
            }
          }
        }
        workingMarkdown = typeof bareObj['markdown'] === 'string' ? bareObj['markdown'] : '';
      }
    } catch {
      // Plain text starting with '{'
    }
  }

  const validatedProbes: ChatProbeToolRequest[] = [];
  for (const call of rawCalls) {
    const toolName = call.name.trim();
    if (!isReadOnlyProbeToolName(toolName)) {
      const scrubbedName = redactSecretValue(toolName, secretToScrub);
      throw new ProposerRelayError(
        `Conversational ${mode} mode denied non-read-only tool "${scrubbedName}". Allowed tools: [${READ_ONLY_PROBE_TOOLS.join(', ')}].`,
        undefined,
        scrubbedName,
      );
    }
    if (allowProbes) {
      const scrubbedArgs = (scrubUnknownObject(call.args, secretToScrub) ?? {}) as Record<
        string,
        unknown
      >;
      validatedProbes.push({
        name: toolName as ReadOnlyProbeToolName,
        args: scrubbedArgs,
      });
    }
  }

  const cleanMarkdown = redactSecretValue(workingMarkdown.trim(), secretToScrub);
  const planDraft =
    mode === 'plan'
      ? {
          title: redactSecretValue(
            explicitTitle ?? extractFirstMarkdownHeading(cleanMarkdown, promptFallbackTitle),
            secretToScrub,
          ),
          affectedPaths: (explicitPaths ?? inferAffectedPathsFromMarkdown(cleanMarkdown)).map((p) =>
            redactSecretValue(p, secretToScrub),
          ),
          ...(explicitConflicts
            ? {
                potentialRuleConflicts: explicitConflicts.map((c) =>
                  redactSecretValue(c, secretToScrub),
                ),
              }
            : {}),
        }
      : null;

  return {
    markdown: cleanMarkdown,
    ...(validatedProbes.length > 0 ? { probeRequests: validatedProbes } : {}),
    ...(planDraft ? { planDraft } : {}),
  };
}

export class ProposerRelay {
  private readonly _vault: KytinSecretVault;
  private readonly _fetch: ProposerFetchFn;
  private readonly _defaultLlamaServerUrl: string;
  private readonly _defaultVllmUrl: string;
  private readonly _timeoutMs: number;
  private readonly _defaultProbeExecutor?: ChatProbeExecutorFn;
  private readonly _getAirGapConfig?: () => AirGapConfigSnapshot;

  public constructor(options: ProposerRelayOptions) {
    this._vault = options.secretVault;
    this._fetch = options.fetchImpl ?? ((url, init) => fetch(url, init));
    this._defaultLlamaServerUrl = (options.defaultLlamaServerUrl ?? 'http://127.0.0.1:8080').replace(
      /\/$/,
      '',
    );
    this._defaultVllmUrl = (options.defaultVllmUrl ?? 'http://127.0.0.1:8000').replace(/\/$/, '');
    this._timeoutMs = options.timeoutMs ?? 30_000;
    this._defaultProbeExecutor = options.defaultProbeExecutor;
    this._getAirGapConfig = options.getAirGapConfig;
  }

  private _resolveProviderTargetBaseUrl(
    provider: ProviderChoice,
    providerBaseUrl?: string | null,
  ): string {
    if (providerBaseUrl && providerBaseUrl.trim()) {
      return providerBaseUrl.trim();
    }
    if (provider === 'gemini') {
      return 'https://generativelanguage.googleapis.com';
    }
    if (provider === 'claude') {
      return 'https://api.anthropic.com';
    }
    if (provider === 'grok') {
      return 'https://api.x.ai';
    }
    if (provider === 'vllm') {
      return this._defaultVllmUrl;
    }
    return this._defaultLlamaServerUrl;
  }

  private _resolveApiKeyForRequest(
    provider: ProviderChoice,
    customModelId?: string | null,
  ): string | undefined {
    if (customModelId && this._vault.hasProviderKey(customModelId)) {
      return this._vault.resolveKeyForMainHeader(customModelId);
    }
    if (isCloudBYOKProvider(provider)) {
      return this._vault.resolveKeyForMainHeader(provider);
    }
    if (this._vault.hasProviderKey('openai_compatible')) {
      return this._vault.resolveKeyForMainHeader('openai_compatible');
    }
    return undefined;
  }

  public proposeAgentStep(
    request: ProposerStepRequest,
    signal?: AbortSignal,
    onDelta?: ProposerDeltaCallback,
  ): Promise<ProposerStepOutput> {
    return this.proposeStep(request, signal, onDelta);
  }

  public async proposeStep(
    request: ProposerStepRequest,
    signal?: AbortSignal,
    onDelta?: ProposerDeltaCallback,
  ): Promise<ProposerStepOutput> {
    if (signal?.aborted) {
      throw createAbortError('ProposerRelay request was aborted.');
    }

    if (
      !SUPPORTED_LLM_BACKENDS.includes(request.provider) &&
      request.provider !== 'deterministic'
    ) {
      throw new ProposerRelayError(`Unsupported proposer provider "${String(request.provider)}".`);
    }

    const stepIndex = request.stepIndex ?? 0;
    const streamId = request.streamId?.trim() || (onDelta ? `proposer-step-${stepIndex}` : '');
    const streamingEnabled = Boolean(onDelta || request.streamId);

    if (request.provider === 'deterministic' && !request.providerBaseUrl) {
      const mockOut = this._synthesizeDeterministicMockStep(request);
      if (streamingEnabled && onDelta && streamId) {
        const serialized = JSON.stringify(mockOut);
        onDelta({
          streamId,
          stepIndex,
          deltaText: serialized,
          accumulatedChars: serialized.length,
          done: false,
        });
        onDelta({
          streamId,
          stepIndex,
          deltaText: '',
          accumulatedChars: serialized.length,
          done: true,
        });
      }
      return mockOut;
    }

    const targetBaseUrl = this._resolveProviderTargetBaseUrl(
      request.provider,
      request.providerBaseUrl,
    );
    assertOutboundUrlAllowed(
      targetBaseUrl,
      this._getAirGapConfig?.(),
      `proposer:${request.provider}`,
    );

    const modelId = request.modelId?.trim() || DEFAULT_MODELS[request.provider];
    const apiKey = this._resolveApiKeyForRequest(request.provider, request.customModelId);
    const initialCall = this._buildProviderHttpCall(
      request,
      modelId,
      apiKey,
      streamingEnabled,
      'native_strict',
    );
    assertOutboundUrlAllowed(
      initialCall.url,
      this._getAirGapConfig?.(),
      `proposer:${request.provider}`,
    );

    const controller = new AbortController();
    let timedOut = false;

    const onCallerAbort = (): void => {
      controller.abort();
    };
    if (signal) {
      if (signal.aborted) {
        throw createAbortError('ProposerRelay request was aborted.');
      }
      signal.addEventListener('abort', onCallerAbort, { once: true });
    }

    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this._timeoutMs);
    timer.unref();

    try {
      let response = await this._fetch(initialCall.url, {
        method: 'POST',
        headers: initialCall.headers,
        body: initialCall.body,
        signal: controller.signal,
      });

      if (signal?.aborted) {
        throw createAbortError('ProposerRelay request was aborted.');
      }

      // Automatic one-shot HTTP 400 fallback for structured-output / forced tool_choice rejection
      const canFallbackOn400 =
        response.status === 400 &&
        !(request.provider === 'claude' && request.extendedThinking === true);
      if (canFallbackOn400) {
        await response.text().catch(() => '');
        const fallbackCall = this._buildProviderHttpCall(
          request,
          modelId,
          apiKey,
          streamingEnabled,
          'fallback',
        );
        assertOutboundUrlAllowed(
          fallbackCall.url,
          this._getAirGapConfig?.(),
          `proposer:${request.provider}`,
        );
        response = await this._fetch(fallbackCall.url, {
          method: 'POST',
          headers: fallbackCall.headers,
          body: fallbackCall.body,
          signal: controller.signal,
        });
        if (signal?.aborted) {
          throw createAbortError('ProposerRelay request was aborted.');
        }
      }

      if (!response.ok || response.status >= 400) {
        const errBodyText = await response.text();
        throw new ProposerRelayError(
          `Proposer ${request.provider} HTTP ${response.status}: ${redactSecretValue(errBodyText, apiKey)}`,
          response.status,
        );
      }

      const contentType = (
        readHeaderCaseInsensitive(response.headers, 'content-type') ?? ''
      ).toLowerCase();
      const isPlainJsonHeader =
        contentType.includes('application/json') &&
        !contentType.includes('text/event-stream') &&
        !contentType.includes('ndjson');

      if (streamingEnabled && response.body && !isPlainJsonHeader) {
        return await this._consumeStreamingBody(response.body, {
          streamId: streamId || `proposer-step-${stepIndex}`,
          stepIndex,
          apiKey,
          signal,
          onDelta,
        });
      }

      const bodyText = await response.text();
      if (signal?.aborted) {
        throw createAbortError('ProposerRelay request was aborted.');
      }

      const trimmedStart = bodyText.trimStart();
      if (
        streamingEnabled &&
        !isPlainJsonHeader &&
        (trimmedStart.startsWith('data:') || trimmedStart.startsWith('event:'))
      ) {
        return this._consumeSseOrNdjsonText(bodyText, {
          streamId: streamId || `proposer-step-${stepIndex}`,
          stepIndex,
          apiKey,
          onDelta,
        });
      }

      const parsedOut = parseProposerStepOutput(bodyText, apiKey);
      if (streamingEnabled && onDelta && streamId) {
        const safeEcho = JSON.stringify(parsedOut);
        onDelta({
          streamId,
          stepIndex,
          deltaText: safeEcho,
          accumulatedChars: safeEcho.length,
          done: false,
        });
        onDelta({
          streamId,
          stepIndex,
          deltaText: '',
          accumulatedChars: safeEcho.length,
          done: true,
        });
      }
      return parsedOut;
    } catch (err) {
      if (signal?.aborted) {
        throw createAbortError('ProposerRelay request was aborted.');
      }
      if (timedOut) {
        throw new ProposerRelayError(
          `Proposer ${request.provider} request timed out after ${this._timeoutMs}ms.`,
        );
      }
      if (err instanceof Error && err.name === 'AbortError') {
        throw createAbortError(redactSecretValue(err.message, apiKey));
      }
      if (err instanceof AirGapEgressBlockedError) {
        throw err;
      }
      if (err instanceof ProposerRelayError) {
        throw new ProposerRelayError(redactSecretValue(err.message, apiKey), err.statusCode);
      }
      const rawMsg = err instanceof Error ? err.message : String(err);
      throw new ProposerRelayError(redactSecretValue(rawMsg, apiKey));
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onCallerAbort);
    }
  }

  private async _consumeStreamingBody(
    body: ProposerBodyStreamLike,
    ctx: {
      readonly streamId: string;
      readonly stepIndex: number;
      readonly apiKey?: string;
      readonly signal?: AbortSignal;
      readonly onDelta?: ProposerDeltaCallback;
    },
  ): Promise<ProposerStepOutput> {
    let rawAll = '';
    let lineBuffer = '';
    let accumulatedSafeText = '';
    let emittedAnyDelta = false;

    const processLine = (rawLine: string): void => {
      const line = rawLine.trim();
      if (!line || line.startsWith(':') || line.startsWith('event:') || line.startsWith('id:')) {
        return;
      }
      const jsonCandidate = line.startsWith('data:') ? line.slice(5).trim() : line;
      if (!jsonCandidate || jsonCandidate === '[DONE]') {
        return;
      }
      const piece = extractDeltaTextFromJsonLine(jsonCandidate);
      if (piece !== null && piece.length > 0) {
        const safeDelta = redactSecretValue(piece, ctx.apiKey);
        accumulatedSafeText += safeDelta;
        emittedAnyDelta = true;
        ctx.onDelta?.({
          streamId: ctx.streamId,
          stepIndex: ctx.stepIndex,
          deltaText: safeDelta,
          accumulatedChars: accumulatedSafeText.length,
          done: false,
        });
      }
    };

    for await (const chunk of iterateBodyChunks(body)) {
      if (ctx.signal?.aborted) {
        throw createAbortError('ProposerRelay request was aborted.');
      }
      rawAll += chunk;
      lineBuffer += chunk.replace(/\r\n/g, '\n').replace(/\r/g, '\n');

      let nl = lineBuffer.indexOf('\n');
      while (nl !== -1) {
        const line = lineBuffer.slice(0, nl);
        lineBuffer = lineBuffer.slice(nl + 1);
        processLine(line);
        nl = lineBuffer.indexOf('\n');
      }
    }

    if (lineBuffer.trim().length > 0) {
      processLine(lineBuffer);
    }

    if (!emittedAnyDelta) {
      const parsedFallback = parseProposerStepOutput(rawAll, ctx.apiKey);
      const safeSerialized = JSON.stringify(parsedFallback);
      ctx.onDelta?.({
        streamId: ctx.streamId,
        stepIndex: ctx.stepIndex,
        deltaText: safeSerialized,
        accumulatedChars: safeSerialized.length,
        done: false,
      });
      ctx.onDelta?.({
        streamId: ctx.streamId,
        stepIndex: ctx.stepIndex,
        deltaText: '',
        accumulatedChars: safeSerialized.length,
        done: true,
      });
      return parsedFallback;
    }

    ctx.onDelta?.({
      streamId: ctx.streamId,
      stepIndex: ctx.stepIndex,
      deltaText: '',
      accumulatedChars: accumulatedSafeText.length,
      done: true,
    });

    return parseProposerStepOutput(accumulatedSafeText, ctx.apiKey);
  }

  private _consumeSseOrNdjsonText(
    rawText: string,
    ctx: {
      readonly streamId: string;
      readonly stepIndex: number;
      readonly apiKey?: string;
      readonly onDelta?: ProposerDeltaCallback;
    },
  ): ProposerStepOutput {
    const lines = rawText.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
    let accumulatedSafeText = '';
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith(':') || line.startsWith('event:') || line.startsWith('id:')) {
        continue;
      }
      const jsonCandidate = line.startsWith('data:') ? line.slice(5).trim() : line;
      if (!jsonCandidate || jsonCandidate === '[DONE]') {
        continue;
      }
      const piece = extractDeltaTextFromJsonLine(jsonCandidate);
      if (piece !== null && piece.length > 0) {
        const safeDelta = redactSecretValue(piece, ctx.apiKey);
        accumulatedSafeText += safeDelta;
        ctx.onDelta?.({
          streamId: ctx.streamId,
          stepIndex: ctx.stepIndex,
          deltaText: safeDelta,
          accumulatedChars: accumulatedSafeText.length,
          done: false,
        });
      }
    }

    ctx.onDelta?.({
      streamId: ctx.streamId,
      stepIndex: ctx.stepIndex,
      deltaText: '',
      accumulatedChars: accumulatedSafeText.length,
      done: true,
    });

    return parseProposerStepOutput(accumulatedSafeText, ctx.apiKey);
  }

  private _collectRedactionSecrets(activeApiKey?: string): string[] {
    const out = new Set<string>();
    if (activeApiKey && activeApiKey.trim()) {
      out.add(activeApiKey.trim());
    }
    try {
      for (const status of this._vault.listProviderStatuses()) {
        if (!status.configured) {
          continue;
        }
        try {
          const val = this._vault.resolveProviderKey(status.provider);
          if (val && val.trim()) {
            out.add(val.trim());
          }
        } catch {
          // Ignore individual unreadable entries
        }
      }
    } catch {
      // Ignore vault unavailable errors
    }
    return Array.from(out);
  }

  private _buildProviderHttpCall(
    request: ProposerStepRequest,
    modelId: string,
    apiKey?: string,
    streaming = false,
    schemaMode: 'native_strict' | 'fallback' = 'native_strict',
  ): { url: string; headers: Record<string, string>; body: string } {
    const userPayload = buildUserPromptPayload(request, this._collectRedactionSecrets(apiKey));
    const acceptHeader = streaming ? 'text/event-stream, application/json' : 'application/json';

    if (request.provider === 'gemini') {
      const base = (
        request.providerBaseUrl ?? 'https://generativelanguage.googleapis.com'
      ).replace(/\/$/, '');
      const actionSuffix = streaming ? ':streamGenerateContent?alt=sse' : ':generateContent';
      const generationConfig: Record<string, unknown> = {
        responseMimeType: 'application/json',
        ...(schemaMode === 'native_strict'
          ? { responseSchema: buildProposerStepJsonSchema(request.allowedTools, 'gemini') }
          : {}),
        temperature: 0.1,
      };
      return {
        url: `${base}/v1beta/models/${encodeURIComponent(modelId)}${actionSuffix}`,
        headers: {
          'Content-Type': 'application/json',
          Accept: acceptHeader,
          'x-goog-api-key': apiKey ?? '',
        },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: SYSTEM_PROMPT }] },
          contents: [{ role: 'user', parts: [{ text: userPayload }] }],
          generationConfig,
        }),
      };
    }

    if (request.provider === 'claude') {
      const base = (request.providerBaseUrl ?? 'https://api.anthropic.com').replace(/\/$/, '');
      const useAutoChoice =
        request.extendedThinking === true || schemaMode === 'fallback';
      return {
        url: `${base}/v1/messages`,
        headers: {
          'Content-Type': 'application/json',
          Accept: acceptHeader,
          'x-api-key': apiKey ?? '',
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify({
          model: modelId,
          max_tokens: 2048,
          ...(request.extendedThinking ? {} : { temperature: 0.1 }),
          ...(streaming ? { stream: true } : {}),
          system: SYSTEM_PROMPT,
          tools: [
            {
              name: 'kytin_propose_step',
              description:
                'Propose the next verified BDI hypothesis and toolCall within allowedTools.',
              input_schema: buildProposerStepJsonSchema(request.allowedTools, 'standard'),
            },
          ],
          tool_choice: useAutoChoice
            ? { type: 'auto' }
            : { type: 'tool', name: 'kytin_propose_step' },
          messages: [{ role: 'user', content: userPayload }],
        }),
      };
    }

    const openAiResponseFormat: Record<string, unknown> =
      schemaMode === 'native_strict'
        ? {
            type: 'json_schema',
            json_schema: {
              name: 'kytin_proposer_step',
              strict: false,
              schema: buildProposerStepJsonSchema(request.allowedTools, 'standard'),
            },
          }
        : { type: 'json_object' };

    if (request.provider === 'grok') {
      const base = (request.providerBaseUrl ?? 'https://api.x.ai').replace(/\/$/, '');
      return {
        url: `${base}/v1/chat/completions`,
        headers: {
          'Content-Type': 'application/json',
          Accept: acceptHeader,
          Authorization: `Bearer ${apiKey ?? ''}`,
        },
        body: JSON.stringify({
          model: modelId,
          temperature: 0.1,
          ...(streaming ? { stream: true } : {}),
          response_format: openAiResponseFormat,
          messages: [
            { role: 'system', content: SYSTEM_PROMPT },
            { role: 'user', content: userPayload },
          ],
        }),
      };
    }

    const fallbackBase =
      request.provider === 'vllm' ? this._defaultVllmUrl : this._defaultLlamaServerUrl;
    const localBase = (request.providerBaseUrl ?? fallbackBase).replace(/\/$/, '');
    return {
      url: `${localBase}/v1/chat/completions`,
      headers: {
        'Content-Type': 'application/json',
        Accept: acceptHeader,
        ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
      },
      body: JSON.stringify({
        model: modelId,
        temperature: 0.1,
        ...(streaming ? { stream: true } : {}),
        response_format: openAiResponseFormat,
        messages: [
          { role: 'system', content: SYSTEM_PROMPT },
          { role: 'user', content: userPayload },
        ],
      }),
    };
  }

  private _synthesizeDeterministicMockStep(request: ProposerStepRequest): ProposerStepOutput {
    if (request.allowedTools.includes('list_dir') && request.recentObservations.length === 0) {
      return {
        hypothesis: {
          claim: 'Inspect workspace root layout to ground file targets',
          rationale: 'Epistemic ambiguity is high prior to reading workspace structure.',
        },
        toolCall: {
          name: 'list_dir',
          args: { path: '.' },
        },
      };
    }
    if (request.allowedTools.includes('draft_patch')) {
      return {
        hypothesis: {
          claim: request.desire,
          rationale: 'Submit candidate patch to kytin-certifier under SYMBOLIC_REVISE.',
        },
        toolCall: {
          name: 'draft_patch',
          args: {
            path: 'kytin_patch.ts',
            content: `// Certified desire: ${request.desire}\nexport const certified = true;\n`,
            claims: [request.desire],
          },
        },
      };
    }
    const fallbackTool: BdiToolName = request.allowedTools.includes('run_terminal')
      ? 'run_terminal'
      : request.allowedTools.includes('list_dir')
        ? 'list_dir'
        : (request.allowedTools[0] ?? 'list_dir');
    return {
      hypothesis: {
        claim: `Probe workspace via ${fallbackTool}`,
        rationale: 'Gather empirical observation within active G(pi) policy.',
      },
      toolCall: {
        name: fallbackTool,
        args: fallbackTool === 'run_terminal' ? { command: 'pwd' } : { path: '.' },
      },
    };
  }

  public async streamChatTurn(
    request: StreamChatTurnRequest,
    onDelta?: ChatDeltaCallback,
    signal?: AbortSignal,
    executeProbeTool?: ChatProbeExecutorFn,
  ): Promise<StreamChatTurnResult> {
    if (signal?.aborted) {
      throw createAbortError('ProposerRelay chat request was aborted.');
    }

    if (request.mode !== 'ask' && request.mode !== 'plan') {
      throw new ProposerRelayError(
        `Unsupported conversational mode "${String(request.mode)}"; expected "ask" or "plan".`,
      );
    }

    if (
      !SUPPORTED_LLM_BACKENDS.includes(request.provider) &&
      request.provider !== 'deterministic'
    ) {
      throw new ProposerRelayError(`Unsupported proposer provider "${String(request.provider)}".`);
    }

    const maxRounds = Math.min(
      MAX_CHAT_PROBE_ROUNDS,
      Math.max(0, request.maxProbeRounds ?? MAX_CHAT_PROBE_ROUNDS),
    );
    const probeExecutor = executeProbeTool ?? this._defaultProbeExecutor;
    const accumulatedProbeOutputs: ChatProbeToolOutput[] = [...(request.probeOutputs ?? [])];

    if (!(request.provider === 'deterministic' && !request.providerBaseUrl)) {
      assertOutboundUrlAllowed(
        this._resolveProviderTargetBaseUrl(request.provider, request.providerBaseUrl),
        this._getAirGapConfig?.(),
        `proposer_chat:${request.provider}`,
      );
    }

    const apiKey = this._resolveApiKeyForRequest(request.provider, request.customModelId);
    let roundIdx = request.probeRoundIndex ?? 0;
    let roundsExecuted = 0;

    while (true) {
      if (signal?.aborted) {
        throw createAbortError('ProposerRelay chat request was aborted.');
      }

      const allowProbesThisRound =
        request.allowReadOnlyProbes !== false &&
        (probeExecutor
          ? roundsExecuted < maxRounds
          : request.allowReadOnlyProbes === true && roundIdx < maxRounds);

      const singleResult = await this._streamSingleChatRound(
        {
          ...request,
          probeOutputs: accumulatedProbeOutputs,
          probeRoundIndex: roundIdx,
          allowReadOnlyProbes: allowProbesThisRound,
        },
        apiKey,
        onDelta,
        signal,
      );
      roundsExecuted += 1;

      const requestedProbes = singleResult.probeRequests ?? [];
      if (
        !probeExecutor ||
        requestedProbes.length === 0 ||
        roundsExecuted > maxRounds ||
        !allowProbesThisRound
      ) {
        return {
          ...singleResult,
          roundsExecuted,
        };
      }

      for (const probe of requestedProbes) {
        if (signal?.aborted) {
          throw createAbortError('ProposerRelay chat request was aborted.');
        }
        if (!isReadOnlyProbeToolName(probe.name)) {
          throw new ProposerRelayError(
            `Conversational ${request.mode} mode denied non-read-only tool "${redactSecretValue(probe.name, apiKey)}".`,
          );
        }
        const probeOut = await probeExecutor(probe, signal);
        accumulatedProbeOutputs.push({
          name: probe.name,
          summary: redactSecretValue(probeOut.summary, apiKey),
          content: redactSecretValue(probeOut.content, apiKey),
        });
      }

      roundIdx += 1;
    }
  }

  private async _streamSingleChatRound(
    request: StreamChatTurnRequest,
    apiKey: string | undefined,
    onDelta?: ChatDeltaCallback,
    signal?: AbortSignal,
  ): Promise<StreamChatTurnResult> {
    const probeRoundIndex = request.probeRoundIndex ?? 0;
    const streamId = request.streamId?.trim() || `chat-${request.mode}-${probeRoundIndex}`;
    const streamingEnabled = Boolean(onDelta || request.streamId);

    if (request.provider === 'deterministic' && !request.providerBaseUrl) {
      const hasProbeDriver = Boolean(request.allowReadOnlyProbes === true);
      const mockRes = this._synthesizeDeterministicMockChatTurn(request, hasProbeDriver);
      if (streamingEnabled && onDelta) {
        const fullMd = mockRes.markdown;
        const mid = Math.max(1, Math.floor(fullMd.length / 2));
        const part1 = fullMd.slice(0, mid);
        const part2 = fullMd.slice(mid);
        if (part1.length > 0) {
          onDelta({
            streamId,
            mode: request.mode,
            probeRoundIndex,
            deltaText: part1,
            accumulatedChars: part1.length,
            done: false,
          });
        }
        if (part2.length > 0) {
          onDelta({
            streamId,
            mode: request.mode,
            probeRoundIndex,
            deltaText: part2,
            accumulatedChars: fullMd.length,
            done: false,
          });
        }
        onDelta({
          streamId,
          mode: request.mode,
          probeRoundIndex,
          deltaText: '',
          accumulatedChars: fullMd.length,
          done: true,
        });
      }
      return mockRes;
    }

    const modelId = request.modelId?.trim() || DEFAULT_MODELS[request.provider];
    const { url, headers, body } = this._buildChatHttpCall(
      request,
      modelId,
      apiKey,
      streamingEnabled,
    );
    assertOutboundUrlAllowed(url, this._getAirGapConfig?.(), `proposer_chat:${request.provider}`);

    const controller = new AbortController();
    let timedOut = false;

    const onCallerAbort = (): void => {
      controller.abort();
    };
    if (signal) {
      if (signal.aborted) {
        throw createAbortError('ProposerRelay chat request was aborted.');
      }
      signal.addEventListener('abort', onCallerAbort, { once: true });
    }

    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this._timeoutMs);
    timer.unref();

    try {
      const response = await this._fetch(url, {
        method: 'POST',
        headers,
        body,
        signal: controller.signal,
      });

      if (signal?.aborted) {
        throw createAbortError('ProposerRelay chat request was aborted.');
      }

      if (!response.ok || response.status >= 400) {
        const errBodyText = await response.text();
        throw new ProposerRelayError(
          `Proposer ${request.provider} HTTP ${response.status}: ${redactSecretValue(errBodyText, apiKey)}`,
          response.status,
        );
      }

      const contentType = (
        readHeaderCaseInsensitive(response.headers, 'content-type') ?? ''
      ).toLowerCase();
      const isPlainJsonHeader =
        contentType.includes('application/json') &&
        !contentType.includes('text/event-stream') &&
        !contentType.includes('ndjson');

      if (streamingEnabled && response.body && !isPlainJsonHeader) {
        return await this._consumeChatStreamingBody(response.body, {
          streamId,
          mode: request.mode,
          probeRoundIndex,
          promptFallbackTitle: request.prompt,
          allowProbes: request.allowReadOnlyProbes !== false,
          apiKey,
          signal,
          onDelta,
        });
      }

      const bodyText = await response.text();
      if (signal?.aborted) {
        throw createAbortError('ProposerRelay chat request was aborted.');
      }

      const trimmedStart = bodyText.trimStart();
      if (
        streamingEnabled &&
        !isPlainJsonHeader &&
        (trimmedStart.startsWith('data:') || trimmedStart.startsWith('event:'))
      ) {
        return this._consumeChatSseText(bodyText, {
          streamId,
          mode: request.mode,
          probeRoundIndex,
          promptFallbackTitle: request.prompt,
          allowProbes: request.allowReadOnlyProbes !== false,
          apiKey,
          onDelta,
        });
      }

      const parsedResult = parseConversationalTurnOutput(
        bodyText,
        request.mode,
        request.prompt,
        apiKey,
        request.allowReadOnlyProbes !== false,
      );

      if (streamingEnabled && onDelta) {
        if (parsedResult.markdown.length > 0) {
          onDelta({
            streamId,
            mode: request.mode,
            probeRoundIndex,
            deltaText: parsedResult.markdown,
            accumulatedChars: parsedResult.markdown.length,
            done: false,
          });
        }
        onDelta({
          streamId,
          mode: request.mode,
          probeRoundIndex,
          deltaText: '',
          accumulatedChars: parsedResult.markdown.length,
          done: true,
        });
      }

      return parsedResult;
    } catch (err) {
      if (signal?.aborted) {
        throw createAbortError('ProposerRelay chat request was aborted.');
      }
      if (timedOut) {
        throw new ProposerRelayError(
          `Proposer ${request.provider} chat request timed out after ${this._timeoutMs}ms.`,
        );
      }
      if (err instanceof Error && err.name === 'AbortError') {
        throw createAbortError(redactSecretValue(err.message, apiKey));
      }
      if (err instanceof AirGapEgressBlockedError) {
        throw err;
      }
      if (err instanceof ProposerRelayError) {
        throw new ProposerRelayError(
          redactSecretValue(err.message, apiKey),
          err.statusCode,
          err.deniedToolName ? redactSecretValue(err.deniedToolName, apiKey) : undefined,
        );
      }
      const rawMsg = err instanceof Error ? err.message : String(err);
      throw new ProposerRelayError(redactSecretValue(rawMsg, apiKey));
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onCallerAbort);
    }
  }

  private async _consumeChatStreamingBody(
    body: ProposerBodyStreamLike,
    ctx: {
      readonly streamId: string;
      readonly mode: 'ask' | 'plan';
      readonly probeRoundIndex: number;
      readonly promptFallbackTitle: string;
      readonly allowProbes: boolean;
      readonly apiKey?: string;
      readonly signal?: AbortSignal;
      readonly onDelta?: ChatDeltaCallback;
    },
  ): Promise<StreamChatTurnResult> {
    let rawAll = '';
    let lineBuffer = '';
    let accumulatedSafeText = '';
    let emittedAnyDelta = false;

    const processLine = (rawLine: string): void => {
      const line = rawLine.trim();
      if (!line || line.startsWith(':') || line.startsWith('event:') || line.startsWith('id:')) {
        return;
      }
      const jsonCandidate = line.startsWith('data:') ? line.slice(5).trim() : line;
      if (!jsonCandidate || jsonCandidate === '[DONE]') {
        return;
      }
      const piece = extractDeltaTextFromJsonLine(jsonCandidate);
      if (piece !== null && piece.length > 0) {
        const safeDelta = redactSecretValue(piece, ctx.apiKey);
        accumulatedSafeText += safeDelta;
        emittedAnyDelta = true;
        ctx.onDelta?.({
          streamId: ctx.streamId,
          mode: ctx.mode,
          probeRoundIndex: ctx.probeRoundIndex,
          deltaText: safeDelta,
          accumulatedChars: accumulatedSafeText.length,
          done: false,
        });
      }
    };

    for await (const chunk of iterateBodyChunks(body)) {
      if (ctx.signal?.aborted) {
        throw createAbortError('ProposerRelay chat request was aborted.');
      }
      rawAll += chunk;
      lineBuffer += chunk.replace(/\r\n/g, '\n').replace(/\r/g, '\n');

      let nl = lineBuffer.indexOf('\n');
      while (nl !== -1) {
        const line = lineBuffer.slice(0, nl);
        lineBuffer = lineBuffer.slice(nl + 1);
        processLine(line);
        nl = lineBuffer.indexOf('\n');
      }
    }

    if (lineBuffer.trim().length > 0) {
      processLine(lineBuffer);
    }

    if (!emittedAnyDelta) {
      const fallback = parseConversationalTurnOutput(
        rawAll,
        ctx.mode,
        ctx.promptFallbackTitle,
        ctx.apiKey,
        ctx.allowProbes,
      );
      if (fallback.markdown.length > 0) {
        ctx.onDelta?.({
          streamId: ctx.streamId,
          mode: ctx.mode,
          probeRoundIndex: ctx.probeRoundIndex,
          deltaText: fallback.markdown,
          accumulatedChars: fallback.markdown.length,
          done: false,
        });
      }
      ctx.onDelta?.({
        streamId: ctx.streamId,
        mode: ctx.mode,
        probeRoundIndex: ctx.probeRoundIndex,
        deltaText: '',
        accumulatedChars: fallback.markdown.length,
        done: true,
      });
      return fallback;
    }

    ctx.onDelta?.({
      streamId: ctx.streamId,
      mode: ctx.mode,
      probeRoundIndex: ctx.probeRoundIndex,
      deltaText: '',
      accumulatedChars: accumulatedSafeText.length,
      done: true,
    });

    return parseConversationalTurnOutput(
      accumulatedSafeText,
      ctx.mode,
      ctx.promptFallbackTitle,
      ctx.apiKey,
      ctx.allowProbes,
    );
  }

  private _consumeChatSseText(
    rawText: string,
    ctx: {
      readonly streamId: string;
      readonly mode: 'ask' | 'plan';
      readonly probeRoundIndex: number;
      readonly promptFallbackTitle: string;
      readonly allowProbes: boolean;
      readonly apiKey?: string;
      readonly onDelta?: ChatDeltaCallback;
    },
  ): StreamChatTurnResult {
    const lines = rawText.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
    let accumulatedSafeText = '';

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith(':') || line.startsWith('event:') || line.startsWith('id:')) {
        continue;
      }
      const jsonCandidate = line.startsWith('data:') ? line.slice(5).trim() : line;
      if (!jsonCandidate || jsonCandidate === '[DONE]') {
        continue;
      }
      const piece = extractDeltaTextFromJsonLine(jsonCandidate);
      if (piece !== null && piece.length > 0) {
        const safeDelta = redactSecretValue(piece, ctx.apiKey);
        accumulatedSafeText += safeDelta;
        ctx.onDelta?.({
          streamId: ctx.streamId,
          mode: ctx.mode,
          probeRoundIndex: ctx.probeRoundIndex,
          deltaText: safeDelta,
          accumulatedChars: accumulatedSafeText.length,
          done: false,
        });
      }
    }

    ctx.onDelta?.({
      streamId: ctx.streamId,
      mode: ctx.mode,
      probeRoundIndex: ctx.probeRoundIndex,
      deltaText: '',
      accumulatedChars: accumulatedSafeText.length,
      done: true,
    });

    return parseConversationalTurnOutput(
      accumulatedSafeText,
      ctx.mode,
      ctx.promptFallbackTitle,
      ctx.apiKey,
      ctx.allowProbes,
    );
  }

  private _buildChatHttpCall(
    request: StreamChatTurnRequest,
    modelId: string,
    apiKey?: string,
    streaming = false,
  ): { url: string; headers: Record<string, string>; body: string } {
    const systemPrompt =
      request.mode === 'plan' ? CHAT_PLAN_SYSTEM_PROMPT : CHAT_ASK_SYSTEM_PROMPT;
    const userPayload = buildChatUserPromptPayload(request, request.probeOutputs ?? []);
    const acceptHeader = streaming ? 'text/event-stream, application/json' : 'application/json';
    const history = request.history ?? [];

    if (request.provider === 'gemini') {
      const base = (
        request.providerBaseUrl ?? 'https://generativelanguage.googleapis.com'
      ).replace(/\/$/, '');
      const actionSuffix = streaming ? ':streamGenerateContent?alt=sse' : ':generateContent';
      const geminiContents = [
        ...history.map((h) => ({
          role: h.role === 'assistant' ? 'model' : 'user',
          parts: [{ text: h.content }],
        })),
        { role: 'user', parts: [{ text: userPayload }] },
      ];
      return {
        url: `${base}/v1beta/models/${encodeURIComponent(modelId)}${actionSuffix}`,
        headers: {
          'Content-Type': 'application/json',
          Accept: acceptHeader,
          'x-goog-api-key': apiKey ?? '',
        },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemPrompt }] },
          contents: geminiContents,
          generationConfig: {
            temperature: 0.2,
          },
        }),
      };
    }

    if (request.provider === 'claude') {
      const base = (request.providerBaseUrl ?? 'https://api.anthropic.com').replace(/\/$/, '');
      const anthropicMessages = [
        ...history.map((h) => ({
          role: h.role,
          content: h.content,
        })),
        { role: 'user', content: userPayload },
      ];
      return {
        url: `${base}/v1/messages`,
        headers: {
          'Content-Type': 'application/json',
          Accept: acceptHeader,
          'x-api-key': apiKey ?? '',
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify({
          model: modelId,
          max_tokens: 2048,
          temperature: 0.2,
          ...(streaming ? { stream: true } : {}),
          system: systemPrompt,
          messages: anthropicMessages,
        }),
      };
    }

    if (request.provider === 'grok') {
      const base = (request.providerBaseUrl ?? 'https://api.x.ai').replace(/\/$/, '');
      return {
        url: `${base}/v1/chat/completions`,
        headers: {
          'Content-Type': 'application/json',
          Accept: acceptHeader,
          Authorization: `Bearer ${apiKey ?? ''}`,
        },
        body: JSON.stringify({
          model: modelId,
          temperature: 0.2,
          ...(streaming ? { stream: true } : {}),
          messages: [
            { role: 'system', content: systemPrompt },
            ...history.map((h) => ({ role: h.role, content: h.content })),
            { role: 'user', content: userPayload },
          ],
        }),
      };
    }

    const fallbackBase =
      request.provider === 'vllm' ? this._defaultVllmUrl : this._defaultLlamaServerUrl;
    const localBase = (request.providerBaseUrl ?? fallbackBase).replace(/\/$/, '');
    return {
      url: `${localBase}/v1/chat/completions`,
      headers: {
        'Content-Type': 'application/json',
        Accept: acceptHeader,
        ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
      },
      body: JSON.stringify({
        model: modelId,
        temperature: 0.2,
        ...(streaming ? { stream: true } : {}),
        messages: [
          { role: 'system', content: systemPrompt },
          ...history.map((h) => ({ role: h.role, content: h.content })),
          { role: 'user', content: userPayload },
        ],
      }),
    };
  }

  private _synthesizeDeterministicMockChatTurn(
    request: StreamChatTurnRequest,
    hasProbeDriver = false,
  ): StreamChatTurnResult {
    const obsCount = request.recentObservations?.length ?? 0;
    const probeCount = request.probeOutputs?.length ?? 0;
    const roundIdx = request.probeRoundIndex ?? 0;

    if (
      hasProbeDriver &&
      request.allowReadOnlyProbes !== false &&
      obsCount === 0 &&
      probeCount === 0 &&
      roundIdx === 0
    ) {
      return {
        markdown: '',
        probeRequests: [{ name: 'list_dir', args: { path: '.' } }],
      };
    }

    const observedFiles = (request.recentObservations ?? [])
      .map((o) => o.path)
      .filter((p): p is string => Boolean(p && p !== '.'));
    const targetPath = observedFiles[0] ?? 'kytin_patch.ts';
    const ruleSummary =
      request.beliefSummary && request.beliefSummary.length > 0
        ? request.beliefSummary.join('; ')
        : 'No locked rules violated';

    if (request.mode === 'plan') {
      const title = request.prompt.trim() || 'Verified Implementation Plan';
      const markdown = [
        `# ${title}`,
        '',
        '## Grounded Summary',
        `Inspected workspace context (${obsCount + probeCount} observation(s)) against locked rules (${ruleSummary}).`,
        '',
        '## Affected Files',
        `- \`${targetPath}\``,
        '',
        '## Verification Steps',
        '1. Draft candidate implementation in virtual buffer.',
        '2. Verify symbolic Z3 invariants, CBF viability margin, and sandbox execution.',
        '3. Issue Three-Key `WriteGateReceipt` before writing to disk.',
      ].join('\n');

      return {
        markdown,
        planDraft: {
          title,
          affectedPaths: [targetPath],
        },
      };
    }

    const markdown = [
      '### Workspace Summary',
      `Read-only inspection completed for **${request.prompt.trim()}** across ${obsCount + probeCount} workspace observation(s).`,
      '',
      `- Primary file context: \`${targetPath}\``,
      `- Active rules checked: ${ruleSummary}`,
    ].join('\n');

    return {
      markdown,
    };
  }
}
