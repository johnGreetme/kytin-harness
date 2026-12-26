/**
 * Universal Plain-English Glossary (`common/glossary.ts`).
 *
 * Pure zero-dependency module (zero `node:*` imports) so both `@kytin/core` Node runtimes
 * and strict-CSP browser Webviews share one authoritative glossary.
 */

export interface KytinGlossaryEntry {
  readonly label: string;
  readonly plainText: string;
  readonly technicalNote: string;
}

export const KYTIN_PLAIN_GLOSSARY = Object.freeze({
  certified_u: {
    label: 'Locked Rules',
    plainText:
      'Project rules that Kytin enforces deterministically before any AI edit is allowed to touch your files.',
    technicalNote:
      'Deterministic .resin structural predicates + narrow grounded Z3 safety envelopes verified before WriteGate release.',
  },
  viability: {
    label: 'Safety Margin',
    plainText:
      'Shows how comfortably the agent is staying within your step, memory, and workspace rule limits.',
    technicalNote: 'Discrete-time Control Barrier Function margin V(s) >= 0.',
  },
  tension: {
    label: 'Checks Remaining',
    plainText:
      'How many open verification checks or rule conflicts still need to reach zero before a change is ready.',
    technicalNote: 'Elimination tension D(c) converging to 0.0.',
  },
  policy: {
    label: 'Next Step',
    plainText:
      'How Kytin chooses the safest next move—reading files first, refining a draft, or preparing a verified edit.',
    technicalNote: 'CBF-constrained deterministic policy controller G(pi) ranking.',
  },
  edit_approval: {
    label: 'Edit Approval',
    plainText:
      'Choose whether verified changes wait for your sign-off (Review Every Edit) or apply automatically once all three checks pass.',
    technicalNote: 'Three-Key WriteGateReceipt + SHA-256 manifest digest lock.',
  },
  courage_pivot: {
    label: 'Needs Clarification',
    plainText:
      'Instead of guessing or faking a fix when rules conflict or a detail is missing, Kytin pauses to ask you directly.',
    technicalNote: 'COURAGE_PIVOT anti-hallucination halt.',
  },
  parallel_worktrees: {
    label: 'Isolated Worktrees',
    plainText:
      'Run tasks side-by-side in isolated Git worktrees and merge each one only after all four safety locks pass.',
    technicalNote: 'Isolated .kytin/worktrees/* workers + Four-Lock Merge Gate.',
  },
  gpu_sleep: {
    label: 'GPU Sleep',
    plainText:
      'Automatically flushes workspace state and unloads local model weights down to 0% VRAM when idle.',
    technicalNote: 'CERTIFY_SLEEP WAL flush + 0% local VRAM dormancy.',
  },
  air_gap_lock: {
    label: 'Air-Gap Lock',
    plainText:
      'Blocks all outbound public internet requests so verification and local AI stay 100% inside your machine or private LAN.',
    technicalNote: 'Strict zero-egress URL firewall allowing loopback & RFC1918/Tailscale CIDRs only.',
  },
  byok_models: {
    label: 'Your Models & API Keys',
    plainText:
      'Use $0 local models or connect your own Gemini, Claude, Grok, or OpenAI-compatible keys encrypted at rest.',
    technicalNote:
      'AES-256-GCM vault backed by VS Code SecretStorage or stdin OS Keychain; raw keys are stripped from all configs and logs.',
  },
  verification_engine: {
    label: 'Verification Engine',
    plainText:
      'Checks grounded Z3 safety margins and runs isolated sandbox checks on every AI edit before files on disk can be modified.',
    technicalNote: 'Compiled native kytin-certifier --standalone loopback sidecar.',
  },
  audit_ledger: {
    label: 'Signed Audit Ledger',
    plainText:
      'Every verified edit writes a tamper-evident cryptographic receipt chained from the very first edit in your project.',
    technicalNote: 'Append-only Ed25519 hash-chained receipts in .kytin/receipts/.',
  },
} as const satisfies Record<string, KytinGlossaryEntry>);

export type KytinGlossaryKey = keyof typeof KYTIN_PLAIN_GLOSSARY;
