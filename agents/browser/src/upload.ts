/**
 * ADR-0363 (E44): what the content script decides when a person attaches files on a governed site. Pure, so it is
 * unit-tested apart from the page. The file is read on the device and never leaves it for this check: the label is
 * read from the file's own metadata with the shared reader the gateway uses (`readEmbeddedLabels`) and decided with the
 * shared decision (`decideLabels`) against the label section of the signed policy.
 *
 * Strict defaults (ADR-0180): no valid policy, an unmapped label, an encrypted file, a file that cannot be read and a
 * file over the size bound all block, unless the policy relaxes that fallback. A file that carries no label is allowed.
 * In `audit` mode a block is recorded as `would_block` and the file goes.
 */
import { BROWSER_LABEL_FILE_MAX_BYTES } from "@regulait/shared/browser-governance/constants";
import type { BrowserLabelPolicy } from "@regulait/shared/browser-governance";
// the shared label reader and decision, bundled from source: pure, no Node built-ins, only fflate and fast-xml-parser
import { decideLabels, readEmbeddedLabels, type EmbeddedLabelRead, type LabelPolicy } from "../../../packages/shared/src/sensitivity-labels.js";
import type { VerdictReply } from "./messages.js";

/** one attached file, as far as the decision needs it */
export interface UploadFile {
  size: number;
  type: string;
  /** the bytes; only called for a file within the size bound */
  bytes(): Promise<Uint8Array>;
}

export type UploadDecision =
  | { action: "allow"; recordWouldBlock: boolean; labelled: number }
  | { action: "block"; files: number };

/** the shared decision's policy from the browser policy's label section */
export function labelPolicyOf(p: BrowserLabelPolicy): LabelPolicy {
  return {
    trustedTenantIds: p.trustedTenantIds,
    rules: p.rules.map((r) => ({ provider: r.provider, labelId: r.labelId, action: r.action, sensitivity: "restricted" as const })),
    unmappedAction: p.unmappedAction,
    protectedAction: p.protectedAction,
    unreadableAction: p.unreadableAction,
  };
}

/** the strict default: everything a label policy can refuse is refused */
const STRICT: LabelPolicy = { trustedTenantIds: [], rules: [], unmappedAction: "block", protectedAction: "block", unreadableAction: "block" };

async function readOne(f: UploadFile): Promise<EmbeddedLabelRead> {
  // too large to read in the page: decided like an unreadable file (the reader has no size reason of its own)
  if (f.size > BROWSER_LABEL_FILE_MAX_BYTES) return { kind: "unreadable", reason: "corrupt" };
  try {
    return readEmbeddedLabels(await f.bytes(), f.type || null);
  } catch {
    return { kind: "unreadable", reason: "corrupt" };
  }
}

/**
 * `reply` null, or a reply without a label section, means the worker could not answer: the strict default applies.
 */
export async function decideUpload(files: readonly UploadFile[], reply: VerdictReply | null): Promise<UploadDecision> {
  const policy = reply?.labels ? labelPolicyOf(reply.labels) : STRICT;
  let blocked = 0;
  let labelled = 0;
  for (const f of files) {
    const read = await readOne(f);
    if (read.kind !== "none") labelled++;
    if (decideLabels(read, policy).action !== "allow") blocked++;
  }
  if (blocked === 0) return { action: "allow", recordWouldBlock: false, labelled };
  if (reply?.mode === "audit" && reply.verdict.effect === "allow") return { action: "allow", recordWouldBlock: true, labelled };
  return { action: "block", files: blocked };
}
