/**
 * ADR-0334: the content script, on governed AI sites only (the manifest's matches are the catalogue).
 *
 * It reads one thing from the page: the text of the prompt composer at the moment the person sends it (a send key or
 * a send button), and checks it against the shared credential rules before the page's own handlers run (capture
 * phase). A match stops the send and says why on screen; the worker records the breach with the rule ids, never the
 * text. It shows a persistent notice while prompt capture is on. It never reads page content otherwise, never reads
 * cookies or storage, and never changes the page beyond its own notice.
 *
 * ADR-0363 (E44): files a person attaches (a file picker, a drop, a paste) are held before the page's own handlers run,
 * read on the device for their sensitivity label (`upload.ts`), and either released to the page or refused with a
 * notice. Only the decision travels (`label_blocked`, the code alone), never the file, its name or its label.
 *
 * Honest limits (ADR-0334, ADR-0363): a prompt sent by script without a key press or button click and voice input are
 * not checked; a released file reaches the page through a re-dispatched (untrusted) event, which a page that insists on
 * trusted events ignores, so the person attaches it again; a file a page reads by script without one of the three
 * events is not checked; a file input inside a closed shadow root is not seen (an open one is, through the composed
 * path and a listener on that root).
 */
import { siteForHost } from "@regulait/shared/browser-governance/constants";
import { blockPath } from "./manifest.js";
import { decideSend, isSendKey, looksLikeSendButton } from "./composer.js";
import { decideUpload, type UploadFile } from "./upload.js";
import { realTarget, restoreTransfer, shadowRootsOn, snapshotTransfer } from "./attach.js";
import type { ContentEvent, ContentRequest, VerdictReply } from "./messages.js";
import tokensCss from "../../../apps/web/src/theme/tokens.css";
import uiCss from "../static/ui.css";

let reply: VerdictReply | null = null;
let composer: HTMLElement | null = null;
let lastCaptured = { text: "", at: 0 };

const send = <T>(msg: ContentRequest): Promise<T | null> =>
  new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(msg, (r: T | undefined) => resolve(chrome.runtime.lastError ? null : (r ?? null)));
    } catch {
      resolve(null);
    }
  });

const report = (event: Omit<ContentEvent, "eventId">) => void send({ type: "event", event: { ...event, eventId: crypto.randomUUID() } });

// ---- the extension's own UI, in a closed shadow root (the page cannot style or read it) ---------------------------

let host: HTMLElement | null = null;
let root: ShadowRoot | null = null;

function ui(): ShadowRoot {
  if (root) return root;
  host = document.createElement("regulait-notice");
  root = host.attachShadow({ mode: "closed" });
  const sheet = new CSSStyleSheet();
  sheet.replaceSync(tokensCss.replace(/:root/g, ":host") + uiCss);
  root.adoptedStyleSheets = [sheet];
  (document.body ?? document.documentElement).appendChild(host);
  return root;
}

function showNotice(id: string, title: string, body: string, tone: "critical" | "info", dismissible: boolean): void {
  const r = ui();
  r.getElementById(id)?.remove();
  const box = document.createElement("div");
  box.id = id;
  box.className = `rg-notice rg-notice-${tone}`;
  box.setAttribute("role", tone === "critical" ? "alert" : "status");
  const h = document.createElement("p");
  h.className = "rg-notice-title";
  h.textContent = title;
  const p = document.createElement("p");
  p.className = "rg-notice-body";
  p.textContent = body;
  box.append(h, p);
  if (dismissible) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "rg-button";
    b.textContent = "Dismiss";
    b.addEventListener("click", () => box.remove());
    box.append(b);
  }
  r.append(box);
}

// ---- the composer and the send ------------------------------------------------------------------------------------

function isComposer(el: EventTarget | null): el is HTMLElement {
  return el instanceof HTMLTextAreaElement || (el instanceof HTMLElement && el.isContentEditable);
}

function composerText(): string {
  const el = composer && composer.isConnected ? composer : isComposer(document.activeElement) ? document.activeElement : null;
  if (!el) return "";
  return el instanceof HTMLTextAreaElement ? el.value : (el.innerText ?? "");
}

/** true when the send must stop */
function checkSend(): boolean {
  const text = composerText();
  if (!text.trim()) return false;
  const d = decideSend(text, reply);
  if (d.action === "block") {
    report({ kind: "dlp_blocked", outcome: "blocked", code: "dlp_match", ruleIds: d.ruleIds });
    showNotice(
      "rg-dlp",
      "This prompt was not sent",
      "It contains what looks like a password, key or token. Remove it and send again. Your organisation has been notified that a prompt was stopped, without its text.",
      "critical",
      true,
    );
    return true;
  }
  if (d.recordWouldBlock) report({ kind: "dlp_blocked", outcome: "would_block", code: "dlp_match", ruleIds: d.ruleIds });
  if (d.capture) {
    const t = Date.now();
    if (text !== lastCaptured.text || t - lastCaptured.at > 2000) {
      lastCaptured = { text, at: t };
      void send({ type: "capture", text });
    }
  }
  return false;
}

function stop(e: Event): void {
  e.preventDefault();
  e.stopImmediatePropagation();
}

document.addEventListener("focusin", (e) => {
  if (isComposer(e.target)) composer = e.target;
}, true);

document.addEventListener("keydown", (e) => {
  if (!isComposer(e.target) || !isSendKey(e)) return;
  composer = e.target;
  if (checkSend()) stop(e);
}, true);

document.addEventListener("click", (e) => {
  const btn = e.target instanceof Element ? e.target.closest("button, [role='button']") : null;
  if (!btn) return;
  const label = btn.getAttribute("aria-label") ?? btn.textContent ?? "";
  if (!looksLikeSendButton(label, btn.getAttribute("type"))) return;
  if (checkSend()) stop(e);
}, true);

document.addEventListener("submit", (e) => {
  if (checkSend()) stop(e);
}, true);

// ---- ADR-0363 (E44): attached files, held until their sensitivity labels are decided ------------------------------

/** events this script re-dispatched after an allow: they pass through */
const released = new WeakSet<Event>();

const asUploadFiles = (files: readonly File[]): UploadFile[] =>
  files.map((f) => ({ size: f.size, type: f.type, bytes: async () => new Uint8Array(await f.arrayBuffer()) }));

const LABEL_NOTICE_BODY =
  "It carries a sensitivity label (or cannot be checked for one) that your organisation does not allow on this site. Your organisation has been notified that a file was stopped, without its name or content.";

/** holds `e`, decides `files`, then either replays the event (`replay`) or refuses with a notice (`refuse`) */
function holdFiles(e: Event, files: File[], replay: () => void, refuse: () => void): void {
  if (released.has(e) || files.length === 0) return;
  // the decision is asynchronous (the file is read), so the page's handlers never see the original event
  stop(e);
  void (async () => {
    let d: Awaited<ReturnType<typeof decideUpload>>;
    try {
      d = await decideUpload(asUploadFiles(files), reply);
    } catch {
      d = { action: "block", files: files.length };
    }
    if (d.action === "block") {
      refuse();
      report({ kind: "label_blocked", outcome: "blocked", code: "sensitivity_label", ruleIds: [] });
      showNotice("rg-label", files.length === 1 ? "This file was not attached" : "These files were not attached", LABEL_NOTICE_BODY, "critical", true);
      return;
    }
    if (d.recordWouldBlock) report({ kind: "label_blocked", outcome: "would_block", code: "sensitivity_label", ruleIds: [] });
    replay();
  })();
}

const isFileInput = (t: EventTarget | null): t is HTMLInputElement => t instanceof HTMLInputElement && t.type === "file";
const isShadowRoot = (n: unknown): n is ShadowRoot => n instanceof ShadowRoot;

/** a file picker: `input` and `change` are held together, once per selection */
const heldInputs = new WeakMap<HTMLInputElement, FileList>();
/** inputs whose selection is still being decided: a form holding one is not submitted until it is */
const pendingInputs = new WeakSet<HTMLInputElement>();
/** open shadow roots already listened on (the `change` event is not composed, so it never reaches `document`) */
const watchedRoots = new WeakSet<ShadowRoot>();

function onFileInputEvent(e: Event): void {
  // the composed path, not `e.target`: from inside a shadow tree, `document` sees the event retargeted to the host
  const input = realTarget(e);
  if (!isFileInput(input) || released.has(e) || !input.files || input.files.length === 0) return;
  for (const root of shadowRootsOn(e.composedPath(), isShadowRoot)) {
    if (watchedRoots.has(root)) continue;
    watchedRoots.add(root);
    for (const t of ["input", "change"] as const) root.addEventListener(t, onFileInputEvent, true);
  }
  if (heldInputs.get(input) === input.files) {
    stop(e); // the second of the pair, for a selection already being decided
    return;
  }
  heldInputs.set(input, input.files);
  pendingInputs.add(input);
  holdFiles(
    e,
    [...input.files],
    () => {
      pendingInputs.delete(input);
      for (const [t, composed] of [["input", true], ["change", false]] as const) {
        const ev = new Event(t, { bubbles: true, composed });
        released.add(ev);
        input.dispatchEvent(ev);
      }
    },
    () => {
      pendingInputs.delete(input);
      input.value = "";
    },
  );
}
for (const type of ["input", "change"] as const) document.addEventListener(type, onFileInputEvent, true);

/** a native form submit while a picked file is still being decided would upload it unchecked: hold it back */
document.addEventListener("submit", (e) => {
  const form = realTarget(e);
  if (!(form instanceof HTMLFormElement)) return;
  for (const el of form.querySelectorAll<HTMLInputElement>('input[type="file"]')) {
    if (pendingInputs.has(el)) {
      stop(e);
      return;
    }
  }
}, true);

/** a drop or a paste carrying files */
function holdTransfer(e: DragEvent | ClipboardEvent, data: DataTransfer | null, make: (dt: DataTransfer) => Event): void {
  if (!data || released.has(e)) return;
  const files = [...data.files];
  if (files.length === 0) return;
  const target = realTarget(e);
  // the text beside the files (a range copied from a spreadsheet, a slide) is readable only now, during the event
  const items = snapshotTransfer(data);
  holdFiles(
    e,
    files,
    () => {
      const dt = new DataTransfer();
      restoreTransfer(items, dt);
      for (const f of files) dt.items.add(f);
      const ev = make(dt);
      released.add(ev);
      (target instanceof EventTarget ? target : document).dispatchEvent(ev);
    },
    () => {},
  );
}

document.addEventListener("drop", (e) => {
  holdTransfer(e, e.dataTransfer, (dt) => new DragEvent("drop", { bubbles: true, cancelable: true, composed: true, dataTransfer: dt, clientX: e.clientX, clientY: e.clientY }));
}, true);

document.addEventListener("paste", (e) => {
  holdTransfer(e, e.clipboardData, (dt) => new ClipboardEvent("paste", { bubbles: true, cancelable: true, composed: true, clipboardData: dt }));
}, true);

// ---- on load: the site verdict, a second layer behind the network rules -------------------------------------------

void (async () => {
  reply = await send<VerdictReply>({ type: "verdict" });
  if (!reply) {
    location.replace(chrome.runtime.getURL(blockPath("no_valid_policy", siteForHost(location.hostname) ?? "unknown")));
    return;
  }
  if (reply.verdict.effect === "block") {
    const kind = reply.verdict.code === "account_not_allowed" || reply.verdict.code === "account_signed_out" ? "account_blocked" : "site_blocked";
    if (reply.mode === "audit" && reply.verdict.code !== "no_valid_policy" && reply.verdict.code !== "site_not_in_policy") {
      report({ kind, outcome: "would_block", code: reply.verdict.code, ruleIds: [] });
    } else {
      // the network rule should have redirected already; a single-page app or a rule update race lands here. The
      // block page records the event, as it does for every network-rule redirect.
      location.replace(chrome.runtime.getURL(blockPath(reply.verdict.code, reply.siteId)));
      return;
    }
  }
  if (reply.promptCapture) {
    const show = () =>
      showNotice(
        "rg-capture",
        "Your organisation records prompts on this site",
        "Prompts you send here are saved for review under your organisation's AI use policy.",
        "info",
        false,
      );
    if (document.body) show();
    else document.addEventListener("DOMContentLoaded", show, { once: true });
  }
})();
