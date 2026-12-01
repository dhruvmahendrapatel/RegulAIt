/**
 * ADR-0363 (E44): the pure parts of holding an attached file in the content script, kept apart from the page so they
 * are unit-tested without a DOM.
 *
 * Shadow DOM. A listener on `document` sees an event from inside a shadow tree retargeted to the shadow host, so the
 * file input is found from the event's composed path, not `e.target`. The `change` event is not composed and never
 * reaches `document`, so the content script also listens on each open shadow root the composed `input` event crossed
 * (`shadowRootsOn`). A closed shadow root is not on the path at all and cannot be seen (an honest limit, ADR-0363 §14).
 *
 * Paste and drop. The original `DataTransfer` is readable only while its event is dispatched, so its non-file items
 * (`text/plain`, `text/html`: the text beside an image copied from a spreadsheet or a slide) are copied out at once
 * (`snapshotTransfer`) and written back into the replayed event's `DataTransfer` (`restoreTransfer`), so a released
 * paste loses nothing.
 */

/** the event's real target: the first node on its composed path, or `e.target` when the path is empty */
export function realTarget(e: { composedPath(): readonly EventTarget[]; target: EventTarget | null }): EventTarget | null {
  const path = e.composedPath();
  return path.length > 0 ? path[0]! : e.target;
}

/** the shadow roots on a composed path, innermost first (only open roots are ever on it) */
export function shadowRootsOn<R>(path: readonly unknown[], isShadowRoot: (n: unknown) => n is R): R[] {
  return path.filter(isShadowRoot);
}

/** the readable view of a `DataTransfer` the snapshot needs */
export interface TransferSource {
  readonly types: readonly string[];
  getData(type: string): string;
}

/** the writable view of a `DataTransfer` the restore needs */
export interface TransferSink {
  setData(type: string, value: string): void;
}

/** every non-file item on the transfer, read while its event is still being dispatched */
export function snapshotTransfer(src: TransferSource): Array<[type: string, value: string]> {
  const out: Array<[string, string]> = [];
  for (const t of src.types) {
    if (t === "Files") continue;
    try {
      out.push([t, src.getData(t)]);
    } catch {
      // a type the browser will not hand to script: the page would not have seen it either
    }
  }
  return out;
}

export function restoreTransfer(items: ReadonlyArray<readonly [string, string]>, dst: TransferSink): void {
  for (const [t, v] of items) dst.setData(t, v);
}
