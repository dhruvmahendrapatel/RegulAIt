import { describe, expect, it } from "vitest";
import { realTarget, restoreTransfer, shadowRootsOn, snapshotTransfer } from "../src/attach.js";

// The workspace has no DOM test environment (jsdom or happy-dom), so these pin the logic with plain stand-ins for the
// nodes and the DataTransfer; content.ts wires the same functions to the real DOM.
class FakeRoot {
  constructor(readonly name: string) {}
}
const isRoot = (n: unknown): n is FakeRoot => n instanceof FakeRoot;
const node = (name: string) => ({ name }) as unknown as EventTarget;

describe("ADR-0363 (E44) attached files inside a shadow root", () => {
  it("the file input is found from the composed path, not the retargeted host", () => {
    const input = node("input[type=file]");
    const host = node("x-uploader");
    // at a `document` listener, `target` is the shadow host; the composed path still starts at the input
    expect(realTarget({ composedPath: () => [input, node("label"), new FakeRoot("inner") as unknown as EventTarget, host], target: host })).toBe(input);
    // outside any shadow tree the two agree, and an empty path falls back to the target
    expect(realTarget({ composedPath: () => [], target: input })).toBe(input);
  });

  it("every open shadow root the event crossed is found, innermost first, so `change` can be held there", () => {
    const inner = new FakeRoot("inner");
    const outer = new FakeRoot("outer");
    const path = [node("input"), inner, node("x-inner-host"), outer, node("x-outer-host"), node("body"), node("document")];
    expect(shadowRootsOn(path, isRoot)).toEqual([inner, outer]);
    expect(shadowRootsOn([node("input"), node("body")], isRoot)).toEqual([]);
  });
});

describe("ADR-0363 (E44) a released paste keeps its text", () => {
  it("text and html beside a pasted file are copied out and written back; the file list itself is not", () => {
    const original: Record<string, string> = { "text/plain": "A1\tB1", "text/html": "<table><tr><td>A1</td></tr></table>" };
    const src = { types: ["text/plain", "text/html", "Files"], getData: (t: string) => original[t] ?? "" };
    const snap = snapshotTransfer(src);
    expect(snap).toEqual([
      ["text/plain", "A1\tB1"],
      ["text/html", "<table><tr><td>A1</td></tr></table>"],
    ]);
    const written: Record<string, string> = {};
    restoreTransfer(snap, { setData: (t, v) => void (written[t] = v) });
    expect(written).toEqual(original);
  });

  it("a type the browser refuses to read is skipped, not fatal", () => {
    const src = {
      types: ["text/plain", "application/x-secret"],
      getData: (t: string) => {
        if (t !== "text/plain") throw new Error("not allowed");
        return "hi";
      },
    };
    expect(snapshotTransfer(src)).toEqual([["text/plain", "hi"]]);
  });
});
