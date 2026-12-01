import { describe, expect, it } from "vitest";
// fflate is a dependency of @regulait/shared (the reader under test), not of the extension package: reach it there
import { strToU8, zipSync } from "../../../packages/shared/node_modules/fflate";
import { BROWSER_DLP_RULE_IDS, BROWSER_LABEL_FILE_MAX_BYTES } from "@regulait/shared/browser-governance/constants";
import type { BrowserLabelPolicy } from "@regulait/shared/browser-governance";
import { decideUpload, type UploadFile } from "../src/upload.js";
import type { VerdictReply } from "../src/messages.js";

const TENANT = "e44b0000-0000-4000-8000-000000000001";
const GEN = "e44b0000-0000-4000-8000-0000000000a1";
const HC = "e44b0000-0000-4000-8000-0000000000a2";

const docx = (labelId: string, siteId = TENANT) =>
  zipSync({
    "[Content_Types].xml": strToU8("<Types/>"),
    "docMetadata/LabelInfo.xml": strToU8(
      `<?xml version="1.0"?><clbl:labelList xmlns:clbl="http://schemas.microsoft.com/office/2020/mipLabelMetadata"><clbl:label id="{${labelId}}" enabled="1" method="Standard" siteId="{${siteId}}" removed="0"/></clbl:labelList>`,
    ),
  });
const plainPdf = strToU8("%PDF-1.4\n%nothing labelled here\n%%EOF");
const encrypted = new Uint8Array([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0, 0, 0, 0]);
const file = (bytes: Uint8Array, type = "application/octet-stream"): UploadFile => ({ size: bytes.byteLength, type, bytes: async () => bytes });

const strict: BrowserLabelPolicy = { trustedTenantIds: [], rules: [], unmappedAction: "block", protectedAction: "block", unreadableAction: "block" };
const mapped: BrowserLabelPolicy = {
  ...strict,
  trustedTenantIds: [TENANT],
  rules: [
    { provider: "microsoft_purview", labelId: GEN, action: "allow" },
    { provider: "microsoft_purview", labelId: HC, action: "block" },
  ],
};
const reply = (over: Partial<VerdictReply> = {}): VerdictReply => ({
  siteId: "ep-poe-web",
  mode: "enforce",
  verdict: { effect: "allow" },
  dlpRuleIds: [...BROWSER_DLP_RULE_IDS],
  promptCapture: false,
  labels: strict,
  ...over,
});

describe("ADR-0363 (E44) attached-file label decision", () => {
  it("a file that carries no label is allowed, and reads nothing as labelled", async () => {
    expect(await decideUpload([file(plainPdf)], reply())).toEqual({ action: "allow", recordWouldBlock: false, labelled: 0 });
  });

  it("strict default: an unmapped label, an encrypted file and a garbled Office file block", async () => {
    expect(await decideUpload([file(docx(GEN))], reply())).toEqual({ action: "block", files: 1 });
    expect(await decideUpload([file(encrypted)], reply())).toEqual({ action: "block", files: 1 });
    const garbled = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 1, 2, 3]);
    expect(await decideUpload([file(garbled)], reply())).toEqual({ action: "block", files: 1 });
  });

  it("no valid policy (no reply, or no label section) applies the strict default", async () => {
    expect(await decideUpload([file(docx(GEN))], null)).toEqual({ action: "block", files: 1 });
    expect(await decideUpload([file(docx(GEN))], reply({ labels: null }))).toEqual({ action: "block", files: 1 });
    expect(await decideUpload([file(plainPdf)], null)).toMatchObject({ action: "allow" });
  });

  it("a mapping allows one label and blocks another; one blocked file blocks the attach", async () => {
    expect(await decideUpload([file(docx(GEN))], reply({ labels: mapped }))).toEqual({ action: "allow", recordWouldBlock: false, labelled: 1 });
    expect(await decideUpload([file(docx(GEN)), file(docx(HC))], reply({ labels: mapped }))).toEqual({ action: "block", files: 1 });
    // a label from a tenant the gateway never synced is unmapped
    expect(await decideUpload([file(docx(GEN, "e44b0000-0000-4000-8000-0000000000ff"))], reply({ labels: mapped }))).toEqual({ action: "block", files: 1 });
  });

  it("the bytes are sniffed, not the declared type", async () => {
    expect(await decideUpload([file(docx(HC), "image/png")], reply({ labels: mapped }))).toEqual({ action: "block", files: 1 });
  });

  it("a file over the size bound is not read and is decided as unreadable", async () => {
    let read = false;
    const big: UploadFile = { size: BROWSER_LABEL_FILE_MAX_BYTES + 1, type: "application/pdf", bytes: async () => ((read = true), plainPdf) };
    expect(await decideUpload([big], reply())).toEqual({ action: "block", files: 1 });
    expect(read).toBe(false);
    expect(await decideUpload([big], reply({ labels: { ...strict, unreadableAction: "allow" } }))).toMatchObject({ action: "allow" });
  });

  it("audit mode records would_block and lets the file go", async () => {
    expect(await decideUpload([file(docx(HC))], reply({ mode: "audit", labels: mapped }))).toEqual({ action: "allow", recordWouldBlock: true, labelled: 1 });
  });

  it("a file whose bytes cannot be read blocks", async () => {
    const broken: UploadFile = { size: 10, type: "", bytes: async () => { throw new Error("gone"); } };
    expect(await decideUpload([broken], reply())).toEqual({ action: "block", files: 1 });
  });
});
