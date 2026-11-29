/**
 * UXJ-01 — a list whose query FAILED must not read as "no rows yet". Rendered
 * with react-dom/server: no DOM, no browser, just the markup the Table emits.
 */
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { ApiError } from "../api/client";
import { Badge, Button, Card, EmptyState, Field, Fieldset, InfoButton, Input, LIST_CONTROL_ATTR, RecordError, RowActions, Switch, Table, TabPanel, Tabs, foldPattern, holdsKeepVisible, tabIds } from "./kit";
import { FoldTable, foldHosts } from "./fold";
// Digest lives with the BOM evidence panel; it is tested here with the other shared primitives
import { Digest } from "../views/admin/governance/BomEvidencePanel";

type Row = { id: string; name: string };
const columns = [{ key: "name", header: "Name", render: (r: Row) => r.name }];
const render = (props: Partial<Parameters<typeof Table<Row>>[0]>) =>
  renderToStaticMarkup(
    <Table<Row>
      columns={columns}
      rows={[]}
      rowKey={(r) => r.id}
      empty={<EmptyState title="No users yet" />}
      {...props}
    />,
  );

describe("Table — error versus empty", () => {
  it("renders the empty state only when the query succeeded with nothing", () => {
    const html = render({});
    expect(html).toContain("No users yet");
    expect(html).not.toContain("role=\"alert\"");
  });

  it("renders an error state with Retry — never the empty state — when the query failed", () => {
    const html = render({ error: new ApiError(500, { error: "internal", detail: "db unavailable" }), onRetry: () => {} });
    expect(html).toContain("role=\"alert\"");
    expect(html).toContain("Couldn&#x27;t load this list");
    expect(html).toContain("Something went wrong on the server");
    expect(html).toContain("— db unavailable");
    expect(html).toContain(">Retry<");
    expect(html).not.toContain("No users yet");
  });

  it("names a 403 as an access refusal, not a load failure", () => {
    const html = render({ error: new ApiError(403, { error: "forbidden" }) });
    expect(html).toContain("You don&#x27;t have access to this view");
    expect(html).not.toContain("No users yet");
  });

  it("keeps rows it has when a later refetch failed — and says so — and shows neither state while loading", () => {
    const withRows = render({ rows: [{ id: "1", name: "Avery" }], error: new Error("boom"), onRetry: () => {} });
    expect(withRows).toContain("Avery");
    expect(withRows).toContain("Couldn&#x27;t refresh this list");
    expect(withRows).toContain("boom");
    expect(withRows).toContain("Retry");
    expect(withRows).not.toContain("Couldn&#x27;t load this list");
    expect(withRows).not.toContain("No users yet");
    const loading = render({ loading: true, error: new Error("boom") });
    expect(loading).not.toContain("role=\"alert\"");
    expect(loading).not.toContain("No users yet");
  });
});

describe("RecordError — a missing record is named, not retried (UIW-08)", () => {
  const html = (status: number, payload: Record<string, unknown>) =>
    renderToStaticMarkup(<RecordError noun="run" error={new ApiError(status, payload)} onRetry={() => {}} action={<a href="/runs">All runs</a>} />);

  it("a 404 says there is no such record, offers the way back, and no Retry", () => {
    const h = html(404, { error: "unavailable" });
    expect(h).toContain("No such run");
    expect(h).toContain("There is no run with this ID");
    expect(h).toContain("All runs");
    expect(h).not.toContain(">Retry<");
    expect(h).not.toContain("unavailable");
  });

  it("a malformed id is the link's fault, not the server's", () => {
    const h = html(400, { error: "validation", issues: [{ path: ["runId"], message: "Invalid uuid" }] });
    expect(h).toContain("No such run");
    expect(h).toContain("This is not a run ID");
    expect(h).not.toContain("Invalid uuid");
    expect(h).not.toContain(">Retry<");
  });

  it("a 403 is an access refusal; anything else keeps Retry and the sentence", () => {
    expect(html(403, { error: "unavailable" })).toContain("You don&#x27;t have access to this run");
    const h = html(500, { error: "internal_error" });
    expect(h).toContain("Couldn&#x27;t load this run");
    expect(h).toContain("Something went wrong on the server");
    expect(h).toContain(">Retry<");
  });
});

describe("Field grow — a real flex basis, so the field wraps before it shrinks to nothing (UIW-05)", () => {
  it("renders the grow class and no inline flex style", () => {
    const html = renderToStaticMarkup(<Field label="Title" grow><Input /></Field>);
    expect(html).toContain("fieldGrow");
    expect(html).not.toContain("style=\"flex:1\"");
    const plain = renderToStaticMarkup(<Field label="Title"><Input /></Field>);
    expect(plain).not.toContain("fieldGrow");
  });
});

describe("Field help — explanatory controls keep the input label intact", () => {
  it("renders a labelled information button beside, never inside, the label", () => {
    const html = renderToStaticMarkup(
      <Field label="Use-case name" helpLabel="the inventory identifier created here" help={<p>This becomes the inventory name.</p>}>
        <Input />
      </Field>,
    );

    expect(html).toContain("What is the inventory identifier created here?");
    expect(html).toContain("for=\"");
    expect(html).toContain("id=\"");
    expect(html).not.toMatch(/<label[^>]*>[^<]*<button/);
  });
});

describe("Fieldset — a group of boxes is named as a group, not by a label (AER-029)", () => {
  const html = renderToStaticMarkup(
    <Fieldset legend="Sectors — select all that apply">
      <label><input type="checkbox" aria-label="Sectors: Healthcare" /><span>Healthcare</span></label>
      <label><input type="checkbox" aria-label="Sectors: Payments" /><span>Payments</span></label>
    </Fieldset>,
  );

  it("renders a fieldset whose FIRST child is the legend carrying the caption", () => {
    expect(html).toMatch(/^<fieldset[^>]*><legend[^>]*>Sectors — select all that apply<\/legend>/);
    expect(html).toMatch(/<\/fieldset>$/);
  });

  it("never wraps the group in a <label> — a label names one control, and each option is a label already", () => {
    expect(html.startsWith("<label")).toBe(false);
    expect(html).not.toMatch(/<label[^>]*>(?:(?!<\/label>).)*<label/);
    // each option keeps its own name
    expect(html.match(/type="checkbox"/g)).toHaveLength(2);
    expect(html).toContain("aria-label=\"Sectors: Healthcare\"");
    expect(html).toContain("aria-label=\"Sectors: Payments\"");
  });
});

describe("Tabs — ids tie each tab to its panel, and only the selected tab names one", () => {
  const tabs = [
    { id: "overview", label: "Overview" },
    { id: "risks", label: "Risks" },
    { id: "audit", label: "Audit" },
  ];
  /** each rendered tab's attributes, in order */
  const tabAttrs = (html: string) =>
    [...html.matchAll(/<button([^>]*)>/g)].map((m) => {
      const attr = (name: string) => new RegExp(`\\s${name}="([^"]*)"`).exec(m[1]!)?.[1];
      return { id: attr("id"), controls: attr("aria-controls"), selected: attr("aria-selected"), tabIndex: attr("tabindex"), role: attr("role") };
    });

  it("tabIds builds the tab and panel ids from one prefix", () => {
    expect(tabIds("uc", "risks")).toEqual({ tab: "uc-tab-risks", panel: "uc-panel-risks" });
  });

  it("with idPrefix: every tab has its id; ONLY the selected tab has aria-controls, naming its panel", () => {
    const html = renderToStaticMarkup(<Tabs tabs={tabs} active="risks" onChange={() => {}} idPrefix="uc" />);
    expect(html).toContain('role="tablist"');
    expect(tabAttrs(html)).toEqual([
      { id: "uc-tab-overview", controls: undefined, selected: "false", tabIndex: "-1", role: "tab" },
      { id: "uc-tab-risks", controls: "uc-panel-risks", selected: "true", tabIndex: "0", role: "tab" },
      { id: "uc-tab-audit", controls: undefined, selected: "false", tabIndex: "-1", role: "tab" },
    ]);
    // never a dangling reference to a panel that is not rendered
    expect(html).not.toContain("uc-panel-overview");
    expect(html).not.toContain("uc-panel-audit");
  });

  it("without idPrefix: no ids and no aria-controls at all", () => {
    const html = renderToStaticMarkup(<Tabs tabs={tabs} active="overview" onChange={() => {}} />);
    for (const t of tabAttrs(html)) {
      expect(t.id).toBeUndefined();
      expect(t.controls).toBeUndefined();
    }
  });

  it("an active id that matches no tab selects nothing and keeps the first tab as the tab stop", () => {
    const html = renderToStaticMarkup(<Tabs tabs={tabs} active="gone" onChange={() => {}} idPrefix="uc" />);
    const attrs = tabAttrs(html);
    expect(attrs.map((t) => t.selected)).toEqual(["false", "false", "false"]);
    expect(attrs.map((t) => t.tabIndex)).toEqual(["0", "-1", "-1"]);
    expect(attrs.every((t) => t.controls === undefined)).toBe(true);
  });
});

describe("Digest — sighted users see a prefix, assistive tech gets the full value", () => {
  const value = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

  it("hides the truncated prefix from assistive tech and gives it the whole digest", () => {
    const html = renderToStaticMarkup(<Digest value={value} />);
    // the visible prefix is aria-hidden …
    expect(html).toContain(`<span aria-hidden="true">${value.slice(0, 16)}…</span>`);
    // … and the full value is in the accessible text (visually hidden, not aria-hidden)
    const srOnly = /<span style="([^"]*)">([^<]*)<\/span>/.exec(html);
    expect(srOnly?.[2]).toBe(value);
    expect(srOnly?.[1]).toContain("position:absolute");
    expect(srOnly?.[1]).toContain("clip:rect(0, 0, 0, 0)");
    // and the pointer tooltip carries it too
    expect(html).toContain(`title="${value}"`);
  });

  it("a value shorter than the prefix is still given whole", () => {
    const html = renderToStaticMarkup(<Digest value="abc" />);
    expect(html).toContain('<span aria-hidden="true">abc…</span>');
    expect(html).toMatch(/<span style="[^"]*">abc<\/span>/);
  });
});

describe("InfoTip slots — every (i) is a real, named button (X1)", () => {
  it("names the Card title's (i) after the title and keeps it out of the heading text", () => {
    const html = renderToStaticMarkup(<Card title="Coverage" info="What each evidence class can see.">body</Card>);
    expect(html).toContain('aria-label="What is Coverage?"');
    expect(html).toContain('aria-expanded="false"');
  });

  it("puts a column header's (i) inside the header cell, named by the header", () => {
    const html = render({
      columns: [{ key: "confidence", header: "Confidence", info: "How sure the match is.", render: (r: Row) => r.name }],
      rows: [{ id: "1", name: "high" }],
    });
    expect(html).toMatch(/<th[^>]*>Confidence<span[^>]*><button[^>]*aria-label="What is Confidence\?"/);
  });

  it("gives a Badge's explanation a focusable button instead of a hover-only title (X2)", () => {
    const html = renderToStaticMarkup(<Badge tone="warn" info="A recorded reason is required.">Your own request</Badge>);
    expect(html).toContain('aria-label="What is Your own request?"');
    expect(html).not.toContain("title=");
  });

  it("renders a closed InfoButton without its panel", () => {
    const html = renderToStaticMarkup(<InfoButton label="residual risk" term="Residual risk">After controls.</InfoButton>);
    expect(html).not.toContain('role="note"');
  });
});

describe("Table sort — a sortable header is a keyboard control (FS-4)", () => {
  it("puts a sortable header's text in a type=button button and leaves a plain header as text", () => {
    const html = render({
      columns: [
        { key: "name", header: "Name", sort: (r: Row) => r.name, render: (r: Row) => r.name },
        { key: "id", header: "Id", render: (r: Row) => r.id },
      ],
      rows: [{ id: "1", name: "a" }],
    });
    expect(html).toMatch(/<th[^>]*><button type="button"[^>]*>Name<\/button><\/th>/);
    expect(html).toMatch(/<th[^>]*>Id<\/th>/);
    // aria-sort belongs to the header cell (set once a sort is chosen), never to the button
    expect(html).not.toMatch(/<button[^>]*aria-sort/);
  });
});

describe("Table — a column with no visible header is named by the column, not a blanket \"Actions\" (#569 review)", () => {
  type Key = { id: string; revoked: boolean };
  const html = renderToStaticMarkup(
    <Table<Key>
      columns={[
        { key: "id", header: "Key", render: (r) => r.id },
        { key: "revoked", header: "", srHeader: "Status", render: (r) => (r.revoked ? <Badge tone="danger">revoked</Badge> : null) },
        { key: "actions", header: "", srHeader: "Actions", render: () => <button type="button">Revoke</button> },
      ]}
      rows={[{ id: "k1", revoked: true }]}
      rowKey={(r) => r.id}
      empty={<EmptyState title="No keys" />}
    />,
  );
  const heads = [...html.matchAll(/<th(\s[^>]*)?>/g)].map((m) => (m[1] ?? "").match(/aria-label="([^"]*)"/)?.[1] ?? null);

  it("a status column is announced as Status, and only the controls column as Actions", () => {
    expect(heads).toEqual([null, "Status", "Actions"]);
  });

  it("every column with an empty header in the app names itself with srHeader", async () => {
    const { readdirSync, readFileSync, statSync } = await import("node:fs");
    const path = await import("node:path");
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const e of readdirSync(dir)) {
        const p = path.join(dir, e);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.tsx?$/.test(e) && !/\.test\.tsx?$/.test(e)) files.push(p);
      }
    };
    walk(path.resolve(__dirname, ".."));
    const unnamed: string[] = [];
    const named: Record<string, string> = {};
    for (const f of files) {
      const src = readFileSync(f, "utf8");
      for (const m of src.matchAll(/header:\s*(?:""|''|``)\s*,(\s*srHeader:\s*"([^"]+)")?/g)) {
        const line = src.slice(0, m.index).split("\n").length;
        if (m[2] == null) unnamed.push(`${path.basename(f)}:${line}`);
        else named[`${path.basename(f)}:${line}`] = m[2];
      }
    }
    expect(unnamed).toEqual([]);
    // the badge and checkbox columns the review listed are not called Actions
    const statusLike = Object.entries(named).filter(([k]) =>
      /^(AgentsPage|AgentCatalogPage|ConnectorsPage|McpServersPage|LicensingPage|licenceVerifications|IncidentDetailPage|CompliancePacksPage|EvalsCompareTab|ReviewWorkbenchPage|RetentionHoldsCard)\.tsx/.test(k) && named[k] !== "Actions",
    );
    expect(statusLike.length).toBeGreaterThanOrEqual(10);
  });
});

describe("Card contain — a long body scrolls in a contained box (X6)", () => {
  it("is not a tab stop or a landmark until the box is known to scroll", () => {
    const html = renderToStaticMarkup(<Card title="Findings" contain>rows</Card>);
    expect(html).toContain(">rows<");
    expect(html).not.toContain("tabindex");
    expect(html).not.toContain('role="region"');
  });

  it("offers Expand only once the body is known to be long, so short cards look as they did", () => {
    const html = renderToStaticMarkup(<Card title="Findings" contain>rows</Card>);
    expect(html).not.toContain(">Expand<");
  });

  it("shows the row count cue beside the title, with a plural that agrees", () => {
    expect(renderToStaticMarkup(<Card title="Findings" contain count={42}>rows</Card>)).toContain(">42 rows<");
    expect(renderToStaticMarkup(<Card title="Findings" contain count={1}>rows</Card>)).toContain(">1 row<");
    expect(renderToStaticMarkup(<Card title="Audit" contain count={3} countNoun={["entry", "entries"]}>rows</Card>)).toContain(
      ">3 entries<",
    );
  });

  it("offers the fold only where the caller supplies a count (X6b, M1)", () => {
    // @ts-expect-error a foldable card must say how many rows it holds, so its folded header keeps the count
    void (<Card title="Findings" contain foldable>rows</Card>);
    // @ts-expect-error a secondary section can start collapsed only when it can fold
    void (<Card title="Findings" contain startCollapsed count={3}>rows</Card>);
    const plain = renderToStaticMarkup(<Card title="Findings" contain count={3}>rows</Card>);
    expect(plain).not.toContain("aria-expanded");
    const fold = renderToStaticMarkup(<Card title="Findings" contain foldable count={3}>rows</Card>);
    expect(fold).toContain('aria-expanded="true"');
    expect(fold).toContain(">3 rows<");
  });

  it("keys a remembered fold on the route pattern, an encoded id included (X6b, N2)", () => {
    expect(foldPattern("/ui/x/abc/tab", { id: "abc" })).toBe("/ui/x/:id/tab");
    // useParams decodes, location.pathname does not
    expect(foldPattern("/ui/x/a%20b%2Fc", { id: "a b/c" })).toBe("/ui/x/:id");
    expect(foldPattern("/ui/x/100%25", { id: "100%" })).toBe("/ui/x/:id");
    // a splat is not a record id, and a malformed escape is kept
    expect(foldPattern("/ui/docs/a%zz", { "*": "a%zz" })).toBe("/ui/docs/a%zz");
  });

  it("says when the body is filtered or the count is a fetch limit", () => {
    expect(renderToStaticMarkup(<Card title="Inventory" contain count={2} total={5} countNoun={["finding", "findings"]}>rows</Card>)).toContain(
      ">2 of 5 findings<",
    );
    expect(renderToStaticMarkup(<Card title="Runs" contain count={50} countIsLimit countNoun={["run", "runs"]}>rows</Card>)).toContain(">50+ runs<");
  });

  it("leaves a card without contain exactly as before", () => {
    const html = renderToStaticMarkup(<Card title="Findings">rows</Card>);
    expect(html).not.toContain('role="region"');
  });
});

/** a few elements with parents and attributes, enough for closest() and contains() (the suite renders without a DOM) */
type FakeEl = { attrs: string[]; parent: FakeEl | null; closest(sel: string): FakeEl | null };
function el(parent: FakeEl | null, ...attrs: string[]): FakeEl {
  const self: FakeEl = {
    attrs,
    parent,
    closest(sel) {
      const want = /^\[([^\]=]+)\]$/.exec(sel)?.[1];
      for (let at: FakeEl | null = self; at; at = at.parent) if (want && at.attrs.includes(want)) return at;
      return null;
    },
  };
  return self;
}
function body(root: FakeEl, matches: FakeEl[]) {
  let selector = "";
  const host = {
    querySelectorAll: (sel: string) => ((selector = sel), matches),
    contains: (other: FakeEl | null) => {
      for (let at = other; at; at = at.parent) if (at === root) return true;
      return false;
    },
  };
  return { host: host as unknown as Pick<HTMLElement, "querySelectorAll" | "contains">, selector: () => selector };
}

describe("contained Card — a DataList's own view controls may fold, every other form control still refuses (X6b, 2026-11-06)", () => {
  it("lets a body whose only form controls are the list's own view controls fold", () => {
    const root = el(null);
    const toolbar = el(root, LIST_CONTROL_ATTR);
    const pageSize = el(toolbar);
    const b = body(root, [pageSize]);
    expect(LIST_CONTROL_ATTR).toBe("data-list-view");
    expect(holdsKeepVisible(b.host)).toBe(false);
    // the selector is the kit's whole refusal list: a select, an input, a form, an alert, a dialog
    for (const part of ["select", "textarea", "input:not(", "form", '[role="alert"]', "dialog"]) expect(b.selector()).toContain(part);
    // an unmarked select still refuses the fold
    expect(holdsKeepVisible(body(root, [el(root)]).host)).toBe(true);
  });

  it("still refuses for any other input, select or textarea beside the list, so a typed draft is never hidden", () => {
    const root = el(null);
    const toolbar = el(root, LIST_CONTROL_ATTR);
    const reasonInRow = el(el(root));
    expect(holdsKeepVisible(body(root, [el(toolbar), reasonInRow]).host)).toBe(true);
    expect(holdsKeepVisible(body(root, [reasonInRow]).host)).toBe(true);
  });

  it("never takes the mark from outside the body: a page cannot excuse a form by marking an ancestor of the card", () => {
    const page = el(null, LIST_CONTROL_ATTR);
    const root = el(page);
    expect(holdsKeepVisible(body(root, [el(el(root))]).host)).toBe(true);
  });

  it("must still say its count (null until the list has loaded), and mounts its body only once opened", () => {
    // @ts-expect-error a listControl card states its count, or null while the folded list has not been read
    void (<Card title="Recently decided" contain foldable listControl>rows</Card>);
    const folded = renderToStaticMarkup(<Card title="Recently decided" contain foldable listControl startCollapsed count={null}>BODY</Card>);
    expect(folded).toContain('aria-expanded="false"');
    expect(folded).not.toContain("BODY");
    expect(folded).not.toMatch(/\d+ rows/);
    // a plain foldable card keeps its body in the page while folded, as before
    expect(renderToStaticMarkup(<Card title="Findings" contain foldable startCollapsed count={3}>BODY</Card>)).toContain("BODY");
    const open = renderToStaticMarkup(<Card title="Recently decided" contain foldable listControl count={7} countNoun={["decision", "decisions"]}>BODY</Card>);
    expect(open).toContain('aria-expanded="true"');
    expect(open).toContain("BODY");
    expect(open).toContain(">7 decisions<");
  });
});

describe("Button busy and Switch: busy stays focusable (aria-disabled plus a guard, review of #744)", () => {
  it("a busy button is aria-disabled, never disabled, so focus stays on it", () => {
    const html = renderToStaticMarkup(<Button busy>Activate</Button>);
    expect(html).toContain('aria-disabled="true"');
    expect(html).not.toMatch(/\sdisabled(=|\s|>)/);
    expect(renderToStaticMarkup(<Button>Activate</Button>)).not.toContain("aria-disabled");
  });

  it("the switch is a named role=switch, aria-disabled while busy", () => {
    const html = renderToStaticMarkup(<Switch checked onChange={() => undefined} labelledBy="lbl" describedBy="note" busy />);
    expect(html).toContain('role="switch"');
    expect(html).toContain('aria-checked="true"');
    expect(html).toContain('aria-labelledby="lbl"');
    expect(html).toContain('aria-describedby="note"');
    expect(html).toContain('aria-disabled="true"');
    expect(html).not.toMatch(/\sdisabled(=|\s|>)/);
    expect(renderToStaticMarkup(<Switch checked={false} onChange={() => undefined} label="Use it" />)).toContain('aria-label="Use it"');
  });

  it("one switch for the repo: disabled is aria-disabled (still focusable) and sm is the compact size (review of #744)", () => {
    const html = renderToStaticMarkup(<Switch checked={false} onChange={() => undefined} label="Use a computer" disabled size="sm" />);
    expect(html).toContain('aria-disabled="true"');
    expect(html).not.toMatch(/\sdisabled(=|\s|>)/);
    expect(html).toMatch(/class="[^"]*switchSm/);
    expect(renderToStaticMarkup(<Switch checked onChange={() => undefined} label="x" />)).not.toMatch(/switchSm/);
  });

  it("a caller's aria-disabled=false is not passed through as the string 'false' (review of #744)", () => {
    expect(renderToStaticMarkup(<Button aria-disabled={false}>Go</Button>)).not.toContain("aria-disabled");
    expect(renderToStaticMarkup(<Button aria-disabled="false">Go</Button>)).not.toContain("aria-disabled");
    expect(renderToStaticMarkup(<Button aria-disabled>Go</Button>)).toContain('aria-disabled="true"');
  });
});

describe("TabPanel — one kit panel for every tabbed page (review of #691)", () => {
  it("names its tab, stays mounted while hidden, and with `lazy` mounts nothing until its tab first opens", () => {
    const kept = renderToStaticMarkup(<TabPanel idPrefix="sso" id="saml" active="oidc">BODY</TabPanel>);
    expect(kept).toContain('role="tabpanel"');
    expect(kept).toContain(`id="${tabIds("sso", "saml").panel}"`);
    expect(kept).toContain(`aria-labelledby="${tabIds("sso", "saml").tab}"`);
    expect(kept).toContain("hidden");
    expect(kept).toContain("BODY");
    const lazyClosed = renderToStaticMarkup(<TabPanel idPrefix="user-detail" id="roles" active="lifecycle" lazy>BODY</TabPanel>);
    expect(lazyClosed).toContain('role="tabpanel"');
    expect(lazyClosed).not.toContain("BODY");
    const lazyOpen = renderToStaticMarkup(<TabPanel idPrefix="user-detail" id="roles" active="roles" lazy>BODY</TabPanel>);
    expect(lazyOpen).toContain("BODY");
    expect(lazyOpen).not.toContain("hidden");
  });
});

describe("RowActions — fixed slots keep every row's primary button in one column (X7)", () => {
  it("keeps the primary slot even when a row has no primary action", () => {
    const html = renderToStaticMarkup(<RowActions secondary={<button>Triage</button>} />);
    expect(html).toMatch(/^<div[^>]*><span><\/span><span><button>Triage<\/button><\/span><span><\/span><\/div>$/);
  });

  it("uses one minimum width for the primary slot", () => {
    const html = renderToStaticMarkup(<RowActions primary={<button>Plan remediation</button>} slot="11rem" />);
    expect(html).toContain("grid-template-columns:minmax(11rem, max-content) auto auto");
  });
});

describe("Column.fold — a narrow table moves values into another column, never drops them (F6/F20/F21/F25)", () => {
  type R = { id: string };
  const col = (key: string, fold?: { md?: string; sm?: string }) => ({ key, header: key, render: (r: R) => r.id, fold });
  const cols = [col("a"), col("b", { md: "a" }), col("c", { md: "b", sm: "a" }), col("d", { sm: "c" })];
  const hostsAt = (step: "lg" | "md" | "sm") => Object.fromEntries(foldHosts(cols, step));

  it("leaves every column in place on a wide table", () => {
    expect(hostsAt("lg")).toEqual({ a: "a", b: "b", c: "c", d: "d" });
  });

  it("follows a chain to a column that is still shown", () => {
    // md: c names b, which itself folds into a, so c lands in a too; d only folds on a phone
    expect(hostsAt("md")).toEqual({ a: "a", b: "a", c: "a", d: "d" });
  });

  it("falls back to md on a phone, and sm wins where it is set", () => {
    expect(hostsAt("sm")).toEqual({ a: "a", b: "a", c: "a", d: "a" });
  });

  it("keeps a column in place when its fold names no column or loops", () => {
    const loop = [col("x", { md: "y" }), col("y", { md: "x" }), col("z", { md: "nope" })];
    expect(Object.fromEntries(foldHosts(loop, "md"))).toEqual({ x: "x", y: "y", z: "z" });
  });

  it("renders every column, unfolded, where layout is not measured", () => {
    const html = renderToStaticMarkup(<FoldTable<R> columns={cols} rows={[{ id: "r1" }]} rowKey={(r) => r.id} />);
    expect(html.match(/<th[ >]/g)).toHaveLength(4);
    expect(html).not.toContain("data-fold=");
  });
});

describe("Card caption — sits under the title, outside the contained scroll box (F21)", () => {
  it("renders before the contained body, not inside it", () => {
    const html = renderToStaticMarkup(
      <Card title="Inventory" contain caption="Every row is a lead for triage, not a verdict.">
        <p>body</p>
      </Card>,
    );
    const caption = html.indexOf("Every row is a lead");
    expect(caption).toBeGreaterThan(html.indexOf("Inventory"));
    // the caption's paragraph closes before the body's box opens
    expect(html.indexOf("</p>", caption)).toBeLessThan(html.indexOf("<p>body</p>"));
  });
});

describe("Table row control: its accessible name starts with the visible text (WCAG 2.5.3)", () => {
  const rows = [{ id: "a", name: "Intake reviewer" }];
  const columns = [{ key: "name", header: "Name", render: (r: { name: string }) => r.name }];

  it("carries no aria-label, so the visible cell text stays in the name, with the row label read after it", () => {
    const html = renderToStaticMarkup(
      <Table rows={rows} rowKey={(r) => r.id} columns={columns} onRowClick={() => undefined} rowLabel={(r) => `Open ${r.name}`} />,
    );
    const control = html.match(/<button[^>]*data-row-control[^>]*>(.*?)<\/button>/)!;
    expect(control[0]).not.toContain("aria-label");
    expect(control[1]).toMatch(/^Intake reviewer<span class="[^"]*srOnly[^"]*">, Open Intake reviewer<\/span>$/);
  });

  it("names the control by the cell text alone when there is no row label", () => {
    const html = renderToStaticMarkup(<Table rows={rows} rowKey={(r) => r.id} columns={columns} onRowClick={() => undefined} />);
    expect(html).toMatch(/<button[^>]*data-row-control[^>]*>Intake reviewer<\/button>/);
  });
});
