/**
 * The owned component kit. Small on purpose: Button, Input, Select, Textarea,
 * Card, Table (sort + empty + loading), Badge, StatusDot, Modal, Tabs,
 * Skeleton, EmptyState, ErrorState, CodeBlock, IdChip, Meter.
 * Toast lives in ./toast.tsx (it carries a provider).
 */
import {
  Children,
  cloneElement,
  forwardRef,
  isValidElement,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type FocusEvent as ReactFocusEvent,
  type InputHTMLAttributes,
  type MouseEvent as ReactMouseEvent,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";
import { createPortal } from "react-dom";
import { Link, useParams } from "react-router-dom";
import { useSession } from "../session/SessionContext";
import s from "./kit.module.css";
import { errorText } from "../api/format";

// ---- Button ---------------------------------------------------------------

type ButtonVariant = "default" | "primary" | "danger" | "ghost";
export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: "md" | "sm";
  /**
   * Busy (a request in flight), but still focusable (DESIGN_GUIDELINES: `aria-disabled` plus a guard, not `disabled`):
   * focus stays on the button mid-request, so a step-up dialog can return to it. A click does nothing, and a submit
   * button does not submit.
   */
  busy?: boolean;
}
const variantClass: Record<ButtonVariant, string> = {
  default: s.btn!,
  primary: s.btnPrimary!,
  danger: s.btnDanger!,
  ghost: s.btnGhost!,
};
export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = "default", size = "md", className, type, busy, onClick, ...rest },
  ref,
) {
  const cls = [variantClass[variant], size === "sm" ? s.btnSm : "", className ?? ""]
    .filter(Boolean)
    .join(" ");
  return (
    <button
      ref={ref}
      type={type ?? "button"}
      className={cls}
      {...rest}
      aria-disabled={busy || rest["aria-disabled"] === true || rest["aria-disabled"] === "true" || undefined}
      onClick={(e) => {
        if (busy) return e.preventDefault();
        onClick?.(e);
      }}
    />
  );
});

/**
 * The one on/off switch (`role="switch"`), named by a visible label (`labelledBy`) or `label`. While `busy` or
 * `disabled` it stays focusable (`aria-disabled`) and ignores clicks, so focus does not drop to the page mid-request.
 * `size="sm"` is the compact one the agent builder uses (review of #744: one switch in the repo).
 */
export function Switch(props: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label?: string;
  labelledBy?: string;
  describedBy?: string;
  busy?: boolean;
  disabled?: boolean;
  size?: "sm";
}) {
  const inert = props.busy || props.disabled;
  return (
    <button
      type="button"
      role="switch"
      className={props.size === "sm" ? `${s.switch} ${s.switchSm}` : s.switch}
      aria-checked={props.checked}
      aria-label={props.labelledBy ? undefined : props.label}
      aria-labelledby={props.labelledBy}
      aria-describedby={props.describedBy}
      aria-disabled={inert || undefined}
      onClick={() => {
        if (!inert) props.onChange(!props.checked);
      }}
    />
  );
}

// ---- fields ---------------------------------------------------------------

/**
 * A labelled form control.
 *
 * ASSOCIATION IS EXPLICIT (htmlFor/id), NOT BY WRAPPING, and the difference is
 * not cosmetic. When a `<label>` CONTAINS its control, the control's accessible
 * name is computed from the label element's text content — which, for a
 * `<select>`, swallows the options. Every select on the admin surface was
 * announcing itself as "Detect byhostnameweb appSDK packageAPI key prefix"
 * instead of "Detect by": the whole option list read out as the field's name,
 * on every select in the product.
 *
 * It surfaced as a test that could not find a control by its own label, which
 * is the same tell as the two label defects before it — if `getByLabel` cannot
 * name it, neither can a screen reader.
 *
 * The wrapping form is kept as a FALLBACK for the handful of fields whose
 * children are not a single element (a row of two inputs, a control plus a
 * hint). Those keep exactly the behaviour they had rather than silently losing
 * their association.
 */
/** `grow` used to be `flex: 1` with a zero basis, so in a wrapping row the
 * field took whatever was left — 20px beside three selects at phone width
 * (UIW-05). A real basis makes it wrap to a full line of its own first. */
const fieldClass = (grow: boolean | undefined) => (grow ? `${s.field} ${s.fieldGrow}` : s.field);
/** The 16rem basis is a WIDTH basis and only means something in a row. In a
 * column stack the same basis is a 256px HEIGHT, which drew phantom
 * whitespace under short fields (about 350px on Shadow-AI). The attribute lets
 * the column primitives (views .stack / .stackTight) reset it to auto. */
const growAttr = (grow: boolean | undefined) => (grow ? { "data-rg-grow": "" } : {});

export function Field(props: {
  label: string;
  children: ReactNode;
  error?: string | null;
  grow?: boolean;
  /** Persistent, keyboard/touch-accessible help displayed beside the label. */
  help?: ReactNode;
  /** Accessible name for the help trigger; defaults to the field label. */
  helpLabel?: string;
}) {
  const auto = useId();
  // A SPACER IS NOT A LABEL. `<Field label="&nbsp;">` is used to keep a submit
  // button aligned with the inputs beside it — and rendering that as a real
  // <label> wrapping the button gave the button the accessible name
  // "\u00a0Add signature": a non-breaking space glued to the front of every
  // such control in the product, which is enough to make it unfindable by its
  // own name. A spacer renders as an aria-hidden span and never as a <label>.
  const spacer = props.label.trim().replace(/\u00a0/g, "") === "";
  if (spacer) {
    return (
      <div className={fieldClass(props.grow)} {...growAttr(props.grow)}>
        <span className={s.fieldLabel} aria-hidden>
          {props.label}
        </span>
        {props.children}
        {props.error ? <span className={s.fieldError}>{props.error}</span> : null}
      </div>
    );
  }

  const only = Children.count(props.children) === 1 ? Children.only(props.children) : null;
  // ONLY controls that actually take a label. A <label htmlFor> pointing at a
  // <button> does not describe it — it REPLACES its accessible name, so
  // `<Field label="&nbsp;"><Button>Add signature</Button></Field>` turned the
  // submit button into one named " ". That regression was introduced by the
  // first draft of this very fix and caught by a spec that could no longer
  // find the button, which is the same signal as before: a control a test
  // cannot name is a control a screen reader cannot name either.
  const labelable = only !== null && isValidElement(only) &&
    (only.type === Input || only.type === Select || only.type === Textarea);
  const single =
    labelable && isValidElement<{ id?: string; "aria-describedby"?: string; "aria-invalid"?: InputHTMLAttributes<HTMLInputElement>["aria-invalid"] }>(only)
      ? only
      : null;

  if (single) {
    const id = single.props.id ?? auto;
    // UIS-02: the error is announced with the control, not only drawn under it: the control's aria-describedby names
    // it (after any description the caller already gave), and the control reports aria-invalid while it shows
    const errorId = `${auto}-error`;
    const hasError = Boolean(props.error);
    const describedBy = [single.props["aria-describedby"], hasError ? errorId : null].filter(Boolean).join(" ") || undefined;
    return (
      <div className={fieldClass(props.grow)} {...growAttr(props.grow)}>
        <div className={s.fieldLabelRow}>
          <label className={s.fieldLabel} htmlFor={id}>
            {props.label}
          </label>
          {props.help ? (
            <InfoButton label={props.helpLabel ?? `${props.label} field`}>
              {props.help}
            </InfoButton>
          ) : null}
        </div>
        {cloneElement(single, {
          id,
          "aria-describedby": describedBy,
          "aria-invalid": hasError ? true : single.props["aria-invalid"],
        })}
        {hasError ? (
          <span id={errorId} className={s.fieldError}>
            {props.error}
          </span>
        ) : null}
      </div>
    );
  }

  return (
    <label className={fieldClass(props.grow)} {...growAttr(props.grow)}>
      <span className={s.fieldLabel}>{props.label}</span>
      {props.children}
      {props.error ? <span className={s.fieldError}>{props.error}</span> : null}
    </label>
  );
}

/**
 * A set of related controls (checkboxes, radios) under one caption.
 *
 * `<Field>` wrapping a column of checkboxes fell to its label-wrapping
 * fallback, which is wrong for a group in two ways: a <label> names ONE
 * control, so clicking the caption toggled the first box (never the group),
 * and the option rows are labels themselves — a label inside a label, which
 * is not HTML. A fieldset names the group; each option keeps its own name.
 */
export function Fieldset(props: { legend: string; children: ReactNode }) {
  return (
    <fieldset className={s.fieldset}>
      <legend className={s.fieldLabel}>{props.legend}</legend>
      {props.children}
    </fieldset>
  );
}

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(
  function Input({ className, ...rest }, ref) {
    return <input ref={ref} className={[s.input, className ?? ""].join(" ")} {...rest} />;
  },
);

export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(
  function Select({ className, ...rest }, ref) {
    return <select ref={ref} className={[s.select, className ?? ""].join(" ")} {...rest} />;
  },
);

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(
  function Textarea({ className, ...rest }, ref) {
    return <textarea ref={ref} className={[s.textarea, className ?? ""].join(" ")} {...rest} />;
  },
);

// ---- Card -----------------------------------------------------------------

/**
 * An inline "why does this exist" affordance.
 *
 * ── WHY THIS COMPONENT EXISTS ──────────────────────────────────────────────
 * This product has a great deal to explain — most fields encode a governance
 * decision with a real consequence — and the explanations had been written as
 * PROSE ON THE PAGE: sixty-word page subtitles, parenthetical asides inside
 * field labels, paragraphs between form rows. There are ~185 strings over 110
 * characters across the views.
 *
 * That prose is good and should not be deleted; it is in the wrong place. Read
 * once it is essential and read every day after that it is noise, and noise is
 * what teaches people to skim past the sentence that mattered. Moving it behind
 * a deliberate affordance keeps the answer one keystroke away for whoever wants
 * it and off the screen of whoever already knows.
 *
 * ── IT IS A DISCLOSURE, NOT A TOOLTIP, AND THE DIFFERENCE IS THE POINT ─────
 * A hover tooltip is unreachable by touch, hostile to a screen reader, and
 * vanishes the moment you move toward it — which makes it the wrong container
 * for anything longer than a few words. This opens on CLICK, stays open, and is
 * dismissed by Escape or a click outside. It can therefore hold a real
 * paragraph, and a keyboard or touch user gets exactly what a mouse user gets.
 *
 * `aria-expanded` and `aria-controls` tie the trigger to the panel, and the
 * panel is `role="note"` rather than `role="tooltip"` because it is standing
 * explanatory content, not a transient label for the control.
 */
export function InfoButton(props: {
  /** what this explains — announced to a screen reader, e.g. "compliance tags" */
  label: string;
  children: ReactNode;
  /** nudges the panel left when the trigger sits near the right edge */
  align?: "start" | "end";
  /** optional bold first line naming the term the panel explains */
  term?: string;
}) {
  const [open, setOpen] = useState(false);
  const wrap = useRef<HTMLSpanElement>(null);
  const panel = useRef<HTMLSpanElement>(null);
  const panelId = useId();

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        // the tip is the innermost layer: this Escape is spent, so a drawer or dialog around it stays open
        e.preventDefault();
        setOpen(false);
        // Return focus to the trigger: closing must not dump a keyboard user
        // back at the top of the document.
        wrap.current?.querySelector("button")?.focus();
      }
    };
    // pointerdown, not mousedown: a pen or a finger dismisses it the same way
    const onDown = (e: PointerEvent) => {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onDown);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("pointerdown", onDown);
    };
  }, [open]);

  // ADR-0196 A4: in the top layer the panel can no longer be clipped by a
  // table's scroll box or a card's overflow. Where the Popover API is missing
  // (older engines, jsdom) it stays absolutely positioned under the trigger.
  useLayoutEffect(() => {
    const el = panel.current;
    const trigger = wrap.current;
    if (!open || !el || !trigger || typeof el.showPopover !== "function") return;
    el.setAttribute("popover", "manual");
    el.showPopover();
    const place = () => {
      const r = trigger.getBoundingClientRect();
      const w = el.offsetWidth;
      const h = el.offsetHeight;
      const below = r.bottom + 6 + h <= window.innerHeight - 8;
      const left = props.align === "end" ? r.right - w : r.left;
      el.style.top = `${below ? r.bottom + 6 : Math.max(8, r.top - 6 - h)}px`;
      el.style.left = `${Math.min(Math.max(8, left), window.innerWidth - w - 8)}px`;
    };
    place();
    window.addEventListener("scroll", place, true);
    window.addEventListener("resize", place);
    return () => {
      window.removeEventListener("scroll", place, true);
      window.removeEventListener("resize", place);
    };
  }, [open, props.align]);

  return (
    <span
      className={s.infoWrap}
      ref={wrap}
      // tabbing away closes it, so an open panel never trails behind focus
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOpen(false);
      }}
      // inside a sortable header the click must not also sort the column
      onClick={(e) => e.stopPropagation()}
    >
      <button
        type="button"
        className={s.infoBtn}
        aria-label={open ? `Hide help for ${props.label}` : `What is ${props.label}?`}
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((v) => !v)}
      >
        {/* A drawn glyph, not the character "i": a text "i" inherits the
            surrounding font and optical size and reads as a typo at 12px. */}
        <svg viewBox="0 0 16 16" aria-hidden="true" focusable="false">
          <circle cx="8" cy="8" r="7" fill="none" strokeWidth="1.5" />
          <circle cx="8" cy="4.6" r="0.95" stroke="none" />
          <path d="M8 7.1v4.6" strokeWidth="1.6" strokeLinecap="round" />
        </svg>
      </button>
      {open && (
        <span id={panelId} ref={panel} role="note" className={`${s.infoPanel} ${props.align === "end" ? s.infoPanelEnd : ""}`}>
          {props.term != null && (
            <>
              <b>{props.term}</b>
              <br />
            </>
          )}
          {props.children}
        </span>
      )}
    </span>
  );
}

/**
 * A closed-vocabulary tag picker.
 *
 * ── WHY THIS REPLACED A TEXT BOX ───────────────────────────────────────────
 * Compliance tags were a comma-separated `<Input>`. That looks like a small UI
 * choice and is not: these tags are what the pillar-3 cascade keys on, so a
 * typo does not produce a validation error — it produces a use case that
 * silently inherits NO compliance consequences. The failure is invisible at the
 * moment it happens and expensive later.
 *
 * The vocabulary is a real object (`compliance_profiles.tag`) and the page
 * already loads it, so asking a human to retype it from memory was never
 * necessary. Choosing from the list makes the wrong answer unrepresentable.
 *
 * ── FREE ENTRY IS STILL ALLOWED, AND MARKED ────────────────────────────────
 * A tag with no profile is legitimate — you can tag ahead of writing the
 * profile — so this does not forbid one. It marks it: an unknown tag is shown
 * as `unbound`, with the plain consequence spelled out, rather than looking
 * identical to a tag that actually enforces something. Refusing it outright
 * would be the wrong trade; letting it pass unremarked is what the text box
 * already did.
 */
export function TagPicker(props: {
  value: string[];
  onChange: (next: string[]) => void;
  /** the known vocabulary — tags that resolve to a compliance profile */
  known: string[];
  id?: string;
}) {
  const [draft, setDraft] = useState("");
  const listId = useId();
  const add = (raw: string) => {
    const t = raw.trim().replace(/,+$/, "");
    if (!t || props.value.includes(t)) return setDraft("");
    props.onChange([...props.value, t]);
    setDraft("");
  };
  const unbound = (t: string) => !props.known.includes(t);

  return (
    <div className={s.tagPicker}>
      {props.value.length > 0 && (
        <ul className={s.tagList}>
          {props.value.map((t) => (
            <li key={t} className={`${s.tagChip} ${unbound(t) ? s.tagChipUnbound : ""}`}>
              <span>{t}</span>
              {unbound(t) && <em className={s.tagUnboundMark}>unbound</em>}
              <button
                type="button"
                aria-label={`Remove tag ${t}`}
                onClick={() => props.onChange(props.value.filter((x) => x !== t))}
              >
                ×
              </button>
            </li>
          ))}
        </ul>
      )}
      <div className={s.tagInputRow}>
        <input
          id={props.id}
          className={s.input}
          list={listId}
          value={draft}
          placeholder={props.known.length ? "start typing, or pick a known tag" : "no profiles defined yet"}
          onChange={(e) => {
            // A datalist click fires change with the full value and no key
            // event, so committing on a trailing comma alone would never catch
            // it. Committing when the value matches the vocabulary exactly is
            // what makes picking from the list feel like picking, not typing.
            const v = e.target.value;
            if (v.endsWith(",")) return add(v);
            if (props.known.includes(v)) return add(v);
            setDraft(v);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              // Enter adds a tag; it must not submit the form around it.
              e.preventDefault();
              add(draft);
            }
            if (e.key === "Backspace" && draft === "" && props.value.length) {
              props.onChange(props.value.slice(0, -1));
            }
          }}
          onBlur={() => add(draft)}
        />
        <datalist id={listId}>
          {props.known.filter((t) => !props.value.includes(t)).map((t) => (
            <option key={t} value={t} />
          ))}
        </datalist>
      </div>
      {props.value.some(unbound) && (
        <p className={s.tagWarn}>
          No compliance profile carries {props.value.filter(unbound).map((t) => `“${t}”`).join(", ")} yet, so
          it enforces nothing until one does. That is allowed — tagging ahead of the profile is normal — but it
          is not the same as being governed.
        </p>
      )}
    </div>
  );
}

/**
 * X6b: the fold is offered only where the caller says how many rows the body holds, so a folded header always keeps
 * its count (and the caller's worst-status badge): a section with no count cannot hide that something needs attention.
 */
type CardFold =
  | { foldable?: false; startCollapsed?: never; listControl?: never }
  | {
      /** X6b: the title is a fold button that collapses or opens the whole section */
      foldable: true;
      contain: true;
      count: number;
      /** X6b: a secondary section starts collapsed until the viewer opens it */
      startCollapsed?: boolean;
      listControl?: false;
    }
  | {
      foldable: true;
      contain: true;
      /**
       * X6b (owner decision, 2026-11-06): the body is one DataList. Its own view controls never refuse the fold on any
       * card (`data-list-view`); every other form control, warning or step-up still does. With this, the body mounts
       * the first time the section opens, so a list folded at first load is never fetched, and its count may be null.
       */
      listControl: true;
      /** the list's total once it has loaded; null while it has not, as a folded list is not read */
      count: number | null;
      startCollapsed?: boolean;
    };

export type CardProps = CardFold & {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  flush?: boolean;
  className?: string;
  style?: React.CSSProperties;
  /** (i) beside the title; `infoLabel` names it when the title is not plain text */
  info?: ReactNode;
  infoLabel?: string;
  /**
   * X6: a long, read-only body scrolls inside the card instead of stretching
   * the page, with an Expand button that opens the same body near full
   * screen. Never for forms, warnings, decisions or step-ups: a body holding
   * one (KEEP_VISIBLE) is refused at runtime and stays fully visible. X6b
   * (`foldable`): the fold is remembered per person, page and section in this
   * browser only; a refused body has no fold and is always open.
   */
  contain?: boolean;
  /** X6b: the worst status, shown in the header even while collapsed (e.g. a "1 critical" badge) */
  attention?: ReactNode;
  /** X6 cue beside the title: how many rows the body holds */
  count?: number | null;
  /** the body is filtered: `count` of `total` rows are shown */
  total?: number;
  /** `count` is a fetch limit that was reached, so more rows exist ("50+ runs") */
  countIsLimit?: boolean;
  /** singular and plural noun for `count`; row / rows by default */
  countNoun?: [string, string];
  /** F21: a line under the title and outside the X6 scroll box, so it is never scrolled sideways or clipped */
  caption?: ReactNode;
  /** under the body and outside the X6 scroll box: paging and partial-data notices stay in view of the reader, and move into the Expand dialog with the body */
  footer?: ReactNode;
};

/**
 * X6b (L1): the stored fold choice is keyed per signed-in person and per route pattern, so a second account on a
 * shared browser does not inherit the first one's folds, and record pages share one key instead of one per record.
 * The tenant is the origin: each deployment serves one tenant (ADR-0041) and localStorage is per origin.
 */
function useFoldKey(name: string): string {
  const user = useSession().auth?.user?.id ?? "-";
  const params = useParams();
  const path = typeof location === "undefined" ? "" : location.pathname;
  return `regulait.contain:${user}:${foldPattern(path, params)}:${name}`;
}

/** the route pattern of `path`: each param value becomes `:name`. `params` are decoded and the path is not (N2), so a
 * segment is matched once decoded too */
export function foldPattern(path: string, params: Readonly<Record<string, string | undefined>>): string {
  const values = new Map(Object.entries(params).map(([k, v]) => [v, `:${k}`]));
  values.delete(params["*"]);
  return path
    .split("/")
    .map((seg) => {
      let raw = seg;
      try {
        raw = decodeURIComponent(seg);
      } catch {
        // a malformed escape stays as written
      }
      return values.get(seg) ?? values.get(raw) ?? seg;
    })
    .join("/");
}

/** the body's rows: the children of the first tbody or list that holds `count` of them, else of the first element
 * that does (N1: a header row or wrapper with `count` children comes earlier in document order) */
function bodyRows(host: HTMLElement, count: number | undefined): Element[] {
  const lists = [host, ...host.querySelectorAll("*")].filter((el) => el.childElementCount === count);
  const list = lists.find((el) => el.matches("tbody,ul,ol,[role=list]")) ?? lists[0];
  return list ? [...list.children] : [];
}

export function Card(props: CardProps) {
  const name = props.infoLabel ?? (typeof props.title === "string" ? props.title : "this section");
  const box = useRef<HTMLDivElement>(null);
  const slot = useRef<HTMLDivElement>(null);
  // The body renders once, through a portal into a host node that moves between
  // the box and the expanded dialog: ids and test ids are never doubled, and its
  // state survives Expand and close. The host is made, and attached to the box,
  // before the portal first renders, so a child's layout effects already see it
  // in the document; `contain` may also switch on after mount. On the server
  // there is no host, so the body renders inline.
  const [fit, setFit] = useState({ scrolls: false, long: false, refused: false, shown: -1 });
  const listControl = props.listControl === true;
  const countRef = useRef(props.count);
  countRef.current = props.count;
  const [expanded, setExpanded] = useState(false);
  const memoryKey = useFoldKey(name);
  const [collapsed, setCollapsed] = useState(() => {
    if (!props.foldable) return false;
    let saved: string | null = null;
    try {
      saved = localStorage.getItem(memoryKey);
    } catch {
      // storage unavailable: the section opens as its page sets it
    }
    return saved === "closed" || (saved == null && props.startCollapsed === true);
  });
  const toggleCollapsed = () => {
    const next = !collapsed;
    setCollapsed(next);
    try {
      localStorage.setItem(memoryKey, next ? "closed" : "open");
    } catch {
      // storage unavailable: the choice lasts for this visit only
    }
  };
  const bodyId = useId();
  const [host, setHost] = useState<HTMLDivElement | null>(null);
  useLayoutEffect(() => {
    if (!props.contain || !box.current) return;
    const el = document.createElement("div");
    box.current.appendChild(el);
    setHost(el);
    return () => {
      el.remove();
      setHost(null);
      setExpanded(false);
    };
  }, [props.contain]);
  useLayoutEffect(() => {
    if (host) (expanded ? slot.current : box.current)?.appendChild(host);
  }, [host, expanded]);
  useLayoutEffect(() => {
    const el = box.current;
    if (!host || !el || typeof ResizeObserver === "undefined") return;
    let warned = false;
    const check = () => {
      // expanded: keep the Expand trigger until the dialog hands focus back to it
      if (host.parentElement !== el) return;
      // a list's own view controls (page size, columns: [data-list-view]) only change how the rows show, so they never refuse
      const refused = holdsKeepVisible(host);
      if (refused && !warned && import.meta.env.DEV) {
        warned = true;
        console.warn(`Card "${name}": contain refused, the body holds a form, warning, decision or step-up control`);
      }
      const next = {
        refused,
        // the region is a tab stop and a landmark only while it really scrolls
        scrolls: !refused && el.scrollHeight > el.clientHeight + 1,
        // measured against the desktop limit (.contain), so phones, where the
        // body flows, still get Expand
        long: !refused && host.offsetHeight > Math.min(window.innerHeight * 0.6, 560) + 1,
        shown: -1,
      };
      if (next.scrolls) {
        // L3: how many rows fit in the box before the reader scrolls ("Showing N of M")
        const top = el.getBoundingClientRect().top - el.scrollTop;
        const rows = bodyRows(host, countRef.current ?? undefined);
        // F33: a row counts as shown once most of it is in view, so a last row cut by a few pixels is counted
        if (rows.length > 0) next.shown = rows.filter((r) => { const b = r.getBoundingClientRect(); return (b.top + b.bottom) / 2 - top <= el.clientHeight; }).length;
      }
      setFit((f) =>
        f.refused === next.refused && f.scrolls === next.scrolls && f.long === next.long && f.shown === next.shown ? f : next,
      );
    };
    // the host wraps every child, so rows added after mount are seen too
    const ro = new ResizeObserver(check);
    ro.observe(el);
    ro.observe(host);
    // a collapsed body has no size to change: a form or warning added to it must still open it
    const mo = new MutationObserver(check);
    mo.observe(host, { childList: true, subtree: true });
    window.addEventListener("resize", check);
    check();
    return () => {
      ro.disconnect();
      mo.disconnect();
      window.removeEventListener("resize", check);
    };
  }, [host, name, listControl]);
  const containable = props.contain && !fit.refused;
  const foldable = containable && props.foldable === true;
  const open = !foldable || !collapsed;
  // listControl: the body mounts the first time the section is open, and stays mounted (its state survives a fold)
  const [seen, setSeen] = useState(open);
  if (open && !seen) setSeen(true);
  const body = !listControl || seen ? props.children : null;
  const contained = containable && open;
  const expand = contained && fit.long && (
    <Button size="sm" onClick={() => setExpanded(true)} aria-haspopup="dialog">
      Expand
    </Button>
  );
  const [one, many] = props.countNoun ?? ["row", "rows"];
  const countText =
    props.count == null
      ? null
      : props.total != null && props.total !== props.count
        ? `${props.count} of ${props.total} ${props.total === 1 ? one : many}`
        : `${props.count}${props.countIsLimit ? "+" : ""} ${props.count === 1 && !props.countIsLimit ? one : many}`;
  const count = countText != null && (
    <span style={{ color: "var(--text-faint)", fontSize: "var(--text-sm)", fontWeight: 400 }}>{countText}</span>
  );
  return (
    <section
      className={[props.flush ? s.cardFlush : s.card, props.className ?? ""].join(" ")}
      style={props.style}
      // data hook so page-level layout rules can address cards (e.g. the
      // shell .content) without a cross-module class reference
      data-rg-card=""
    >
      {(props.title != null || expand) && (
        <div className={s.cardTitle} style={props.flush ? { padding: "var(--s2) var(--s2) 0" } : undefined}>
          {/* the same width as `flex: 1` wherever the header fits; on a phone it makes the header wrap (#453) */}
          <span style={foldable ? FOLD_TITLE : { flex: "1 1 max-content" }}>
            {foldable ? (
              <button type="button" style={FOLD} aria-expanded={open} aria-controls={bodyId} onClick={toggleCollapsed}>
                <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" style={open ? { rotate: "90deg" } : undefined}>
                  <path d="M9 6l6 6-6 6" />
                </svg>
                {props.title}
                {count}
                {props.attention}
              </button>
            ) : (
              props.title
            )}
            {props.info != null && <InfoButton label={name}>{props.info}</InfoButton>}
          </span>
          {!foldable && count}
          {!foldable && props.attention}
          {open && props.actions}
          {/* a contained card that does not fold keeps the X6 Expand */}
          {expand}
        </div>
      )}
      {props.caption != null && (
        <p style={{ margin: "0 0 var(--s1)", color: "var(--text-faint)", fontSize: "var(--text-sm)" }}>{props.caption}</p>
      )}
      {props.contain ? (
        <div
          ref={box}
          id={bodyId}
          hidden={!open}
          className={contained ? s.contain : undefined}
          onFocus={contained ? revealInBox : undefined}
          {...(contained && fit.scrolls ? { tabIndex: 0, role: "region", "aria-label": `${name}, scrollable` } : {})}
        >
          {host ? createPortal(body, host) : typeof document === "undefined" ? body : null}
        </div>
      ) : (
        props.children
      )}
      {contained && fit.scrolls && (
        // F36: a flush card has no padding of its own, so the line takes the header's inset
        <p style={{ margin: "var(--s1) 0 0", padding: props.flush ? "0 var(--s2) var(--s2)" : undefined, fontSize: "var(--text-sm)", color: "var(--text-faint)" }}>
          {/* the owner-approved wording (#453); "N of M" needs a count and rows the box can measure */}
          {props.count != null && fit.shown >= 0 && fit.shown < props.count
            ? `Showing ${fit.shown} of ${props.count}${props.countIsLimit ? "+" : ""} · scroll the list for the rest, or Expand`
            : "Scroll the list for the rest, or Expand"}
        </p>
      )}
      {/* M2b: the footer follows the body into the Expand dialog, so it renders in one place at a time; it stays
          in view while the section is folded, as it can carry a partial-data notice */}
      {!expanded && props.footer}
      {host && (
        <Modal
          open={expanded}
          full
          title={`${typeof props.title === "string" ? props.title : name}${countText != null ? ` · ${countText}` : ""}`}
          onClose={() => setExpanded(false)}
        >
          <div ref={slot} />
          {expanded && props.footer}
        </Modal>
      )}
    </section>
  );
}

/**
 * X6b: the whole card title is the fold button, a 44 px target that keeps the
 * global focus ring. Inline, as the entry CSS has no headroom left.
 */
// the foldable header's title: the fold button and its (i) share the `1 1 max-content` basis (#453)
const FOLD_TITLE: React.CSSProperties = { display: "flex", alignItems: "center", gap: "var(--s1)", flex: "1 1 max-content" };
const FOLD: React.CSSProperties = {
  display: "flex",
  flexWrap: "wrap",
  alignItems: "center",
  gap: "var(--s1)",
  minBlockSize: 44,
  padding: "unset",
  border: "none",
  background: "none",
  font: "inherit",
  color: "inherit",
  textAlign: "start",
  cursor: "pointer",
};

/**
 * WCAG 2.4.11: a control focused inside a contained card is scrolled fully into the box. The browser leaves a control
 * that is only partly clipped where it is, e.g. an (i) at the clipped edge of a wide table's header.
 */
function revealInBox(event: ReactFocusEvent<HTMLDivElement>) {
  const box = event.currentTarget;
  const r = event.target.getBoundingClientRect();
  const b = box.getBoundingClientRect();
  const left = b.left + box.clientLeft;
  const top = b.top + box.clientTop;
  // a control in a row clears the sticky table header, which grows when it names folded columns (Column.fold)
  const head = event.target.closest("thead") ? 0 : box.querySelector("thead")?.getBoundingClientRect().height ?? 0;
  box.style.scrollPaddingBlockStart = `${Math.ceil(head)}px`;
  if (r.left < left || r.right > left + box.clientWidth || r.top < top + head || r.bottom > top + box.clientHeight) {
    event.target.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
}

/**
 * What a contained card must never hide (X6, ADR-0180): forms and their fields,
 * warnings and alerts, decisions and step-up prompts. Selection checkboxes in a
 * read-only list are not a decision, so they do not count.
 */
const KEEP_VISIBLE =
  'form, fieldset, textarea, select, input:not([type="checkbox"]):not([type="radio"]):not([type="hidden"]), ' +
  '[role="alert"], [role="alertdialog"], dialog';

/** DataList marks its own view controls (toolbar, column picker) with this; nothing else may carry it */
export const LIST_CONTROL_ATTR = "data-list-view";

/**
 * Whether a contained body holds something it must never hide. A match inside a DataList's own view controls is no
 * reason (the page-size select is not a draft); any other match still is.
 */
export function holdsKeepVisible(host: Pick<HTMLElement, "querySelectorAll" | "contains">): boolean {
  const found = Array.from(host.querySelectorAll(KEEP_VISIBLE));
  // the mark counts only inside this body, so a mark on an ancestor of the card cannot excuse anything
  const own = (el: Element) => {
    const mark = el.closest(`[${LIST_CONTROL_ATTR}]`);
    return mark != null && host.contains(mark);
  };
  return found.some((el) => !own(el));
}

/**
 * X7 (owner rule, 2026-10-19): a row's actions sit in fixed slots so the
 * primary button of every row starts at the same x — primary, then secondary,
 * then the rest. A row without a primary keeps the empty slot rather than
 * shifting its other actions left. `slot` is the primary slot's minimum width;
 * give one table one value.
 */
export function RowActions(props: { primary?: ReactNode; secondary?: ReactNode; rest?: ReactNode; slot?: string; stacked?: boolean }) {
  return (
    <div
      className={s.rowActions}
      // stacked: one column (primary, then secondary, then the rest) for a wide table, so nothing is cut off at the edge
      style={{ gridTemplateColumns: props.stacked ? `minmax(${props.slot ?? "10rem"}, max-content)` : `minmax(${props.slot ?? "10rem"}, max-content) auto auto` }}
    >
      <span>{props.primary}</span>
      <span>{props.secondary}</span>
      <span>{props.rest}</span>
    </div>
  );
}

// ---- Badge / status -------------------------------------------------------

export type Tone = "neutral" | "ok" | "warn" | "danger" | "info" | "primary";
const badgeTone: Record<Tone, string> = {
  neutral: s.badge!,
  ok: `${s.badge} ${s.badgeOk}`,
  warn: `${s.badge} ${s.badgeWarn}`,
  danger: `${s.badge} ${s.badgeDanger}`,
  info: `${s.badge} ${s.badgeInfo}`,
  primary: `${s.badge} ${s.badgePrimary}`,
};
/**
 * Text for assistive technology only: read as part of its parent's name, not shown. Use it to give a control context
 * after its visible text, instead of an aria-label that would replace that text (WCAG 2.5.3, Label in Name).
 */
export function VisuallyHidden(props: { children: ReactNode }) {
  return <span className={s.srOnly}>{props.children}</span>;
}

export function Badge(props: {
  tone?: Tone;
  title?: string;
  children: ReactNode;
  /** (i) after the badge — the accessible replacement for an explanatory `title` */
  info?: ReactNode;
  infoLabel?: string;
}) {
  const badge = (
    <span className={badgeTone[props.tone ?? "neutral"]} title={props.title}>
      {props.children}
    </span>
  );
  if (props.info == null) return badge;
  return (
    <>
      {badge}
      <InfoButton label={props.infoLabel ?? (typeof props.children === "string" ? props.children : "this status")}>
        {props.info}
      </InfoButton>
    </>
  );
}

const dotTone: Record<Tone, string> = {
  neutral: s.dot!,
  ok: `${s.dot} ${s.dotOk}`,
  warn: `${s.dot} ${s.dotWarn}`,
  danger: `${s.dot} ${s.dotDanger}`,
  info: `${s.dot} ${s.dotInfo}`,
  primary: `${s.dot} ${s.dotPrimary}`,
};
export function StatusDot(props: { tone?: Tone; pulse?: boolean; title?: string }) {
  return (
    <span
      className={[dotTone[props.tone ?? "neutral"], props.pulse ? s.dotPulse : ""].join(" ")}
      title={props.title}
      aria-hidden
    />
  );
}

/** the one status→tone mapping every view shares (parity with the legacy map) */
export function statusTone(status: string): Tone {
  switch (status) {
    case "completed":
    case "done":
    case "approved":
    case "passed":
      return "ok";
    case "running":
    case "in_progress":
    case "awaiting_execution":
      return "info";
    case "blocked_on_approval":
    case "blocked_on_artifact":
    // ADR-0079: plan-only is a normal, expected resting state, not a failure —
    // same tone as the other "waiting on a human" statuses.
    case "blocked_on_plan":
    case "awaiting_trigger":
    case "blocked_on_deploy":
      return "warn";
    // Workflow states, not findings: a pending or in-review item is the
    // expected resting state of a governed change, and a superseded one was
    // replaced, not refused. Orange and red are kept for risk and refusal.
    case "in_review":
    case "pending":
    case "superseded":
      return "neutral";
    case "blocked":
    case "blocked_on_check":
    case "failed":
    case "rolled_back":
    case "aborted":
    case "denied":
      return "danger";
    default:
      return "neutral";
  }
}
/** E1 (A20): the workflow states a person waits on, in words; any other status reads as its code in sentence case */
const STATUS_WORDS: Record<string, string> = {
  blocked_on_plan: "Planning",
  blocked_on_artifact: "Waiting for a submission",
  blocked_on_approval: "Waiting for sign-off",
  awaiting_execution: "Ready to run",
};
export function StatusBadge(props: { status: string }) {
  const words = STATUS_WORDS[props.status] ?? props.status.replaceAll("_", " ");
  return <Badge tone={statusTone(props.status)}>{words.charAt(0).toUpperCase() + words.slice(1)}</Badge>;
}

/**
 * The one severity vocabulary. The brand ships a four-step severity scale
 * (critical / high / medium / low) as tokens — 16% tint fill, deep-step text —
 * and this is the single component that renders it. Before this existed, two
 * pages mapped the same word to different colours (red-team said high=danger,
 * shadow-AI said high=warn); a severity word must mean one colour everywhere.
 * Unknown classes fall back to a neutral Badge so a new vocabulary word shows
 * up unstyled rather than silently mis-coloured.
 */
const sevClass: Record<string, string> = {
  critical: s.sevCritical!,
  high: s.sevHigh!,
  medium: s.sevMedium!,
  low: s.sevLow!,
};
export function SeverityBadge(props: { severity: string; title?: string }) {
  const cls = sevClass[props.severity];
  // a word, not a code: "Critical", never "critical"
  const word = props.severity.charAt(0).toUpperCase() + props.severity.slice(1);
  if (!cls) return <Badge title={props.title}>{word}</Badge>;
  return (
    <span className={`${s.badge} ${cls}`} title={props.title}>
      {word}
    </span>
  );
}

// ---- Table ----------------------------------------------------------------

export interface Column<T> {
  key: string;
  header: ReactNode;
  /**
   * the column's name for screen readers when `header` is "": "Actions" only where the cells are controls, otherwise
   * what the cells hold ("Status", "Select"). Required in practice: kit.test.tsx fails on an empty header without it.
   */
  srHeader?: string;
  render: (row: T) => ReactNode;
  sort?: (row: T) => string | number;
  align?: "left" | "right";
  width?: string;
  /** (i) beside the header text; `infoLabel` names it when the header is not plain text */
  info?: ReactNode;
  infoLabel?: string;
  /**
   * F6/F20/F21/F25 (owner-approved on #453, 2026-10-21): below a width step of the table's own width (`md` under
   * 1000 px, `sm` under 600 px), this column's value moves into the cell of the column named here, as a line labelled
   * with this column's name, and its header and (i) join that column's header. The width is the table's, not the
   * window's, so a table beside the open drawer folds too. `sm` falls back to `md`; a host that is folded itself
   * passes the value on. Values are moved, never removed; an empty value moves without its label. FoldTable
   * (ui/fold.tsx) does the folding; Table renders every column.
   */
  fold?: { md?: string; sm?: string };
  /** set by FoldTable: a column folded into another has no cell of its own, but keeps its sort */
  hidden?: boolean;
  /** set by FoldTable: after the header, the names of the columns folded into this one; `sortKeys` are its sorts */
  head?: (sort: TableSort) => ReactNode;
  sortKeys?: string[];
  /**
   * UIS-04: the row's primary cell. Where the table's rows are clickable, this cell's value sits inside the row's one
   * real control (a link for `rowHref`, a button for `onRowClick`). Defaults to the first shown column.
   */
  primary?: boolean;
  /**
   * shown in the cell after its value and outside the row's link or button, for a control that sits beside the value
   * (one control cannot sit inside another). FoldTable puts the folded columns' lines here too.
   */
  after?: (row: T) => ReactNode;
}

/** the sort a Table hands to a column's `head`, so a column folded into another keeps its own sort (ui/fold.tsx) */
export type TableSort = { key: string | null; dir: 1 | -1; by: (key: string) => void };

export type TableProps<T> = {
  columns: Array<Column<T>>;
  rows: T[] | undefined;
  rowKey: (row: T) => string;
  loading?: boolean;
  empty?: ReactNode;
  /**
   * The failure of the query feeding `rows`, when there is one. A failed
   * fetch used to fall through to `empty` — "No users yet" on a 500 — which
   * reads as a fact about the data (UXJ-01). With `error` set and no rows to
   * show, the table renders the error state (and `onRetry`) instead.
   */
  error?: unknown;
  onRetry?: () => void;
  /**
   * UIS-04 (owner, 2026-11-22): a row that opens another page. Its primary cell holds a real link to this path, so
   * the keyboard, a screen reader and "open in a new tab" all get a native link. Wins over `onRowClick`.
   */
  rowHref?: (row: T) => string;
  /** a row that selects or opens something in place: its primary cell holds a real button that calls this */
  onRowClick?: (row: T) => void;
  /**
   * The accessible name of the row's link or button; without it, the primary cell's text names it. It replaces that
   * text in the name, so it must contain the cell's visible text (WCAG 2.5.3, axe label-content-name-mismatch): leave
   * it out when the cell shows more than the label would say.
   */
  rowLabel?: (row: T) => string;
  /**
   * A sort the server applies (DataList): the rows arrive already sorted, a column with `sort` set is sortable and its
   * header calls `by`, and the table does not re-sort the page in the browser.
   */
  sort?: TableSort;
};

// ---- clickable rows (UIS-04) ------------------------------------------------

const ROW_INNER_CONTROL = "a,button,input,select,textarea,label,summary,[role=button],[role=link],[role=checkbox],[contenteditable=true]";

/**
 * UIS-04: a clickable row carries ONE native control, a link or a button in its primary cell; the <tr> itself is not
 * focusable and has no role. A mouse click elsewhere on the row is a convenience that activates that control. A click
 * on the control itself, or on any other control in the row (a row action, a checkbox), is left alone, so nothing
 * fires twice.
 */
export function rowClickThrough(e: ReactMouseEvent<HTMLTableRowElement>) {
  // a click inside a dialog or popover portalled from the row bubbles here through React, not through the DOM
  if (e.defaultPrevented || !e.currentTarget.contains(e.target as Node)) return;
  const hit = (e.target as HTMLElement).closest(ROW_INNER_CONTROL);
  if (hit && e.currentTarget.contains(hit)) return;
  const control = e.currentTarget.querySelector<HTMLElement>("[data-row-control]");
  if (!control) return;
  // focus first, so a drawer that hands focus back on close finds the control that opened it
  control.focus({ preventScroll: true });
  control.click();
}

/** true when the table's rows are clickable, by link or by button */
export const rowsClickable = <T,>(props: Pick<TableProps<T>, "rowHref" | "onRowClick">) => Boolean(props.rowHref || props.onRowClick);

/** the key of the column whose cell holds the row's control: the one marked `primary`, else the first shown */
export const primaryColumn = <T,>(shown: Array<Column<T>>) => (shown.find((c) => c.primary) ?? shown[0])?.key;

/** the row's one control around `content`: a router link for `rowHref`, otherwise a button calling `onRowClick` */
export function rowControl<T>(props: Pick<TableProps<T>, "rowHref" | "onRowClick" | "rowLabel">, row: T, content: ReactNode) {
  const label = props.rowLabel?.(row);
  if (props.rowHref) {
    return (
      <Link to={props.rowHref(row)} className={s.rowControl} data-row-control="" aria-label={label}>
        {content}
      </Link>
    );
  }
  return (
    <button type="button" className={s.rowControl} data-row-control="" aria-label={label} onClick={() => props.onRowClick?.(row)}>
      {content}
    </button>
  );
}

export function Table<T>(props: TableProps<T>) {
  const [localKey, setSortKey] = useState<string | null>(null);
  const [localDir, setSortDir] = useState<1 | -1>(1);
  const sortKey = props.sort ? props.sort.key : localKey;
  const sortDir = props.sort ? props.sort.dir : localDir;
  const sorted = useMemo(() => {
    const rows = props.rows ?? [];
    if (!sortKey || props.sort) return rows;
    const col = props.columns.find((c) => c.key === sortKey);
    if (!col?.sort) return rows;
    const sortFn = col.sort;
    return [...rows].sort((a, b) => {
      const av = sortFn(a);
      const bv = sortFn(b);
      return (av < bv ? -1 : av > bv ? 1 : 0) * sortDir;
    });
  }, [props.rows, props.columns, props.sort, sortKey, sortDir]);
  const by = (key: string) => {
    if (props.sort) props.sort.by(key);
    else if (sortKey === key) setSortDir((d) => (d === 1 ? -1 : 1));
    else {
      setSortKey(key);
      setSortDir(1);
    }
  };
  const shown = props.columns.filter((c) => !c.hidden);
  const primaryKey = primaryColumn(shown);

  return (
    <div className={s.tableWrap}>
      {/* aria-busy while the skeleton rows stand in for data, so the wait is announced like SkeletonBlock's */}
      <table className={s.table} aria-busy={props.loading || undefined}>
        <thead>
          <tr>
            {shown.map((c) => {
              const sortable = Boolean(c.sort);
              const active = sortKey === c.key;
              return (
                <th
                  key={c.key}
                  style={{ textAlign: c.align ?? "left", width: c.width }}
                  className={sortable ? s.thSortable : undefined}
                  // a column with no visible header still has a name for screen readers, given by the column itself
                  aria-label={c.header === "" ? c.srHeader : undefined}
                  // a folded column's sort is announced on the header that now shows it
                  aria-sort={sortKey != null && (c.sortKeys ?? [c.key]).includes(sortKey) ? (sortDir === 1 ? "ascending" : "descending") : undefined}
                  onClick={sortable ? () => by(c.key) : undefined}
                >
                  {/* FS-4: the header text is a real button so the keyboard reaches the sort; its click (Enter, Space)
                      bubbles to the cell's handler, so the whole cell stays the mouse target */}
                  {sortable ? <button type="button" className={s.thSortBtn}>{c.header}</button> : c.header}
                  {c.info != null && (
                    <InfoButton label={c.infoLabel ?? (typeof c.header === "string" ? c.header : c.key)}>{c.info}</InfoButton>
                  )}
                  {active && <span className={s.sortArrow}>{sortDir === 1 ? "▲" : "▼"}</span>}
                  {c.head?.({ key: sortKey, dir: sortDir, by })}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {props.loading
            ? [0, 1, 2].map((i) => (
                <tr key={`sk-${i}`}>
                  {shown.map((c) => (
                    <td key={c.key}>
                      <Skeleton width={`${55 + ((i * 17) % 35)}%`} />
                    </td>
                  ))}
                </tr>
              ))
            : sorted.map((row) => {
                const clickable = rowsClickable(props);
                return (
                  <tr
                    key={props.rowKey(row)}
                    className={clickable ? s.rowClickable : undefined}
                    onClick={clickable ? rowClickThrough : undefined}
                  >
                    {shown.map((c) => (
                      <td key={c.key} style={{ textAlign: c.align ?? "left" }}>
                        {clickable && c.key === primaryKey ? rowControl(props, row, c.render(row)) : c.render(row)}
                        {c.after?.(row)}
                      </td>
                    ))}
                  </tr>
                );
              })}
          {!props.loading && sorted.length > 0 && props.error != null && (
            // Rows from the last good fetch stay on screen — losing them for a
            // transient 500 would be worse — but a failed REFETCH must not be
            // silent either: the list is stale and the reader has to know.
            <tr>
              <td colSpan={shown.length} className={s.tableStale} role="alert">
                <StatusDot tone="danger" />
                <span>
                  Couldn't refresh this list — {errorText(props.error)}.
                  Showing the last loaded rows.
                </span>
                {props.onRetry && (
                  <Button size="sm" onClick={props.onRetry}>
                    Retry
                  </Button>
                )}
              </td>
            </tr>
          )}
          {!props.loading && sorted.length === 0 && props.error != null && (
            <tr>
              <td colSpan={shown.length}>
                <ErrorState
                  title="Couldn't load this list"
                  message={errorText(props.error)}
                  access={(props.error as { status?: number }).status === 403}
                  onRetry={props.onRetry}
                />
              </td>
            </tr>
          )}
          {!props.loading && sorted.length === 0 && props.error == null && (
            <tr>
              <td colSpan={shown.length}>{props.empty ?? <EmptyState title="Nothing here yet" />}</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

// ---- Modal ----------------------------------------------------------------

/**
 * A focus hand-back still waiting for its trigger. A dialog's confirm button
 * usually starts work that disables the control which opened the dialog (a
 * page's `busy`), and a disabled control cannot take focus: focus would fall
 * to <body>. Instead it is parked on the trigger's <main> (a skip-link target,
 * so tabindex -1) and handed back once the trigger is enabled again, unless
 * the person has moved focus in the meantime. A dialog opened from the parked
 * spot (the step-up dialog, opened by that same work) hands back to the
 * original trigger too.
 */
let parked: { trigger: HTMLElement; holder: HTMLElement | null; stop: () => void } | null = null;

const focusIsLost = (holder: HTMLElement | null) =>
  document.activeElement === null || document.activeElement === document.body || document.activeElement === holder;

function returnFocus(trigger: HTMLElement | null) {
  parked?.stop();
  if (!trigger?.isConnected || trigger === document.body) return;
  if (!trigger.matches(":disabled")) {
    trigger.focus();
    return;
  }
  const holder = trigger.closest<HTMLElement>("main[tabindex]");
  holder?.focus({ preventScroll: true });
  const observer = new MutationObserver(() => {
    if (!trigger.isConnected) return stop();
    if (trigger.matches(":disabled")) return;
    const lost = focusIsLost(holder);
    stop();
    if (lost) trigger.focus();
  });
  const onFocus = (event: FocusEvent) => {
    if (event.target !== holder) stop();
  };
  const timer = window.setTimeout(() => stop(), 60_000);
  function stop() {
    observer.disconnect();
    document.removeEventListener("focusin", onFocus, true);
    window.clearTimeout(timer);
    if (parked?.trigger === trigger) parked = null;
  }
  // the trigger can be disabled through an ancestor <fieldset disabled>, so watch the subtree, not the trigger alone
  observer.observe(holder ?? document.body, {
    attributes: true,
    attributeFilter: ["disabled"],
    subtree: true,
  });
  document.addEventListener("focusin", onFocus, true);
  parked = { trigger, holder, stop };
}

/**
 * Keeps Tab inside a modal dialog: a boundary Tab press wraps to the other end rather than leaving for the
 * browser chrome. Only events from the dialog's own content count, so a Modal nested in it handles its own keys.
 */
export function tabTrap(dialog: HTMLElement) {
  return (event: KeyboardEvent) => {
    if (event.key !== "Tab" || event.defaultPrevented || !dialog.contains(event.target as Node)) return;
    if ((event.target as Element).closest("dialog") !== dialog) return;
    const controls = Array.from(dialog.querySelectorAll<HTMLElement>(
      'a[href], button, input, select, textarea, [tabindex], [contenteditable="true"]',
    )).filter((element) => element.tabIndex >= 0 && !element.matches(":disabled") &&
      element.getClientRects().length > 0 && getComputedStyle(element).visibility !== "hidden");
    const first = controls[0];
    const last = controls.at(-1);
    // Keep boundary Tab presses in the page rather than browser chrome.
    if (!first || (event.shiftKey && (document.activeElement === first || document.activeElement === dialog)) ||
      (!event.shiftKey && document.activeElement === last)) {
      event.preventDefault();
      (event.shiftKey ? last : first)?.focus();
    }
  };
}

export function Modal(props: {
  open: boolean;
  title: string;
  className?: string;
  children?: ReactNode;
  onClose: () => void;
  actions?: ReactNode;
  /** roomier dialog — for side-by-side content, not for more prose */
  wide?: boolean;
  /** near full screen — the expanded view of a contained card (X6) */
  full?: boolean;
  /** UIS-09: a save is in flight; Escape, a backdrop click and the Close button leave the dialog open until it ends */
  busy?: boolean;
  /**
   * UIS-09: the draft differs from what is saved. Escape, a backdrop click and the Close button then ask "Discard
   * changes?" first (owner, 2026-11-22). A Cancel button the caller renders in `actions` stays the caller's to wire.
   */
  dirty?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [asking, setAsking] = useState(false);
  const close = () => {
    if (props.busy) return;
    if (props.dirty) setAsking(true);
    else props.onClose();
  };
  useEffect(() => {
    if (!props.open) return;
    const dialog = ref.current;
    if (!dialog) return;
    const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    // opened while focus was parked for an earlier dialog's trigger: hand back to that trigger
    const trigger = parked && focusIsLost(parked.holder) ? parked.trigger : active;
    // Native modality makes the background inert and owns the focus cycle.
    // Open only on a visibility change: editing must not reset focus.
    dialog.showModal();
    // A native listener, not React's onKeyDown: a contained card's body is
    // portaled in (X6), so its key events bubble through the dialog in the DOM
    // but never reach a React handler on it.
    // On the document, not the dialog: a dialog's own content (a review with its own Tab order) registers its
    // trap on the dialog after this effect has run, so listening here lets that inner trap decide first.
    const trap = tabTrap(dialog);
    document.addEventListener("keydown", trap);
    return () => {
      document.removeEventListener("keydown", trap);
      const inside = dialog.contains(document.activeElement);
      dialog.close();
      const holder = trigger?.closest<HTMLElement>("main[tabindex]") ?? null;
      if (inside || focusIsLost(holder)) returnFocus(trigger);
    };
  }, [props.open]);
  if (!props.open) return null;
  return (
    <dialog
      className={[s.modal, props.wide ? s.modalWide : "", props.full ? s.modalFull : "", props.className ?? ""].join(" ")}
      role="dialog"
      aria-modal="true"
      aria-label={props.title}
      tabIndex={-1}
      ref={ref}
      onCancel={(event) => {
        // a dialog nested in this one (the discard prompt) cancels itself; React would hand its cancel up to here
        if (event.target !== event.currentTarget) return;
        event.preventDefault();
        close();
      }}
      onClose={(event) => {
        // the browser closes a dialog itself on a repeated Escape with no click between (its cancel is then not
        // cancelable): while busy or dirty it goes straight back up, otherwise the close is reported like any other
        const dialog = event.currentTarget;
        if (event.target !== dialog || !dialog.isConnected || dialog.open) return;
        if (props.busy || props.dirty) {
          dialog.showModal();
          close();
        } else props.onClose();
      }}
      onMouseDown={(event) => {
        if (event.target !== event.currentTarget) return;
        const bounds = event.currentTarget.getBoundingClientRect();
        if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) {
          close();
        }
      }}
    >
      {props.full ? (
        // near full screen the body scrolls, so Close stays pinned beside the title
        <div
          className={s.modalTitle}
          style={{ position: "sticky", top: 0, zIndex: 1, display: "flex", background: "var(--surface-1)" }}
        >
          <span style={{ flex: 1 }}>{props.title}</span>
          <Button size="sm" disabled={props.busy} onClick={close}>
            Close
          </Button>
        </div>
      ) : (
        <div className={s.modalTitle}>{props.title}</div>
      )}
      {props.children != null && <div className={s.modalBody}>{props.children}</div>}
      {props.actions != null && <div className={s.modalActions}>{props.actions}</div>}
      {/* nested, so it opens in the top layer above this dialog; closing it hands focus back inside this one */}
      <ConfirmModal
        open={asking}
        title="Discard changes?"
        body="What you changed here has not been saved."
        cancelLabel="Keep editing"
        focusCancel
        confirmLabel="Discard"
        danger
        onCancel={() => setAsking(false)}
        onConfirm={() => {
          setAsking(false);
          props.onClose();
        }}
      />
    </dialog>
  );
}

/** The owned confirmation surface — never window.confirm(). */
export function ConfirmModal(props: {
  open: boolean;
  title: string;
  body?: ReactNode;
  confirmLabel?: string;
  /** the label of the safe choice */
  cancelLabel?: string;
  /** the safe choice holds focus when the confirm opens */
  focusCancel?: boolean;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  return (
    <Modal
      open={props.open}
      title={props.title}
      onClose={props.onCancel}
      actions={
        <>
          <Button autoFocus={props.focusCancel} onClick={props.onCancel}>
            {props.cancelLabel ?? "Cancel"}
          </Button>
          <Button variant={props.danger ? "danger" : "primary"} onClick={props.onConfirm}>
            {props.confirmLabel ?? "Confirm"}
          </Button>
        </>
      }
    >
      {props.body}
    </Modal>
  );
}

// ---- Tabs -----------------------------------------------------------------

/** the ids that tie a tab to its panel (see `Tabs` `idPrefix`) */
export const tabIds = (prefix: string, id: string) => ({ tab: `${prefix}-tab-${id}`, panel: `${prefix}-panel-${id}` });

/**
 * A panel for `Tabs` with `idPrefix`: `role="tabpanel"`, labelled by its tab, and kept mounted (`hidden`) while another
 * tab is open, so a draft or a pick inside it survives a tab switch. `lazy`: its content mounts the first time its tab
 * opens (so a panel that reads data reads nothing until then) and then stays mounted like any other.
 */
export function TabPanel(props: { idPrefix: string; id: string; active: string; className?: string; lazy?: boolean; children: ReactNode }) {
  const ids = tabIds(props.idPrefix, props.id);
  const isActive = props.active === props.id;
  const [opened, setOpened] = useState(isActive);
  // only a lazy panel tracks its first opening, so an eager one never re-renders for it
  if (props.lazy && isActive && !opened) setOpened(true);
  return (
    <div role="tabpanel" id={ids.panel} aria-labelledby={ids.tab} hidden={!isActive} className={props.className}>
      {!props.lazy || opened ? props.children : null}
    </div>
  );
}

export function Tabs(props: {
  /**
   * `group` (A5): the first tab of each group carries `data-group`, which a page's own CSS can caption. Every tab in a
   * group is also described by the group name (`aria-describedby`), so a screen reader announces the grouping that the
   * visual caption shows, while each tab keeps its own name
   */
  tabs: Array<{ id: string; label: ReactNode; group?: string }>;
  active: string;
  onChange: (id: string) => void;
  /**
   * When set, each tab gets the id `${idPrefix}-tab-${id}` and `aria-controls`
   * `${idPrefix}-panel-${id}`; the caller renders each panel with that id,
   * `role="tabpanel"` and `aria-labelledby` the tab (`tabIds` builds both).
   */
  idPrefix?: string;
  /** names the tablist, so a page with two of them tells them apart */
  label?: string;
}) {
  const tabStop = props.tabs.find((tab) => tab.id === props.active)?.id ?? props.tabs[0]?.id;
  const groupPrefix = useId();
  const groups = [...new Set(props.tabs.map((t) => t.group).filter((g): g is string => Boolean(g)))];
  const groupId = (group: string) => `${groupPrefix}-group-${groups.indexOf(group)}`;
  return (
    <>
    <div className={s.tabs} role="tablist" aria-label={props.label}>
      {props.tabs.map((t, i) => (
        <button
          key={t.id}
          role="tab"
          data-group={t.group && t.group !== props.tabs[i - 1]?.group ? t.group : undefined}
          aria-describedby={t.group ? groupId(t.group) : undefined}
          id={props.idPrefix ? tabIds(props.idPrefix, t.id).tab : undefined}
          // only the selected tab names its panel: an unselected panel is not rendered, and a dangling reference is invalid
          aria-controls={props.idPrefix && t.id === props.active ? tabIds(props.idPrefix, t.id).panel : undefined}
          aria-selected={t.id === props.active}
          tabIndex={t.id === tabStop ? 0 : -1}
          className={t.id === props.active ? s.tabActive : s.tab}
          onClick={() => props.onChange(t.id)}
          onKeyDown={(event) => {
            const index = props.tabs.findIndex((tab) => tab.id === t.id);
            const next = event.key === "Home" ? 0 : event.key === "End" ? props.tabs.length - 1 :
              event.key === "ArrowRight" ? (index + 1) % props.tabs.length :
              event.key === "ArrowLeft" ? (index - 1 + props.tabs.length) % props.tabs.length : null;
            if (next === null) return;
            event.preventDefault();
            props.onChange(props.tabs[next]!.id);
            event.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>('[role="tab"]')[next]?.focus();
          }}
        >
          {t.label}
        </button>
      ))}
    </div>
    {groups.length > 0 && (
      // the group names the tabs' aria-describedby points at; hidden, as the page shows them as captions already
      <div hidden>
        {groups.map((g) => <span key={g} id={groupId(g)}>{`${g} group`}</span>)}
      </div>
    )}
    </>
  );
}

// ---- Skeleton / Empty / Error ---------------------------------------------

export function Skeleton(props: { width?: string; height?: string; style?: React.CSSProperties }) {
  return (
    <span
      className={s.skeleton}
      style={{
        display: "inline-block",
        width: props.width ?? "100%",
        height: props.height ?? "12px",
        ...props.style,
      }}
      aria-hidden
    />
  );
}

export function SkeletonBlock(props: { lines?: number }) {
  const lines = props.lines ?? 3;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "var(--s1)" }} aria-label="Loading" role="status">
      {Array.from({ length: lines }, (_, i) => (
        <Skeleton key={i} width={`${88 - ((i * 23) % 40)}%`} />
      ))}
    </div>
  );
}

export function EmptyState(props: { title: string; body?: ReactNode; action?: ReactNode; icon?: ReactNode }) {
  return (
    <div className={s.empty}>
      {props.icon ?? (
        <svg width="36" height="36" viewBox="0 0 36 36" fill="none" aria-hidden>
          <rect x="5" y="8" width="26" height="20" rx="3" stroke="currentColor" strokeWidth="1.6" opacity="0.5" />
          <path d="M5 14h26" stroke="currentColor" strokeWidth="1.6" opacity="0.5" />
          <circle cx="9.5" cy="11" r="1" fill="currentColor" opacity="0.5" />
        </svg>
      )}
      <div className={s.emptyTitle}>{props.title}</div>
      {props.body != null && <div className={s.emptyBody}>{props.body}</div>}
      {props.action}
    </div>
  );
}

export function ErrorState(props: {
  message: string;
  onRetry?: () => void;
  access?: boolean;
  /** what failed, when it is narrower than "this view" (a list inside it) */
  title?: string;
}) {
  return (
    <div className={s.empty} role="alert">
      <StatusDot tone="danger" />
      <div className={s.emptyTitle}>
        {props.access ? "You don't have access to this view" : (props.title ?? "Couldn't load this view")}
      </div>
      <div className={s.emptyBody}>{props.message}</div>
      {/* UIS-08: an access refusal answers the same on a retry, so it offers none */}
      {props.onRetry && !props.access && (
        <Button size="sm" onClick={props.onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

/**
 * The error for a page that shows ONE record (a run, a workflow, a project).
 * A 404 — or a malformed id the server refused as validation — is not a load
 * failure to retry; it is a record that is not there, and the page says so in
 * words and offers the way back (UIW-08). A 403 is an access refusal, and
 * anything else keeps the Retry.
 */
export function RecordError(props: {
  /** the record's kind, lower case: "run", "workflow", "project" */
  noun: string;
  error: unknown;
  onRetry?: () => void;
  /** the way back, usually a Link to the list */
  action?: ReactNode;
}) {
  const err = props.error as { status?: number; message?: string } | null;
  const status = err?.status;
  const missing = status === 404 || status === 400;
  const message = err?.message ?? "Unknown error";
  const an = /^[aeiou]/i.test(props.noun) ? "an" : "a";
  return (
    <div className={s.empty} role="alert">
      <StatusDot tone={missing ? "neutral" : "danger"} />
      <div className={s.emptyTitle}>
        {status === 403
          ? "You don't have access to this " + props.noun
          : missing
            ? `No such ${props.noun}`
            : `Couldn't load this ${props.noun}`}
      </div>
      <div className={s.emptyBody}>
        {status === 404
          ? `There is no ${props.noun} with this ID — it may have been removed, or the link may be wrong.`
          : status === 400
            ? `This is not ${an} ${props.noun} ID — the link may be incomplete.`
            : message}
      </div>
      <div className={s.emptyActions}>
        {props.action}
        {!missing && props.onRetry && (
          <Button size="sm" onClick={props.onRetry}>
            Retry
          </Button>
        )}
      </div>
    </div>
  );
}

// ---- CodeBlock ------------------------------------------------------------

export function CodeBlock(props: { children: string; maxHeight?: string }) {
  return (
    // a box that scrolls must take focus, so a keyboard can scroll it
    <pre className={s.code} style={props.maxHeight ? { maxHeight: props.maxHeight } : undefined} tabIndex={props.maxHeight ? 0 : undefined}>
      {props.children}
    </pre>
  );
}

// ---- IdChip ---------------------------------------------------------------

export function IdChip(props: { id: string | null | undefined }) {
  const [copied, setCopied] = useState(false);
  if (!props.id) return null;
  const id = props.id;
  return (
    <button
      className={s.idChip}
      // a stable hook for tests (a CSS-module class name is hashed)
      data-id-chip=""
      // the name starts with what the chip shows, then says what a press does and gives the full id (no hover-only text)
      aria-label={copied ? "Copied" : `${id.slice(0, 8)}…, copy the full ID ${id}`}
      aria-live="polite"
      onClick={async (e) => {
        e.stopPropagation();
        try {
          await navigator.clipboard.writeText(id);
          setCopied(true);
          setTimeout(() => setCopied(false), 900);
        } catch {
          /* clipboard unavailable — the tooltip still shows the full id */
        }
      }}
    >
      {copied ? "Copied" : id.slice(0, 8) + "…"}
    </button>
  );
}

// ---- Meter (budget gauge) -------------------------------------------------

export function Meter(props: {
  value: number;
  max: number;
  warn?: boolean;
  over?: boolean;
  markPct?: number;
  label?: string;
}) {
  const pct = props.max > 0 ? Math.min(100, (props.value / props.max) * 100) : 0;
  const fill = [
    s.meterFill,
    props.over ? s.meterFillOver : props.warn ? s.meterFillWarn : "",
  ].join(" ");
  return (
    <div
      className={s.meterTrack}
      role="meter"
      aria-valuenow={props.value}
      aria-valuemin={0}
      aria-valuemax={props.max}
      aria-label={props.label ?? "budget"}
    >
      <div className={fill} style={{ width: `${pct}%` }} />
      {props.markPct != null && props.markPct < 100 && (
        <span className={s.meterMark} style={{ left: `${props.markPct}%` }} title={`${props.markPct}% alert threshold`} />
      )}
    </div>
  );
}

// ---- BarList (ranked horizontal bars) -------------------------------------

export interface BarItem {
  /** stable react key; falls back to the row index */
  key?: string;
  /** plain text, or a <Link> when the row should navigate somewhere */
  label: ReactNode;
  /** tooltip / a11y text when `label` is not a plain string */
  title?: string;
  value: number;
}

/**
 * The ranked-bar readout every cost/savings breakdown uses (showback by
 * member, by agent, by project, savings by technique…). Top-N, sorted by the
 * caller, one shared visual so no two breakdowns look different.
 */
export function BarList(props: {
  items: BarItem[];
  /** value formatter — pass fmtUsd for money, toLocaleString for counts */
  format: (v: number) => string;
  limit?: number;
  empty?: ReactNode;
}) {
  const items = props.items.filter((i) => Number.isFinite(i.value)).slice(0, props.limit ?? 10);
  if (items.length === 0) {
    return (
      <>
        {props.empty ?? (
          <EmptyState title="No data yet" body="Metered activity appears here as it happens." />
        )}
      </>
    );
  }
  const max = Math.max(...items.map((i) => i.value), 1e-9);
  return (
    <div className={s.barList}>
      {items.map((i, idx) => (
        <div key={i.key ?? idx} className={s.barRow}>
          <span
            className={s.barLabel}
            title={i.title ?? (typeof i.label === "string" ? i.label : undefined)}
          >
            {i.label}
          </span>
          <div className={s.barTrack}>
            <div className={s.barFill} style={{ width: `${Math.max(2, (i.value / max) * 100)}%` }} />
          </div>
          <span className={s.barValue}>{props.format(i.value)}</span>
        </div>
      ))}
    </div>
  );
}
