// Package labels reads the customer sensitivity label a file carries in its own metadata, and decides it against the
// label section of the signed enforcement policy (ADR-0363 amendment, E44). It is the Go counterpart of
// packages/shared/src/sensitivity-labels.ts (readEmbeddedLabels, decideLabels) and reads the same formats the same way:
//
//   - an OLE compound file (an encrypted, RMS-protected Office file, or a legacy binary one) is protected: its content
//     cannot be read at all, so it takes the protected fallback;
//   - Office Open XML (docx, xlsx, pptx): docMetadata/LabelInfo.xml when present (authoritative), else the
//     MSIP_Label_<guid>_* properties of docProps/custom.xml; only those two parts are opened, each capped at 1 MiB;
//   - PDF: a literal scan of the whole buffer for MSIP_Label_<guid>_* pairs (an incremental save can put them mid-file),
//     and unreadable when compressed object streams hide what a literal scan cannot see;
//   - anything else carries no label.
//
// The standard library only (archive/zip, encoding/xml): no module exists for this (searched pkg.go.dev and GitHub for
// MIP / Purview label readers in Go; Microsoft's MIP SDK is C++/.NET under a licence outside ADR-0176). Pure: no
// network, no clock. Microsoft documents the format as clear text for third-party readers
// (learn.microsoft.com/purview/sensitivity-labels; MS-OFFCRYPTO "LabelInfo versus Custom Document Properties").
package labels

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
)

// Read kinds.
const (
	KindNone       = "none"
	KindLabels     = "labels"
	KindProtected  = "protected"
	KindUnreadable = "unreadable"
)

// ProviderPurview is the one provider the reader knows (ADR-0363 LABEL_PROVIDERS).
const ProviderPurview = "microsoft_purview"

// Label is one label a file carries.
type Label struct {
	Provider string
	LabelID  string
	// TenantID is the tenant the label belongs to, or "" when the metadata names none.
	TenantID string
}

// Read is what reading a file found.
type Read struct {
	Kind   string
	Labels []Label
}

const (
	maxXMLPart     = 1 << 20
	labelInfoPart  = "docMetadata/LabelInfo.xml"
	customPropPart = "docProps/custom.xml"
	maxPDFPairs    = 256
)

var (
	sigZIP = []byte{0x50, 0x4b, 0x03, 0x04}
	sigCFB = []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}
	sigPDF = []byte("%PDF-")
)

// NormaliseGUID turns "{ABC…}" or "abc…" into a lower-case GUID, or "" when it is not one.
func NormaliseGUID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		s = s[1 : len(s)-1]
	}
	if len(s) != 36 {
		return ""
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return ""
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return ""
			}
		}
	}
	return s
}

func truthy(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "1" || v == "true"
}

// fromPairs: MSIP_Label_<guid>_<Attribute> pairs to labels; a label counts only when its Enabled attribute is true.
func fromPairs(pairs [][2]string) []Label {
	type state struct {
		enabled bool
		tenant  string
	}
	const prefix = "msip_label_"
	order := []string{}
	byID := map[string]*state{}
	for _, kv := range pairs {
		key := strings.TrimSpace(kv[0])
		if len(key) < len(prefix)+38 || strings.ToLower(key[:len(prefix)]) != prefix {
			continue
		}
		id := NormaliseGUID(key[len(prefix) : len(prefix)+36])
		if id == "" || key[len(prefix)+36] != '_' {
			continue
		}
		attr := strings.ToLower(key[len(prefix)+37:])
		cur, ok := byID[id]
		if !ok {
			cur = &state{}
			byID[id] = cur
			order = append(order, id)
		}
		switch attr {
		case "enabled":
			cur.enabled = truthy(kv[1])
		case "siteid":
			cur.tenant = NormaliseGUID(kv[1])
		}
	}
	var out []Label
	for _, id := range order {
		if s := byID[id]; s.enabled {
			out = append(out, Label{Provider: ProviderPurview, LabelID: id, TenantID: s.tenant})
		}
	}
	return out
}

// xmlDecoder reads with no entity expansion beyond XML's five, and a nesting cap.
func walkXML(data []byte, visit func(depth int, se xml.StartElement, text func() string) error) error {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	d.Entity = nil
	depth := 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > 32 {
				return errTooDeep
			}
			if err := visit(depth, t, func() string {
				var b strings.Builder
				for {
					tk, err := d.Token()
					if err != nil {
						return b.String()
					}
					switch x := tk.(type) {
					case xml.CharData:
						if b.Len() < 4096 {
							b.Write(x)
						}
					case xml.EndElement:
						depth--
						return b.String()
					case xml.StartElement:
						// a typed value has no children; skip anything nested
						_ = d.Skip()
					}
				}
			}); err != nil {
				return err
			}
		case xml.EndElement:
			depth--
		case xml.Directive:
			// a DOCTYPE could declare entities: refuse it rather than read around it
			return errDirective
		}
	}
}

type readErr string

func (e readErr) Error() string { return string(e) }

const (
	errTooDeep   = readErr("xml nested too deep")
	errDirective = readErr("xml directive")
)

func attr(se xml.StartElement, name string) string {
	for _, a := range se.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func fromLabelInfo(data []byte) ([]Label, error) {
	var out []Label
	err := walkXML(data, func(_ int, se xml.StartElement, _ func() string) error {
		if se.Name.Local != "label" {
			return nil
		}
		id := NormaliseGUID(attr(se, "id"))
		// removed="1" marks a label taken off the document
		if id == "" || !truthy(attr(se, "enabled")) || truthy(attr(se, "removed")) {
			return nil
		}
		out = append(out, Label{Provider: ProviderPurview, LabelID: id, TenantID: NormaliseGUID(attr(se, "siteId"))})
		return nil
	})
	return out, err
}

func fromCustomProps(data []byte) ([]Label, error) {
	var pairs [][2]string
	name := ""
	inProp := false
	err := walkXML(data, func(_ int, se xml.StartElement, text func() string) error {
		switch {
		case se.Name.Local == "property":
			name, inProp = attr(se, "name"), true
		case inProp && name != "":
			// the value sits in a typed child, e.g. <vt:lpwstr>true</vt:lpwstr>
			pairs = append(pairs, [2]string{name, text()})
			name, inProp = "", false
		}
		return nil
	})
	return fromPairs(pairs), err
}

func readOOXML(b []byte) Read {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return Read{Kind: KindUnreadable}
	}
	parts := map[string][]byte{}
	for _, f := range zr.File {
		if f.Name != labelInfoPart && f.Name != customPropPart {
			continue
		}
		// the declared size bounds the inflate (the zip-bomb bound); the read below re-checks it
		if f.UncompressedSize64 > maxXMLPart || f.CompressedSize64 > maxXMLPart {
			return Read{Kind: KindUnreadable}
		}
		rc, err := f.Open()
		if err != nil {
			return Read{Kind: KindUnreadable}
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxXMLPart+1))
		_ = rc.Close()
		if err != nil || len(data) > maxXMLPart {
			return Read{Kind: KindUnreadable}
		}
		parts[f.Name] = data
	}
	// LabelInfo.xml is authoritative when present: custom.xml may hold a stale copy
	if data, ok := parts[labelInfoPart]; ok {
		ls, err := fromLabelInfo(data)
		if err != nil {
			return Read{Kind: KindUnreadable}
		}
		return result(ls)
	}
	if data, ok := parts[customPropPart]; ok {
		ls, err := fromCustomProps(data)
		if err != nil {
			return Read{Kind: KindUnreadable}
		}
		return result(ls)
	}
	return Read{Kind: KindNone}
}

func result(ls []Label) Read {
	if len(ls) == 0 {
		return Read{Kind: KindNone}
	}
	return Read{Kind: KindLabels, Labels: ls}
}

func isKeyByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// readPDF: a linear literal scan (never a regex over the input).
func readPDF(b []byte) Read {
	lower := bytes.ToLower(b)
	needle := []byte("msip_label_")
	var pairs [][2]string
	at := bytes.Index(lower, needle)
	for at != -1 && len(pairs) < maxPDFPairs {
		end := at
		for end < len(b) && end-at < 96 && isKeyByte(b[end]) {
			end++
		}
		key := string(b[at:end])
		restEnd := end + 160
		if restEnd > len(b) {
			restEnd = len(b)
		}
		rest := b[end:restEnd]
		value := ""
		if open := bytes.IndexAny(rest, "(>"); open != -1 {
			rest = rest[open+1:]
			if cl := bytes.IndexAny(rest, ")<"); cl != -1 {
				value = string(rest[:cl])
			}
		}
		pairs = append(pairs, [2]string{key, value})
		next := bytes.Index(lower[end:], needle)
		if next == -1 {
			break
		}
		at = end + next
	}
	if ls := fromPairs(pairs); len(ls) > 0 {
		return Read{Kind: KindLabels, Labels: ls}
	}
	// PDF 1.5+ object streams are compressed: "no label found" there is not proof of "no label"
	if bytes.Contains(b, []byte("/ObjStm")) {
		return Read{Kind: KindUnreadable}
	}
	return Read{Kind: KindNone}
}

// ReadBytes reads the label a file's bytes carry, sniffing the format from the bytes themselves.
func ReadBytes(b []byte) Read {
	switch {
	case bytes.HasPrefix(b, sigCFB):
		return Read{Kind: KindProtected}
	case bytes.HasPrefix(b, sigZIP):
		return readOOXML(b)
	case bytes.HasPrefix(b, sigPDF):
		return readPDF(b)
	}
	return Read{Kind: KindNone}
}

// Actions a label policy gives a file read by a coding agent. The agent hands a file it reads to a model, and there is
// nothing to redact it to, so the policy has only these two.
const (
	ActionAllow = "allow"
	ActionBlock = "block"
)

// Rule maps one provider label to an action.
type Rule struct {
	Provider string `json:"provider"`
	LabelID  string `json:"labelId"`
	Action   string `json:"action"`
}

// Policy is the label section of the signed enforcement policy (the gateway's LabelPolicy in device form).
type Policy struct {
	TrustedTenantIDs []string `json:"trustedTenantIds"`
	Rules            []Rule   `json:"rules"`
	UnmappedAction   string   `json:"unmappedAction"`
	ProtectedAction  string   `json:"protectedAction"`
	UnreadableAction string   `json:"unreadableAction"`
}

// Strict is the strict default (ADR-0180): every fallback blocks, no label is mapped.
var Strict = Policy{UnmappedAction: ActionBlock, ProtectedAction: ActionBlock, UnreadableAction: ActionBlock}

// Decision is the strictest action over a file's labels, and why (ids only).
type Decision struct {
	Action string
	// Reason is a short, content-free reason: "mapped <id>", "unmapped <id>", "protected" or "unreadable".
	Reason string
}

// Decide is decideLabels: a label is mapped only when its tenant is trusted (or the metadata names no tenant and
// exactly one tenant is trusted) and a rule names it; anything else takes the fallbacks.
func Decide(r Read, p Policy) Decision {
	switch r.Kind {
	case KindNone:
		return Decision{Action: ActionAllow}
	case KindProtected:
		return Decision{Action: orBlock(p.ProtectedAction), Reason: "protected"}
	case KindUnreadable:
		return Decision{Action: orBlock(p.UnreadableAction), Reason: "unreadable"}
	}
	trusted := map[string]bool{}
	for _, t := range p.TrustedTenantIDs {
		if g := NormaliseGUID(t); g != "" {
			trusted[g] = true
		}
	}
	d := Decision{Action: ActionAllow}
	for _, l := range r.Labels {
		ok := trusted[l.TenantID]
		if l.TenantID == "" {
			ok = len(trusted) == 1
		}
		action, reason := orBlock(p.UnmappedAction), "unmapped "+l.LabelID
		if ok {
			for _, rule := range p.Rules {
				if rule.Provider == l.Provider && NormaliseGUID(rule.LabelID) == l.LabelID {
					action, reason = orBlock(rule.Action), "mapped "+l.LabelID
					break
				}
			}
		}
		if action == ActionBlock && d.Action != ActionBlock {
			d = Decision{Action: ActionBlock, Reason: reason}
		} else if d.Reason == "" {
			d.Reason = reason
		}
	}
	return d
}

// orBlock: an action that is not exactly "allow" blocks (fail closed).
func orBlock(a string) string {
	if a == ActionAllow {
		return ActionAllow
	}
	return ActionBlock
}

// Valid reports whether p is a well-formed label section (bounded, GUIDs, known provider and actions).
func Valid(p Policy) bool {
	if len(p.TrustedTenantIDs) > 50 || len(p.Rules) > 500 {
		return false
	}
	for _, a := range []string{p.UnmappedAction, p.ProtectedAction, p.UnreadableAction} {
		if a != ActionAllow && a != ActionBlock {
			return false
		}
	}
	for _, t := range p.TrustedTenantIDs {
		if NormaliseGUID(t) != t {
			return false
		}
	}
	for _, r := range p.Rules {
		if r.Provider != ProviderPurview || NormaliseGUID(r.LabelID) != r.LabelID || (r.Action != ActionAllow && r.Action != ActionBlock) {
			return false
		}
	}
	return true
}

// noContent: a file that does not exist, or that this user may not open, gives the coding agent nothing either (the
// hook runs as the agent's user), so no labelled content can reach a model through the read; the file rules decide it.
func noContent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission)
}

// MaxFileBytes bounds what ReadFile reads: a larger file is unreadable (decided by the unreadable fallback).
const MaxFileBytes = 32 << 20

// ReadFile reads the label of the file at path, a resolved absolute path. A path that does not exist, or is not a
// regular file, carries nothing (there is nothing for the coding agent to send). A file over max, or one that exists
// but cannot be read, is unreadable: fail closed.
func ReadFile(path string, max int64) Read {
	// stat before open: opening a named pipe or a device blocks, and the hook must never hang
	pre, err := os.Stat(path)
	if err != nil {
		if noContent(err) {
			return Read{Kind: KindNone}
		}
		return Read{Kind: KindUnreadable}
	}
	if !pre.Mode().IsRegular() {
		return Read{Kind: KindNone}
	}
	f, err := os.Open(path)
	if err != nil {
		if noContent(err) {
			return Read{Kind: KindNone}
		}
		return Read{Kind: KindUnreadable}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Read{Kind: KindUnreadable}
	}
	if !st.Mode().IsRegular() {
		return Read{Kind: KindNone}
	}
	if st.Size() > max {
		return Read{Kind: KindUnreadable}
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return Read{Kind: KindUnreadable}
	}
	return ReadBytes(b)
}
