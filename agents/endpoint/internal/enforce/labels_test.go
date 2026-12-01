package enforce

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dhruvmahendrapatel/regulait/agents/endpoint/internal/labels"
)

const (
	lblTenant = "e44c0000-0000-4000-8000-000000000001"
	lblGen    = "e44c0000-0000-4000-8000-0000000000a1"
	lblHC     = "e44c0000-0000-4000-8000-0000000000a2"
)

func labelledDocx(t *testing.T, id string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.Create("docMetadata/LabelInfo.xml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte(`<?xml version="1.0"?><clbl:labelList xmlns:clbl="http://schemas.microsoft.com/office/2020/mipLabelMetadata"><clbl:label id="{` + id + `}" enabled="1" method="Standard" siteId="{` + lblTenant + `}" removed="0"/></clbl:labelList>`))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// ADR-0363 amendment (E44): a file a coding agent reads is decided by the sensitivity label it carries.
func TestReadDecidedBySensitivityLabel(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	gen := write("general.docx", labelledDocx(t, lblGen))
	hc := write("secret.docx", labelledDocx(t, lblHC))
	plain := write("notes.txt", []byte("hello"))
	enc := write("enc.docx", []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0, 0})

	p := cmdPolicy() // labels.Strict
	read := func(path string) Decision {
		return DecideWith(p, Call{Agent: AgentClaudeCode, Command: &CommandCall{Files: []FileAccess{{Path: path}}, Cwd: dir, Workspace: []string{dir}}}, HookEnv{})
	}
	if d := read(plain); d.Verdict != Allow {
		t.Errorf("an unlabelled file in the workspace: %+v", d)
	}
	for _, path := range []string{gen, hc, enc} {
		d := read(path)
		if d.Verdict != Deny || d.Rule != labelRuleID {
			t.Errorf("strict default, %s: %+v", filepath.Base(path), d)
		}
		if strings.Contains(d.Reason, "hello") {
			t.Errorf("the reason carries content: %q", d.Reason)
		}
	}
	if d := read(filepath.Join(dir, "missing.docx")); d.Verdict != Allow {
		t.Errorf("a missing file has nothing to send: %+v", d)
	}

	// a mapping allows General and blocks Highly Confidential
	p.Labels = labels.Policy{
		TrustedTenantIDs: []string{lblTenant},
		Rules:            []labels.Rule{{Provider: labels.ProviderPurview, LabelID: lblGen, Action: labels.ActionAllow}, {Provider: labels.ProviderPurview, LabelID: lblHC, Action: labels.ActionBlock}},
		UnmappedAction:   labels.ActionBlock, ProtectedAction: labels.ActionBlock, UnreadableAction: labels.ActionBlock,
	}
	if d := read(gen); d.Verdict != Allow {
		t.Errorf("mapped allow: %+v", d)
	}
	if d := read(hc); d.Verdict != Deny || !strings.Contains(d.Reason, "mapped "+lblHC) {
		t.Errorf("mapped block: %+v", d)
	}

	// a shell read the parser sees (an input redirection) is decided the same way; a program's own file arguments are
	// not read actions (ADR-0350), so `cat file` is decided by the command rules alone
	sh := DecideWith(p, Call{Agent: AgentClaudeCode, Command: &CommandCall{Shell: "wc -l < " + hc, Cwd: dir, Workspace: []string{dir}}}, HookEnv{})
	if sh.Verdict != Deny || sh.Rule != labelRuleID {
		t.Errorf("a shell read stepped around the label: %+v", sh)
	}

	// writes are not label-checked (nothing is read out), and a denied read is never opened
	opened := 0
	env := HookEnv{ReadLabel: func(string) labels.Read { opened++; return labels.Read{Kind: labels.KindProtected} }}
	w := DecideWith(p, Call{Agent: AgentClaudeCode, Command: &CommandCall{Files: []FileAccess{{Path: filepath.Join(dir, "out.txt"), Write: true}}, Cwd: dir, Workspace: []string{dir}}}, env)
	if w.Verdict != Allow || opened != 0 {
		t.Errorf("a write was label-checked: %+v (opened %d)", w, opened)
	}
	dotenv := DecideWith(p, Call{Agent: AgentClaudeCode, Command: &CommandCall{Files: []FileAccess{{Path: filepath.Join(dir, ".env")}}, Cwd: dir, Workspace: []string{dir}}}, env)
	if dotenv.Verdict != Deny || dotenv.Rule != "dotenv" || opened != 0 {
		t.Errorf("a read the file rules deny was still opened: %+v (opened %d)", dotenv, opened)
	}

	// audit mode records the would-deny and lets the read go
	p.Mode = ModeAudit
	if d := read(hc); d.Verdict != NoDecision || !d.WouldDeny {
		t.Errorf("audit mode: %+v", d)
	}
}

func TestReadFileBounds(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.pdf")
	if err := os.WriteFile(big, bytes.Repeat([]byte("a"), 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := labels.ReadFile(big, 1024); r.Kind != labels.KindUnreadable {
		t.Errorf("over the bound: %+v", r)
	}
	if r := labels.ReadFile(dir, 1024); r.Kind != labels.KindNone {
		t.Errorf("a directory: %+v", r)
	}
}
