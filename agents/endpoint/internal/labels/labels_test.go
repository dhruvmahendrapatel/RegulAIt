package labels

import (
	"archive/zip"
	"bytes"
	"testing"
)

const (
	tenant  = "e44c0000-0000-4000-8000-000000000001"
	foreign = "e44c0000-0000-4000-8000-0000000000ff"
	gen     = "e44c0000-0000-4000-8000-0000000000a1"
	hc      = "e44c0000-0000-4000-8000-0000000000a2"
)

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, body := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func labelInfo(id, site string, enabled, removed string) string {
	return `<?xml version="1.0"?><clbl:labelList xmlns:clbl="http://schemas.microsoft.com/office/2020/mipLabelMetadata"><clbl:label id="{` + id + `}" enabled="` + enabled + `" method="Standard" siteId="{` + site + `}" removed="` + removed + `"/></clbl:labelList>`
}

func docx(t *testing.T, id, site string) []byte {
	return zipOf(t, map[string]string{"[Content_Types].xml": "<Types/>", "docMetadata/LabelInfo.xml": labelInfo(id, site, "1", "0")})
}

var mapped = Policy{
	TrustedTenantIDs: []string{tenant},
	Rules:            []Rule{{Provider: ProviderPurview, LabelID: gen, Action: ActionAllow}, {Provider: ProviderPurview, LabelID: hc, Action: ActionBlock}},
	UnmappedAction:   ActionBlock, ProtectedAction: ActionBlock, UnreadableAction: ActionBlock,
}

func TestReadsLabelInfo(t *testing.T) {
	r := ReadBytes(docx(t, gen, tenant))
	if r.Kind != KindLabels || len(r.Labels) != 1 || r.Labels[0] != (Label{Provider: ProviderPurview, LabelID: gen, TenantID: tenant}) {
		t.Fatalf("got %+v", r)
	}
	// disabled or removed labels do not count
	for _, x := range [][2]string{{"0", "0"}, {"1", "1"}} {
		b := zipOf(t, map[string]string{"docMetadata/LabelInfo.xml": labelInfo(gen, tenant, x[0], x[1])})
		if r := ReadBytes(b); r.Kind != KindNone {
			t.Fatalf("enabled=%s removed=%s: got %+v", x[0], x[1], r)
		}
	}
}

func TestReadsCustomPropsAndPrefersLabelInfo(t *testing.T) {
	custom := `<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">` +
		`<property fmtid="{x}" pid="2" name="MSIP_Label_` + hc + `_Enabled"><vt:lpwstr>true</vt:lpwstr></property>` +
		`<property fmtid="{x}" pid="3" name="MSIP_Label_` + hc + `_SiteId"><vt:lpwstr>` + tenant + `</vt:lpwstr></property></Properties>`
	r := ReadBytes(zipOf(t, map[string]string{"docProps/custom.xml": custom}))
	if r.Kind != KindLabels || r.Labels[0].LabelID != hc || r.Labels[0].TenantID != tenant {
		t.Fatalf("got %+v", r)
	}
	both := zipOf(t, map[string]string{"docProps/custom.xml": custom, "docMetadata/LabelInfo.xml": labelInfo(gen, tenant, "1", "0")})
	if r := ReadBytes(both); r.Labels[0].LabelID != gen {
		t.Fatalf("LabelInfo.xml is authoritative: got %+v", r)
	}
}

func TestProtectedUnreadableAndNone(t *testing.T) {
	if r := ReadBytes([]byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0, 0}); r.Kind != KindProtected {
		t.Fatalf("OLE: %+v", r)
	}
	if r := ReadBytes([]byte{0x50, 0x4b, 0x03, 0x04, 1, 2, 3}); r.Kind != KindUnreadable {
		t.Fatalf("corrupt zip: %+v", r)
	}
	big := zipOf(t, map[string]string{"docMetadata/LabelInfo.xml": string(bytes.Repeat([]byte("a"), maxXMLPart+1))})
	if r := ReadBytes(big); r.Kind != KindUnreadable {
		t.Fatalf("oversized part: %+v", r)
	}
	doctype := zipOf(t, map[string]string{"docMetadata/LabelInfo.xml": `<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "x">]><labelList/>`})
	if r := ReadBytes(doctype); r.Kind != KindUnreadable {
		t.Fatalf("doctype: %+v", r)
	}
	if r := ReadBytes([]byte("plain text")); r.Kind != KindNone {
		t.Fatalf("text: %+v", r)
	}
	if r := ReadBytes(zipOf(t, map[string]string{"word/document.xml": "<w/>"})); r.Kind != KindNone {
		t.Fatalf("unlabelled docx: %+v", r)
	}
}

func TestPDF(t *testing.T) {
	pdf := "%PDF-1.4\n1 0 obj << /MSIP_Label_" + hc + "_Enabled (true) /MSIP_Label_" + hc + "_SiteId (" + tenant + ") >> endobj\n%%EOF"
	if r := ReadBytes([]byte(pdf)); r.Kind != KindLabels || r.Labels[0].LabelID != hc {
		t.Fatalf("got %+v", r)
	}
	if r := ReadBytes([]byte("%PDF-1.4\n%nothing\n%%EOF")); r.Kind != KindNone {
		t.Fatalf("plain pdf: %+v", r)
	}
	if r := ReadBytes([]byte("%PDF-1.7\n1 0 obj << /Type /ObjStm >> endobj")); r.Kind != KindUnreadable {
		t.Fatalf("object streams: %+v", r)
	}
}

func TestDecide(t *testing.T) {
	cases := []struct {
		name string
		r    Read
		p    Policy
		want string
	}{
		{"unlabelled allows", Read{Kind: KindNone}, Strict, ActionAllow},
		{"strict: unmapped blocks", ReadBytes(docx(t, gen, tenant)), Strict, ActionBlock},
		{"strict: protected blocks", Read{Kind: KindProtected}, Strict, ActionBlock},
		{"strict: unreadable blocks", Read{Kind: KindUnreadable}, Strict, ActionBlock},
		{"mapped allow", ReadBytes(docx(t, gen, tenant)), mapped, ActionAllow},
		{"mapped block", ReadBytes(docx(t, hc, tenant)), mapped, ActionBlock},
		{"untrusted tenant is unmapped", ReadBytes(docx(t, gen, foreign)), mapped, ActionBlock},
		{"an unknown action blocks", ReadBytes(docx(t, gen, tenant)), Policy{TrustedTenantIDs: []string{tenant}, Rules: []Rule{{Provider: ProviderPurview, LabelID: gen, Action: "redact"}}}, ActionBlock},
		{"relaxed fallback", Read{Kind: KindUnreadable}, Policy{UnmappedAction: ActionBlock, ProtectedAction: ActionBlock, UnreadableAction: ActionAllow}, ActionAllow},
		{"no tenant, one trusted", Read{Kind: KindLabels, Labels: []Label{{Provider: ProviderPurview, LabelID: gen}}}, mapped, ActionAllow},
	}
	for _, c := range cases {
		if got := Decide(c.r, c.p).Action; got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	if d := Decide(ReadBytes(docx(t, hc, tenant)), mapped); d.Reason != "mapped "+hc {
		t.Errorf("reason: %q", d.Reason)
	}
}

func TestValid(t *testing.T) {
	if !Valid(Strict) || !Valid(mapped) {
		t.Fatal("valid policies refused")
	}
	bad := []Policy{
		{UnmappedAction: "redact", ProtectedAction: ActionBlock, UnreadableAction: ActionBlock},
		{UnmappedAction: ActionBlock, ProtectedAction: ActionBlock, UnreadableAction: ActionBlock, TrustedTenantIDs: []string{"{" + tenant + "}"}},
		{UnmappedAction: ActionBlock, ProtectedAction: ActionBlock, UnreadableAction: ActionBlock, Rules: []Rule{{Provider: "other", LabelID: gen, Action: ActionAllow}}},
		{},
	}
	for i, p := range bad {
		if Valid(p) {
			t.Errorf("bad %d accepted", i)
		}
	}
}
