package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jw6ventures/baseline/internal/model"
	"github.com/jw6ventures/baseline/internal/store"
)

// fakeEnricher records RunAll calls and fails them with err.
type fakeEnricher struct {
	runs int
	err  error
}

func (f *fakeEnricher) RunAll(_ context.Context, _ store.Actor) error { f.runs++; return f.err }

func TestEnrichmentSettings(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	admin := h.signIn("ann", "lab-admins")
	ops := h.signIn("olga", "ops-nobody")

	// Non-admins are refused.
	if resp, _ := h.do(ops, "GET", "/settings/enrichment", nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin GET: %d", resp.StatusCode)
	}

	// Empty list.
	if _, body := h.list(admin, "/settings/enrichment"); !strings.Contains(body, "No rules yet") {
		t.Fatalf("settings page:\n%s", body)
	}

	// Create through the form.
	form := url.Values{
		"name": {"Tag database containers"}, "description": {"postgres images"},
		"enabled": {"1"}, "position": {"10"},
		"condition": {`{"ci_types": ["container"], "attrs": [{"key": "image", "op": "regex", "value": "postgres:[0-9.]+"}]}`},
		"effects":   {`[{"kind": "tag", "op": "add", "value": "database"}]`},
	}
	resp, _ := h.do(admin, "POST", "/settings/enrichment", form)
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "notice=") {
		t.Fatalf("create: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	rules, err := h.st.ListEnrichmentRules(ctx)
	if err != nil || len(rules) != 1 || rules[0].Name != "Tag database containers" || !rules[0].Enabled || rules[0].Position != 10 {
		t.Fatalf("rules: %+v %v", rules, err)
	}
	id := rules[0].ID

	// The list shows it, with the effect summary and the JSON as text.
	if _, body := h.list(admin, "/settings/enrichment"); !strings.Contains(body, "Tag database containers") ||
		!strings.Contains(body, "tags") || !strings.Contains(body, "ci_types") ||
		!strings.Contains(body, "postgres:[0-9.]+") || strings.Contains(body, "[123 34") {
		t.Fatalf("list after create:\n%s", body)
	}

	// Update through the form.
	form.Set("name", "Tag database images")
	form.Set("position", "5")
	form.Set("enabled", "")
	resp, _ = h.do(admin, "POST", "/settings/enrichment/"+id, form)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("update: %d", resp.StatusCode)
	}
	rule, err := h.st.GetEnrichmentRule(ctx, id)
	if err != nil || rule.Name != "Tag database images" || rule.Position != 5 || rule.Enabled {
		t.Fatalf("after update: %+v %v", rule, err)
	}

	// A duplicate name shows the error: the rule above was renamed, so
	// its old name is free again — create a second rule with the name
	// of the first, then try to save the first under that name.
	if _, err := h.st.SaveEnrichmentRule(ctx, store.System, store.EnrichmentRuleInput{
		Name: "Tag database containers", Enabled: true, Position: 20,
		Condition: json.RawMessage(`{}`), Effects: json.RawMessage(`[]`),
	}); err != nil {
		t.Fatal(err)
	}
	resp, _ = h.do(admin, "POST", "/settings/enrichment/"+id, url.Values{
		"name": {"Tag database containers"}, "enabled": {"1"}, "position": {"7"},
		"condition": {"{}"}, "effects": {"[]"},
	})
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatalf("duplicate name: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Invalid JSON shows the error.
	resp, _ = h.do(admin, "POST", "/settings/enrichment", url.Values{
		"name": {"Bad JSON"}, "enabled": {"1"}, "position": {"1"},
		"condition": {"{not json"}, "effects": {"[]"},
	})
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatalf("invalid JSON: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Edit form pre-fills from the store.
	if _, body := h.list(admin, "/settings/enrichment?edit="+id); !strings.Contains(body, "Tag database images") {
		t.Fatalf("edit form:\n%s", body)
	}

	// Delete removes it and re-evaluates the rules right away.
	fe := &fakeEnricher{}
	h.srv.SetEnricher(fe)
	resp, _ = h.do(admin, "POST", "/settings/enrichment/"+id+"/delete", nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if fe.runs != 1 {
		t.Fatalf("delete did not re-evaluate the rules: %d runs", fe.runs)
	}
	rules, err = h.st.ListEnrichmentRules(ctx)
	if len(rules) != 1 || rules[0].Name != "Tag database containers" {
		t.Fatalf("rules after delete: %+v", rules)
	}
	if err := h.st.DeleteEnrichmentRule(ctx, store.System, rules[0].ID); err != nil {
		t.Fatal(err)
	}
	if rules, err := h.st.ListEnrichmentRules(ctx); err != nil || len(rules) != 0 {
		t.Fatalf("rules after cleanup: %+v %v", rules, err)
	}

	// Apply with no enricher wired redirects with a message, no error page.
	h.srv.SetEnricher(nil)
	resp, _ = h.do(admin, "POST", "/settings/enrichment/apply", nil)
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatalf("apply without enricher: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	// With an enricher, apply runs it.
	h.srv.SetEnricher(&fakeEnricher{})
	resp, _ = h.do(admin, "POST", "/settings/enrichment/apply", nil)
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "notice=") {
		t.Fatalf("apply with enricher: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// TestEnrichmentSaveReruns checks creating and updating a rule re-runs the
// rules, so a run in flight can't leave values from the rule's old version,
// and that a failed re-run still reports the rule saved.
func TestEnrichmentSaveReruns(t *testing.T) {
	h := newHarness(t)
	admin := h.signIn("ann", "lab-admins")
	fe := &fakeEnricher{}
	h.srv.SetEnricher(fe)
	form := url.Values{"name": {"Owner"}, "enabled": {"1"}, "position": {"1"},
		"condition": {"{}"}, "effects": {`[{"kind": "owner", "op": "set", "value": "ops"}]`}}

	resp, _ := h.do(admin, "POST", "/settings/enrichment", form)
	if resp.StatusCode != http.StatusSeeOther || fe.runs != 1 {
		t.Fatalf("create: %d, %d runs", resp.StatusCode, fe.runs)
	}
	rules, err := h.st.ListEnrichmentRules(context.Background())
	if err != nil || len(rules) != 1 {
		t.Fatalf("rules: %+v %v", rules, err)
	}

	fe.err = errors.New("boom")
	form.Set("position", "2")
	resp, _ = h.do(admin, "POST", "/settings/enrichment/"+rules[0].ID, form)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusSeeOther || fe.runs != 2 ||
		loc.Query().Get("notice") != "Saved Owner, but re-evaluating the rules failed: boom" {
		t.Fatalf("update with failing re-run: %d, %d runs, %s", resp.StatusCode, fe.runs, loc)
	}
	if rule, err := h.st.GetEnrichmentRule(context.Background(), rules[0].ID); err != nil || rule.Position != 2 {
		t.Fatalf("update not saved: %+v %v", rule, err)
	}
}

// enrichManualCI makes a manual CI with an owner and an env attribute, and
// applies a rule's derived tag, a conflicting env and owner to it.
func enrichManualCI(t *testing.T, h *harness) (ciID, ruleID string) {
	t.Helper()
	ctx := context.Background()
	ciID, err := h.st.CreateCI(ctx, store.System, store.CIInput{Type: "server", Name: "srv1", Status: "active",
		Owner: "alice", Attrs: map[string]string{"env": "lab"}})
	if err != nil {
		t.Fatal(err)
	}
	ruleID, err = h.st.SaveEnrichmentRule(ctx, store.System, store.EnrichmentRuleInput{
		Name: "tag media", Enabled: true, Position: 1, Condition: json.RawMessage(`{}`),
		Effects: json.RawMessage(`[{"kind": "tag", "op": "add", "value": "media"}, {"kind": "attr", "op": "set", "key": "env", "value": "prod"}, {"kind": "owner", "op": "set", "value": "bob"}]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	err = h.st.ApplyDerived(ctx, store.System, []store.CIDerive{{
		CIID: ciID, Tags: []string{"media"}, Attrs: map[string]any{"env": "prod"}, Owner: "bob",
		Rules: []store.CIDeriveRule{
			{RuleID: ruleID, RuleName: "tag media", Effect: "tags", Value: json.RawMessage(`["media"]`)},
			{RuleID: ruleID, RuleName: "tag media", Effect: "attrs", Value: json.RawMessage(`{"env": "prod"}`)},
			{RuleID: ruleID, RuleName: "tag media", Effect: "owner", Value: json.RawMessage(`"bob"`)},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return ciID, ruleID
}

// TestEnrichmentProvenanceOnCIPage checks the CI page shows what was derived,
// by which rule, apart from the manual values.
func TestEnrichmentProvenanceOnCIPage(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	admin := h.signIn("ann", "lab-admins")
	ciID, ruleID := enrichManualCI(t, h)

	_, body := h.list(admin, "/cis/"+ciID)
	_, panel, ok := strings.Cut(body, "Derived by enrichment")
	if !ok {
		t.Fatalf("CI page without derived panel:\n%s", body)
	}
	panel, _, _ = strings.Cut(panel, "</section>")
	for _, want := range []string{`<span class="tag derived">media</span> <span class="muted small">by tag media</span>`,
		`prod <span class="muted small">by tag media (overridden by manual value)`,
		`bob <span class="muted small">by tag media (overridden by manual value)`} {
		if !strings.Contains(panel, want) {
			t.Fatalf("derived panel lacks %q:\n%s", want, panel)
		}
	}

	// Deleting the rule clears what it derived.
	if err := h.st.DeleteEnrichmentRule(ctx, store.System, ruleID); err != nil {
		t.Fatal(err)
	}
	if _, body := h.list(admin, "/cis/"+ciID); strings.Contains(body, "Derived by enrichment") {
		t.Fatalf("CI page still shows derived values:\n%s", body)
	}
}

// TestEnrichmentDerivedInAPICI checks GET /cis/{id} reports the derived
// values apart from the manual ones, and empty ones for an unenriched CI.
func TestEnrichmentDerivedInAPICI(t *testing.T) {
	h := newHarness(t)
	admin := h.signIn("ann", "lab-admins")
	tok := h.mintToken(admin, "ci", "viewer")
	// The container is ingested before any rule exists, so no run enriches it.
	r := h.addHost("nas")
	h.ingest(r, model.SectionContainers, containersFixture())
	cis, err := h.st.ListCIs(context.Background(), store.CIFilter{HostIDs: []string{r.HostID}, Type: "container", Limit: 10})
	if err != nil || len(cis) != 1 {
		t.Fatalf("container CIs = %+v %v", cis, err)
	}
	ciID, ruleID := enrichManualCI(t, h)

	type derived struct {
		Tags       []string         `json:"tags"`
		Attrs      map[string]any   `json:"attrs"`
		Owner      string           `json:"owner"`
		EnrichedBy []map[string]any `json:"enriched_by"`
	}
	var ci struct {
		Owner   string         `json:"owner"`
		Tags    []string       `json:"tags"`
		Attrs   map[string]any `json:"attrs"`
		Derived *derived       `json:"derived"`
	}
	if resp := h.api(tok, "GET", "/cis/"+ciID, nil, &ci); resp.StatusCode != http.StatusOK || ci.Derived == nil {
		t.Fatalf("GET /cis/{id}: %d %+v", resp.StatusCode, ci)
	}
	if ci.Owner != "alice" || len(ci.Tags) != 0 || ci.Attrs["env"] != "lab" {
		t.Fatalf("manual values = %+v", ci)
	}
	d := ci.Derived
	if strings.Join(d.Tags, ",") != "media" || d.Attrs["env"] != "prod" || d.Owner != "bob" || len(d.EnrichedBy) != 3 {
		t.Fatalf("derived = %+v", d)
	}
	if e := d.EnrichedBy[2]; e["rule_id"] != ruleID || e["rule_name"] != "tag media" || e["effect"] != "owner" || e["value"] != "bob" {
		t.Fatalf("enriched_by = %+v", d.EnrichedBy)
	}

	ci.Derived = nil
	if resp := h.api(tok, "GET", "/cis/"+cis[0].ID, nil, &ci); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /cis/{container}: %d", resp.StatusCode)
	}
	if d := ci.Derived; d == nil || d.Tags == nil || len(d.Tags) != 0 || d.Attrs == nil || len(d.Attrs) != 0 ||
		d.Owner != "" || d.EnrichedBy == nil || len(d.EnrichedBy) != 0 {
		t.Fatalf("unenriched derived = %+v", d)
	}
}
