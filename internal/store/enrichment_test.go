package store_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jw6ventures/baseline/internal/store"
)

func TestEnrichmentRuleCRUD(t *testing.T) {
	s := newTestStore(t)

	cond := json.RawMessage(`{"ci_types": ["container"], "attrs": [{"key": "env", "op": "is", "value": "prod"}]}`)
	effs := json.RawMessage(`[{"kind": "tag", "op": "add", "value": "env:prod"}, {"kind": "attr", "op": "set", "key": "managed", "value": "yes"}, {"kind": "owner", "op": "set", "value": "ops"}]`)
	id, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		Name: "prod-tagger", Description: "tag prod things", Enabled: true, Position: 1,
		Condition: cond, Effects: effs})
	if err != nil {
		t.Fatal(err)
	}

	got, err := s.GetEnrichmentRule(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "prod-tagger" || got.Description != "tag prod things" || !got.Enabled || got.Position != 1 {
		t.Fatalf("rule = %+v", got)
	}
	// jsonb normalizes key order; compare parsed values.
	var gotC, gotE, wantC, wantE any
	json.Unmarshal(got.Condition, &gotC)
	json.Unmarshal(got.Effects, &gotE)
	json.Unmarshal(cond, &wantC)
	json.Unmarshal(effs, &wantE)
	if !reflect.DeepEqual(gotC, wantC) || !reflect.DeepEqual(gotE, wantE) {
		t.Fatalf("jsonb round-trip: %s / %s", got.Condition, got.Effects)
	}
	if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
		t.Fatalf("timestamps zero: %+v", got)
	}

	// Update: the ID updates, and updated_at moves.
	before := got.UpdatedAt
	if _, err := s.GetEnrichmentRule(ctx, id); err != nil {
		t.Fatal(err)
	}
	id2, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		ID: id, Name: "prod-tagger", Description: "renamed", Enabled: false, Position: 2,
		Condition: cond, Effects: effs})
	if err != nil || id2 != id {
		t.Fatalf("update = %q %v", id2, err)
	}
	got, err = s.GetEnrichmentRule(ctx, id)
	if err != nil || got.Description != "renamed" || got.Enabled || got.Position != 2 {
		t.Fatalf("after update: %+v %v", got, err)
	}
	if !got.UpdatedAt.After(before) {
		t.Fatalf("updated_at did not move: %v", got.UpdatedAt)
	}

	// Updating a rule that doesn't exist is not found.
	if _, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		ID: "00000000-0000-0000-0000-000000000000", Name: "ghost",
		Condition: json.RawMessage(`{}`), Effects: json.RawMessage(`{}`)}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update of missing rule: %v", err)
	}

	// Renaming onto an existing name is a conflict.
	if _, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		Name: "aaa", Position: 0, Condition: json.RawMessage(`{}`),
		Effects: json.RawMessage(`[{"kind": "tag", "op": "add", "value": "t"}]`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		ID: id, Name: "aaa", Condition: json.RawMessage(`{}`),
		Effects: json.RawMessage(`[{"kind": "tag", "op": "add", "value": "t"}]`)}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("rename onto existing name: %v", err)
	}

	// Condition and effects must be JSON.
	if _, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		Name: "bad-json", Condition: json.RawMessage(`{oops`), Effects: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("invalid condition accepted")
	}
	if _, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		Name: "bad-json", Condition: json.RawMessage(`{}`), Effects: json.RawMessage(`nope`)}); err == nil {
		t.Fatal("invalid effects accepted")
	}

	// List orders by position, then name.
	rules, err := s.ListEnrichmentRules(ctx)
	if err != nil || len(rules) != 2 || rules[0].Name != "aaa" || rules[1].Name != "prod-tagger" {
		t.Fatalf("list = %+v %v", rules, err)
	}

	// Names are unique on create.
	if _, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		Name: "prod-tagger", Condition: json.RawMessage(`{}`),
		Effects: json.RawMessage(`[{"kind": "tag", "op": "add", "value": "t"}]`)}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}

	// Audit recorded create and update.
	entries, err := s.ListAudit(ctx, 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	var sawCreate, sawUpdate bool
	for _, e := range entries {
		if e.Action == "enrichment_rule.create" {
			sawCreate = true
		}
		if e.Action == "enrichment_rule.update" {
			sawUpdate = true
		}
	}
	if !sawCreate || !sawUpdate {
		t.Fatalf("audit missing create/update: %+v", entries)
	}

	// Delete: gone, and not found afterwards.
	if err := s.DeleteEnrichmentRule(ctx, admin, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetEnrichmentRule(ctx, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted rule still there: %v", err)
	}
	// The rule list read earlier is cached; the delete invalidated it.
	if rules, err := s.ListEnrichmentRules(ctx); err != nil || len(rules) != 1 || rules[0].Name != "aaa" {
		t.Fatalf("list after delete = %+v %v", rules, err)
	}
	if err := s.DeleteEnrichmentRule(ctx, admin, id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
}

func TestEnrichmentApplyAndManualProtection(t *testing.T) {
	s := newTestStore(t)

	ciID, err := s.CreateCI(ctx, admin, store.CIInput{
		Type: "nas", Name: "nas1", Status: "active", Owner: "alice",
		Tags: []string{"storage"}, Attrs: map[string]string{"env": "lab"}})
	if err != nil {
		t.Fatal(err)
	}

	ruleID, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		Name: "derive-owner", Position: 0,
		Condition: json.RawMessage(`{"ci_types": ["nas"]}`),
		Effects:   json.RawMessage(`[{"kind": "tag", "op": "add", "value": "auto"}, {"kind": "attr", "op": "set", "key": "managed", "value": "yes"}, {"kind": "owner", "op": "set", "value": "bob"}]`)})
	if err != nil {
		t.Fatal(err)
	}

	// The evaluator emits one provenance entry per surviving value: one tag
	// per entry, one attr key per entry, and the owner.
	tagsJSON, _ := json.Marshal([]string{"auto"})
	attrsJSON, _ := json.Marshal(map[string]any{"managed": "yes"})
	err = s.ApplyDerived(ctx, store.System, []store.CIDerive{{
		CIID: ciID, Tags: []string{"auto"}, Attrs: map[string]any{"managed": "yes"},
		Owner: "bob",
		Rules: []store.CIDeriveRule{
			{RuleID: ruleID, RuleName: "derive-owner", Effect: "tags", Value: tagsJSON},
			{RuleID: ruleID, RuleName: "derive-owner", Effect: "attrs", Value: attrsJSON},
			{RuleID: ruleID, RuleName: "derive-owner", Effect: "owner", Value: json.RawMessage(`"bob"`)},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	// Manual columns untouched.
	ci, err := s.GetCI(ctx, ciID)
	if err != nil {
		t.Fatal(err)
	}
	if ci.Owner != "alice" || !slices.Equal(ci.Tags, []string{"storage"}) || ci.Attrs["env"] != "lab" {
		t.Fatalf("manual values were written: %+v", ci)
	}

	// The derived columns hold the derived values; the manual ones keep
	// theirs (checked above, and again below after the delete).
	var tagsD, ownerD, attrsD, prov string
	if err := s.DB().QueryRow(`SELECT array_to_string(tags_derived, ','), owner_derived, attrs_derived::text, enriched_by::text
		FROM ci WHERE id = $1`, ciID).Scan(&tagsD, &ownerD, &attrsD, &prov); err != nil {
		t.Fatal(err)
	}
	if tagsD != "auto" || ownerD != "bob" || attrsD != `{"managed": "yes"}` {
		t.Fatalf("derived columns: %q %q %s", tagsD, ownerD, attrsD)
	}
	if !strings.Contains(prov, "derive-owner") {
		t.Fatalf("enriched_by = %s", prov)
	}
	var rules []store.CIDeriveRule
	if err := json.Unmarshal([]byte(prov), &rules); err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 {
		t.Fatalf("provenance = %s", prov)
	}
	var effects []string
	for _, r := range rules {
		effects = append(effects, r.Effect)
	}
	if !slices.Contains(effects, "tags") || !slices.Contains(effects, "attrs") || !slices.Contains(effects, "owner") {
		t.Fatalf("effects = %v", effects)
	}

	if d, err := s.CIDerived(ctx, ciID); err != nil || len(d.Rules) != 3 {
		t.Fatalf("CIDerived = %+v %v", d, err)
	}

	// Audit: one enrichment.apply for the CI, recording what was written.
	entries, _ := s.ListAudit(ctx, 0, 20)
	var applies int
	var applyDetails string
	for _, e := range entries {
		if e.Action == "enrichment.apply" && e.ObjectID == ciID {
			applies++
			applyDetails = e.Details
		}
	}
	if applies != 1 {
		t.Fatalf("enrichment.apply events = %d", applies)
	}
	if !strings.Contains(applyDetails, `"owner": "bob"`) || !strings.Contains(applyDetails, `"auto"`) {
		t.Fatalf("apply audit details = %s", applyDetails)
	}

	// Applying the same values again changes nothing: no write, no new
	// audit row.
	var updatedAt string
	s.DB().QueryRow(`SELECT updated_at::text FROM ci WHERE id = $1`, ciID).Scan(&updatedAt)
	if err := s.ApplyDerived(ctx, store.System, []store.CIDerive{{
		CIID: ciID, Tags: []string{"auto"}, Attrs: map[string]any{"managed": "yes"},
		Owner: "bob",
		Rules: []store.CIDeriveRule{
			{RuleID: ruleID, RuleName: "derive-owner", Effect: "tags", Value: tagsJSON},
			{RuleID: ruleID, RuleName: "derive-owner", Effect: "attrs", Value: attrsJSON},
			{RuleID: ruleID, RuleName: "derive-owner", Effect: "owner", Value: json.RawMessage(`"bob"`)},
		},
	}}); err != nil {
		t.Fatal(err)
	}
	var updatedAt2 string
	s.DB().QueryRow(`SELECT updated_at::text FROM ci WHERE id = $1`, ciID).Scan(&updatedAt2)
	if updatedAt != updatedAt2 {
		t.Fatalf("identical apply moved updated_at: %s -> %s", updatedAt, updatedAt2)
	}
	entries, _ = s.ListAudit(ctx, 0, 20)
	applies = 0
	for _, e := range entries {
		if e.Action == "enrichment.apply" && e.ObjectID == ciID {
			applies++
		}
	}
	if applies != 1 {
		t.Fatalf("identical apply audited again: %d events", applies)
	}

	// Deleting the rule drops its derived values and provenance.
	if err := s.DeleteEnrichmentRule(ctx, admin, ruleID); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow(`SELECT array_to_string(tags_derived, ','), owner_derived, attrs_derived::text, enriched_by::text
		FROM ci WHERE id = $1`, ciID).Scan(&tagsD, &ownerD, &attrsD, &prov); err != nil {
		t.Fatal(err)
	}
	if tagsD != "" || ownerD != "" || attrsD != "{}" || prov != "[]" {
		t.Fatalf("provenance left after delete: %q %q %s %s", tagsD, ownerD, attrsD, prov)
	}
	if d, err := s.CIDerived(ctx, ciID); err != nil || !d.Empty() {
		t.Fatalf("CIDerived after delete: %+v %v", d, err)
	}
}

// TestEnrichmentDeleteOneRuleKeepsOthers checks that deleting one rule
// rebuilds the derived columns from what the remaining rules contributed,
// in order.
func TestEnrichmentDeleteOneRuleKeepsOthers(t *testing.T) {
	s := newTestStore(t)

	ciID, err := s.CreateCI(ctx, admin, store.CIInput{Type: "server", Name: "srv1", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	idX, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		Name: "rule-x", Condition: json.RawMessage(`{"ci_types": ["server"]}`),
		Effects: json.RawMessage(`[{"kind": "tag", "op": "add", "value": "xt"}, {"kind": "owner", "op": "set", "value": "ox"}]`)})
	if err != nil {
		t.Fatal(err)
	}
	idY, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		Name: "rule-y", Condition: json.RawMessage(`{"ci_types": ["server"]}`),
		Effects: json.RawMessage(`[{"kind": "tag", "op": "add", "value": "yt"}, {"kind": "attr", "op": "set", "key": "ky", "value": "v"}]`)})
	if err != nil {
		t.Fatal(err)
	}

	// X derives tag xt and owner ox; Y derives tag yt and attr ky.
	if err := s.ApplyDerived(ctx, store.System, []store.CIDerive{{
		CIID: ciID, Tags: []string{"xt", "yt"}, Attrs: map[string]any{"ky": "v"}, Owner: "ox",
		Rules: []store.CIDeriveRule{
			{RuleID: idX, RuleName: "rule-x", Effect: "tags", Value: json.RawMessage(`["xt"]`)},
			{RuleID: idY, RuleName: "rule-y", Effect: "tags", Value: json.RawMessage(`["yt"]`)},
			{RuleID: idX, RuleName: "rule-x", Effect: "owner", Value: json.RawMessage(`"ox"`)},
			{RuleID: idY, RuleName: "rule-y", Effect: "attrs", Value: json.RawMessage(`{"ky":"v"}`)},
		},
	}}); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteEnrichmentRule(ctx, admin, idX); err != nil {
		t.Fatal(err)
	}

	var tagsD, ownerD, attrsD, prov string
	if err := s.DB().QueryRow(`SELECT array_to_string(tags_derived, ','), owner_derived, attrs_derived::text, enriched_by::text
		FROM ci WHERE id = $1`, ciID).Scan(&tagsD, &ownerD, &attrsD, &prov); err != nil {
		t.Fatal(err)
	}
	if tagsD != "yt" {
		t.Fatalf("tags_derived = %q, want only Y's yt", tagsD)
	}
	if ownerD != "" {
		t.Fatalf("owner_derived = %q, X's owner must go", ownerD)
	}
	if attrsD != `{"ky": "v"}` {
		t.Fatalf("attrs_derived = %s, Y's attr must stay", attrsD)
	}
	var remaining []store.CIDeriveRule
	if err := json.Unmarshal([]byte(prov), &remaining); err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 2 {
		t.Fatalf("enriched_by = %s", prov)
	}
	for _, r := range remaining {
		if r.RuleID != idY || r.RuleName != "rule-y" {
			t.Fatalf("X's provenance left: %+v", remaining)
		}
	}
}

// TestEnrichmentApplyThenClear checks a runner can put a CI back to clean
// by applying an empty derivation: the derived columns and provenance are
// rewritten, and the change is audited.
func TestEnrichmentApplyThenClear(t *testing.T) {
	s := newTestStore(t)

	ciID, err := s.CreateCI(ctx, admin, store.CIInput{Type: "server", Name: "srv1", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyDerived(ctx, store.System, []store.CIDerive{{
		CIID: ciID, Tags: []string{"a"}, Attrs: map[string]any{"k": "v"}, Owner: "bob",
		Rules: []store.CIDeriveRule{{RuleID: "r1", RuleName: "r", Effect: "tags", Value: json.RawMessage(`["a"]`)}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyDerived(ctx, store.System, []store.CIDerive{{CIID: ciID}}); err != nil {
		t.Fatal(err)
	}
	var tagsD, ownerD, attrsD, prov string
	if err := s.DB().QueryRow(`SELECT array_to_string(tags_derived, ','), owner_derived, attrs_derived::text, enriched_by::text
		FROM ci WHERE id = $1`, ciID).Scan(&tagsD, &ownerD, &attrsD, &prov); err != nil {
		t.Fatal(err)
	}
	if tagsD != "" || ownerD != "" || attrsD != "{}" || prov != "[]" {
		t.Fatalf("after clear: %q %q %s %s", tagsD, ownerD, attrsD, prov)
	}
}

// TestEnrichmentApplyLocksBeforeAudit checks ApplyDerived takes every CI row
// lock before the audit lock. Another transaction holds the later CI's row,
// as UpdateCI does, and then wants the audit lock: if the apply had audited
// the first CI before waiting on the second row, that is a deadlock.
func TestEnrichmentApplyLocksBeforeAudit(t *testing.T) {
	s := newTestStore(t)
	var ids []string
	for _, name := range []string{"lock1", "lock2"} {
		id, err := s.CreateCI(ctx, admin, store.CIInput{Type: "server", Name: name, Status: "active"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	slices.Sort(ids) // Postgres orders uuids as their lowercase text
	first, last := ids[0], ids[1]

	other, err := s.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Rollback()
	if _, err := other.Exec(`SELECT 1 FROM ci WHERE id = $1 FOR UPDATE`, last); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		done <- s.ApplyDerived(ctx, store.System, []store.CIDerive{
			{CIID: first, Tags: []string{"t"}}, {CIID: last, Tags: []string{"t"}}})
	}()
	// Wait until the apply is blocked on the held row.
	for deadline := time.Now().Add(5 * time.Second); ; {
		var waiting bool
		if err := s.DB().QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted)`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("apply never blocked on the held CI row")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := other.Exec(`SET LOCAL lock_timeout = '3s'`); err != nil {
		t.Fatal(err)
	}
	// auditLockKey in audit.go.
	if _, err := other.Exec(`SELECT pg_advisory_xact_lock($1)`, int64(0x6a636d6462)); err != nil {
		t.Fatalf("audit lock while apply waits on a row: %v", err)
	}
	if err := other.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("apply: %v", err)
	}
	var n int
	if err := s.DB().QueryRow(`SELECT count(*) FROM ci WHERE id::text = ANY($1) AND tags_derived = '{t}'`,
		"{"+strings.Join(ids, ",")+"}").Scan(&n); err != nil || n != 2 {
		t.Fatalf("applied to %d CIs (%v), want 2", n, err)
	}
}

// TestEnrichmentRenameUpdatesProvenance checks renaming a rule updates the
// rule name recorded on every CI it derived.
func TestEnrichmentRenameUpdatesProvenance(t *testing.T) {
	s := newTestStore(t)

	ciID, err := s.CreateCI(ctx, admin, store.CIInput{Type: "server", Name: "srv1", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		Name: "old-name", Condition: json.RawMessage(`{}`),
		Effects: json.RawMessage(`[{"kind": "tag", "op": "add", "value": "t"}]`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyDerived(ctx, store.System, []store.CIDerive{{
		CIID: ciID, Tags: []string{"t"},
		Rules: []store.CIDeriveRule{{RuleID: id, RuleName: "old-name", Effect: "tags", Value: json.RawMessage(`["t"]`)}},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveEnrichmentRule(ctx, admin, store.EnrichmentRuleInput{
		ID: id, Name: "new-name", Condition: json.RawMessage(`{}`),
		Effects: json.RawMessage(`[{"kind": "tag", "op": "add", "value": "t"}]`)}); err != nil {
		t.Fatal(err)
	}
	d, err := s.CIDerived(ctx, ciID)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Rules) != 1 || d.Rules[0].RuleName != "new-name" {
		t.Fatalf("provenance after rename = %+v", d.Rules)
	}
}
