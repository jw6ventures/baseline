package enrichment

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/jw6ventures/baseline/internal/store"
)

// ci is a CIInput for tests.
func ci(typ, name, source string, tags []string, attrs map[string]any) CIInput {
	return CIInput{ID: "ci1", Type: typ, Name: name, Source: source, Tags: tags, Attrs: attrs}
}

// rule builds an enabled store.EnrichmentRule from a condition and effects.
func rule(id, name string, cond, effects any) store.EnrichmentRule {
	c, _ := json.Marshal(cond)
	e, _ := json.Marshal(effects)
	return store.EnrichmentRule{ID: id, Name: name, Enabled: true, Condition: c, Effects: e}
}

func TestMatchConjuncts(t *testing.T) {
	c := ci("container", "web-1", "agent", []string{"http", "prod"}, map[string]any{"image": "nginx:1.25"})

	cases := []struct {
		name string
		cond Condition
		want bool
	}{
		{"empty matches anything", Condition{}, true},
		{"ci_type not in list", Condition{CITypes: []string{"vm"}}, false},
		{"source matches", Condition{Source: "agent"}, true},
		{"source differs", Condition{Source: "manual"}, false},
		{"name regex matches", Condition{NameRegex: `^web-`}, true},
		{"name regex misses", Condition{NameRegex: `^api-`}, false},
		{"name regex bad pattern", Condition{NameRegex: `[`}, false},
		{"tags_any one present", Condition{TagsAny: []string{"http", "https"}}, true},
		{"tags_any none present", Condition{TagsAny: []string{"https", "db"}}, false},
		{"tags_all all present", Condition{TagsAll: []string{"http", "prod"}}, true},
		{"tags_all one missing", Condition{TagsAll: []string{"http", "db"}}, false},
		{"attr is", Condition{Attrs: []AttrCond{{Key: "image", Op: "is", Value: "nginx:1.25"}}}, true},
		{"attr is miss", Condition{Attrs: []AttrCond{{Key: "image", Op: "is", Value: "apache"}}}, false},
		{"attr is_not", Condition{Attrs: []AttrCond{{Key: "image", Op: "is_not", Value: "apache"}}}, true},
		{"attr is_not same", Condition{Attrs: []AttrCond{{Key: "image", Op: "is_not", Value: "nginx:1.25"}}}, false},
		{"attr contains", Condition{Attrs: []AttrCond{{Key: "image", Op: "contains", Value: "nginx"}}}, true},
		{"attr contains miss", Condition{Attrs: []AttrCond{{Key: "image", Op: "contains", Value: "apache"}}}, false},
		{"attr regex", Condition{Attrs: []AttrCond{{Key: "image", Op: "regex", Value: `nginx:[0-9.]+`}}}, true},
		{"attr regex miss", Condition{Attrs: []AttrCond{{Key: "image", Op: "regex", Value: `apache:[0-9.]+`}}}, false},
		{"attr regex bad pattern", Condition{Attrs: []AttrCond{{Key: "image", Op: "regex", Value: `[`}}}, false},
		{"attr unknown op", Condition{Attrs: []AttrCond{{Key: "image", Op: "bogus", Value: "x"}}}, false},
		{"all conjuncts hold", Condition{
			CITypes: []string{"container"}, Source: "agent", NameRegex: `^web`,
			TagsAny: []string{"http"}, TagsAll: []string{"prod"},
			Attrs: []AttrCond{{Key: "image", Op: "contains", Value: "nginx"}},
		}, true},
		{"one conjunct fails", Condition{
			CITypes: []string{"container"}, Source: "agent", NameRegex: `^api`,
			TagsAny: []string{"http"}, TagsAll: []string{"prod"},
			Attrs: []AttrCond{{Key: "image", Op: "contains", Value: "nginx"}},
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Match(c, tc.cond); got != tc.want {
				t.Fatalf("Match = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMatchNumericAttrsStringified(t *testing.T) {
	c := ci("service_endpoint", "https", "manual", nil, map[string]any{"port": 80, "enabled": true})
	if !Match(c, Condition{Attrs: []AttrCond{{Key: "port", Op: "is", Value: "80"}}}) {
		t.Error("numeric attr 80 should match is \"80\"")
	}
	if !Match(c, Condition{Attrs: []AttrCond{{Key: "port", Op: "regex", Value: `^80$`}}}) {
		t.Error("numeric attr 80 should match regex ^80$")
	}
	if !Match(c, Condition{Attrs: []AttrCond{{Key: "enabled", Op: "is", Value: "true"}}}) {
		t.Error("bool attr true should match is \"true\"")
	}
	if !Match(c, Condition{Attrs: []AttrCond{{Key: "missing", Op: "is_not", Value: "x"}}}) {
		t.Error("a missing attr should match is_not")
	}
}

func TestEvaluateAccumulationAndProvenance(t *testing.T) {
	rules := []store.EnrichmentRule{
		rule("r1", "base", nil, []Effect{
			{Kind: "tag", Op: "add", Value: "managed"},
			{Kind: "attr", Op: "set", Key: "tier", Value: "gold"},
			{Kind: "owner", Op: "set", Value: "alice"},
		}),
		rule("r2", "more", Condition{TagsAny: []string{"managed"}}, []Effect{
			{Kind: "tag", Op: "add", Value: "managed"}, // dedup: already there
			{Kind: "tag", Op: "add", Value: "eu"},
			{Kind: "attr", Op: "set", Key: "tier", Value: "silver"}, // later wins
			{Kind: "owner", Op: "set", Value: "bob"},                // last-write-wins
		}),
	}
	d, errs := Evaluate(ci("container", "web", "agent", []string{"http"}, nil), rules)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if !slices.Equal(d.Tags, []string{"managed", "eu"}) {
		t.Errorf("tags = %v, want [managed eu]", d.Tags)
	}
	if d.Attrs["tier"] != "silver" {
		t.Errorf("tier = %v, want silver (later rule wins)", d.Attrs["tier"])
	}
	if d.Owner != "bob" {
		t.Errorf("owner = %q, want bob (last-write-wins)", d.Owner)
	}
	// Provenance credits each surviving value to exactly one rule: the
	// first adder of a tag, the last setter of an attr key, the last
	// setter of the owner. r2 overwrote tier and the owner, so those are
	// credited to r2 only; "managed" survives from r1 (r2's re-add is a
	// no-op), "eu" is new from r2.
	var prov []string
	for _, p := range d.Rules {
		prov = append(prov, p.RuleID+":"+p.Effect)
	}
	want := []string{"r1:tags", "r2:tags", "r2:attrs", "r2:owner"}
	if !slices.Equal(prov, want) {
		t.Errorf("provenance = %v, want %v", prov, want)
	}
}

func TestEvaluateTagRemove(t *testing.T) {
	// A rule removes a derived tag; manual tags are never touched by the
	// evaluator's derive (the store keeps them apart), so the derive holds
	// only what rules derived.
	rules := []store.EnrichmentRule{
		rule("r1", "add", nil, []Effect{{Kind: "tag", Op: "add", Value: "legacy"}}),
		rule("r2", "drop", nil, []Effect{{Kind: "tag", Op: "remove", Value: "legacy"}}),
	}
	d, errs := Evaluate(ci("container", "web", "agent", []string{"http"}, nil), rules)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if slices.Contains(d.Tags, "legacy") {
		t.Errorf("tags = %v, want no legacy (derived tag removed)", d.Tags)
	}
}

func TestEvaluateAttrClear(t *testing.T) {
	// A rule clears an attribute an earlier rule derived.
	rules := []store.EnrichmentRule{
		rule("r1", "set", nil, []Effect{{Kind: "attr", Op: "set", Key: "tier", Value: "gold"}}),
		rule("r2", "clear", nil, []Effect{{Kind: "attr", Op: "clear", Key: "tier"}}),
	}
	d, errs := Evaluate(ci("container", "web", "agent", nil, map[string]any{"image": "nginx"}), rules)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if _, has := d.Attrs["tier"]; has {
		t.Errorf("tier should be cleared, attrs = %v", d.Attrs)
	}
	if d.Attrs == nil {
		t.Errorf("attrs should be an empty map, not nil")
	}
}

// TestEvaluateSetClearSetSingleProvenance is the finding-1 regression: a
// clear removes the key from the derive, so a later set must not append
// the key to the emit order a second time. Without the guard, set→clear→set
// emits two attrs provenance entries for one key.
func TestEvaluateSetClearSetSingleProvenance(t *testing.T) {
	rules := []store.EnrichmentRule{
		rule("A", "first", nil, []Effect{{Kind: "attr", Op: "set", Key: "k", Value: "1"}}),
		rule("B", "clear", nil, []Effect{{Kind: "attr", Op: "clear", Key: "k"}}),
		rule("C", "third", nil, []Effect{{Kind: "attr", Op: "set", Key: "k", Value: "3"}}),
	}
	d, errs := Evaluate(ci("container", "web", "agent", nil, nil), rules)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if d.Attrs["k"] != "3" {
		t.Errorf("attrs = %v, want k=3 (last set wins)", d.Attrs)
	}
	var entries int
	for _, p := range d.Rules {
		if p.Effect == "attrs" {
			entries++
			if p.RuleID != "C" {
				t.Errorf("attrs provenance credited to %q, want C (last setter)", p.RuleID)
			}
		}
	}
	if entries != 1 {
		t.Errorf("attrs provenance emitted %d entries, want exactly 1: %+v", entries, d.Rules)
	}
}

func TestEvaluateOwnerClear(t *testing.T) {
	rules := []store.EnrichmentRule{
		rule("r1", "setowner", nil, []Effect{{Kind: "owner", Op: "set", Value: "alice"}}),
		rule("r2", "clearowner", nil, []Effect{{Kind: "owner", Op: "clear"}}),
	}
	d, errs := Evaluate(ci("container", "web", "agent", nil, nil), rules)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if d.Owner != "" {
		t.Errorf("owner = %q, want empty after clear", d.Owner)
	}
}

func TestEvaluateInvalidJSONSkipped(t *testing.T) {
	rules := []store.EnrichmentRule{
		{ID: "bad", Name: "bad-json", Enabled: true, Condition: json.RawMessage(`{oops`), Effects: json.RawMessage(`[]`)},
		rule("good", "good", nil, []Effect{{Kind: "tag", Op: "add", Value: "ok"}}),
	}
	d, errs := Evaluate(ci("container", "web", "agent", nil, nil), rules)
	if len(errs) != 1 {
		t.Fatalf("expected 1 error from the bad rule, got %d: %v", len(errs), errs)
	}
	if !slices.Contains(d.Tags, "ok") {
		t.Errorf("good rule should still apply, tags = %v", d.Tags)
	}
}

func TestEvaluateNoRulesNoDerive(t *testing.T) {
	d, errs := Evaluate(ci("container", "web", "agent", nil, nil), nil)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(d.Tags) != 0 || len(d.Attrs) != 0 || d.Owner != "" || len(d.Rules) != 0 {
		t.Errorf("no rules should derive nothing, got %+v", d)
	}
}

func TestEvaluateNoMatchNoDerive(t *testing.T) {
	rules := []store.EnrichmentRule{
		rule("r1", "never", Condition{CITypes: []string{"vm"}}, []Effect{{Kind: "tag", Op: "add", Value: "x"}}),
	}
	d, errs := Evaluate(ci("container", "web", "agent", nil, nil), rules)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(d.Tags) != 0 || len(d.Rules) != 0 {
		t.Errorf("a CI no rule matched should derive nothing, got %+v", d)
	}
}

func TestStringify(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{nil, ""},
		{"x", "x"},
		{true, "true"},
		{false, "false"},
		{float64(80), "80"},
		{float64(1.5), "1.5"},
		{int(7), "7"},
		{int64(9), "9"},
	}
	for _, tc := range cases {
		if got := stringify(tc.in); got != tc.want {
			t.Errorf("stringify(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestEvaluateDisabledRuleSkipped(t *testing.T) {
	r := rule("r1", "disabled", nil, []Effect{{Kind: "tag", Op: "add", Value: "never"}})
	r.Enabled = false
	d, errs := Evaluate(ci("container", "web", "agent", nil, nil), []store.EnrichmentRule{r})
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(d.Tags) != 0 || len(d.Rules) != 0 {
		t.Errorf("a disabled rule should derive nothing, got %+v", d)
	}
}

// TestEvaluateCrediting checks the crediting scheme: rule A adds tag db and
// sets owner alice; rule B removes db, sets owner bob and attr k=v; rule C
// adds db again. The final derive keeps db (C re-added it) and owner bob;
// provenance credits db to C (the rule that made it survive after B
// removed it), k to B, the owner to B (last setter), and nothing for A's
// owner or B's removal.
func TestEvaluateCrediting(t *testing.T) {
	rules := []store.EnrichmentRule{
		rule("A", "first", nil, []Effect{
			{Kind: "tag", Op: "add", Value: "db"},
			{Kind: "owner", Op: "set", Value: "alice"},
		}),
		rule("B", "second", nil, []Effect{
			{Kind: "tag", Op: "remove", Value: "db"},
			{Kind: "owner", Op: "set", Value: "bob"},
			{Kind: "attr", Op: "set", Key: "k", Value: "v"},
		}),
		rule("C", "third", nil, []Effect{
			{Kind: "tag", Op: "add", Value: "db"},
		}),
	}
	d, errs := Evaluate(ci("container", "web", "agent", nil, nil), rules)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if !slices.Equal(d.Tags, []string{"db"}) {
		t.Errorf("tags = %v, want [db]", d.Tags)
	}
	if d.Owner != "bob" {
		t.Errorf("owner = %q, want bob (last setter)", d.Owner)
	}
	if d.Attrs["k"] != "v" {
		t.Errorf("attrs = %v, want k=v", d.Attrs)
	}
	// One entry per surviving value, credited to exactly one rule.
	cred := map[string]string{} // effect -> rule that owns it
	for _, p := range d.Rules {
		if _, dup := cred[p.Effect]; dup {
			t.Errorf("effect %q credited twice: %+v", p.Effect, d.Rules)
		}
		cred[p.Effect] = p.RuleID
	}
	if cred["tags"] != "C" {
		t.Errorf("tag db credited to %q, want C (the rule that made it survive)", cred["tags"])
	}
	if cred["attrs"] != "B" {
		t.Errorf("attr k credited to %q, want B", cred["attrs"])
	}
	if cred["owner"] != "B" {
		t.Errorf("owner credited to %q, want B (last setter)", cred["owner"])
	}
	if len(d.Rules) != 3 {
		t.Errorf("provenance = %+v, want exactly 3 entries", d.Rules)
	}
}

// TestEvaluateManualAttrWinsInView checks that a rule matches on the manual
// attribute value, not a derived one, while the derived value still stands.
func TestEvaluateManualAttrWinsInView(t *testing.T) {
	rules := []store.EnrichmentRule{
		rule("r1", "derive", nil, []Effect{{Kind: "attr", Op: "set", Key: "env", Value: "prod"}}),
		rule("r2", "match-manual", Condition{Attrs: []AttrCond{{Key: "env", Op: "is", Value: "dev"}}},
			[]Effect{{Kind: "tag", Op: "add", Value: "matched"}}),
	}
	c := ci("container", "web", "agent", nil, map[string]any{"env": "dev"})
	d, errs := Evaluate(c, rules)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if !slices.Contains(d.Tags, "matched") {
		t.Errorf("rule 2 should match on the manual env=dev, tags = %v", d.Tags)
	}
	if d.Attrs["env"] != "prod" {
		t.Errorf("derived env = %v, want prod (the derived value stands)", d.Attrs["env"])
	}
}

// TestEvaluateDeleteRebuildRoundTrip is a pure property test: rebuilding the
// derive from the surviving rules' provenance — the way
// store.DeleteEnrichmentRule does it — must equal Evaluate run without the
// deleted rule.
func TestEvaluateDeleteRebuildRoundTrip(t *testing.T) {
	// Rules that contribute distinct values, so the store's rebuild can
	// recover them. (Overwritten attrs/owners can't be recovered from
	// provenance alone — that's a known limitation of the design.)
	rules := []store.EnrichmentRule{
		rule("A", "first", nil, []Effect{
			{Kind: "tag", Op: "add", Value: "db"},
			{Kind: "attr", Op: "set", Key: "env", Value: "prod"},
			{Kind: "owner", Op: "set", Value: "alice"},
		}),
		rule("B", "second", nil, []Effect{
			{Kind: "tag", Op: "add", Value: "eu"},
			{Kind: "attr", Op: "set", Key: "tier", Value: "gold"},
		}),
		rule("C", "third", nil, []Effect{
			{Kind: "tag", Op: "add", Value: "web"},
		}),
	}
	c := ci("container", "web", "agent", []string{"http"}, nil)

	for _, del := range rules {
		var kept []store.EnrichmentRule
		for _, r := range rules {
			if r.ID != del.ID {
				kept = append(kept, r)
			}
		}
		want, _ := Evaluate(c, kept)

		full, _ := Evaluate(c, rules)
		// Drop the deleted rule's provenance entries, then rebuild from
		// what remains — exactly what store.DeleteEnrichmentRule does.
		var surviving []store.CIDeriveRule
		for _, p := range full.Rules {
			if p.RuleID != del.ID {
				surviving = append(surviving, p)
			}
		}
		got := rebuildFromProvenance(surviving)
		if !slices.Equal(got.Tags, want.Tags) {
			t.Errorf("delete %s: rebuilt tags %v, want %v", del.ID, got.Tags, want.Tags)
		}
		if !mapsEqual(got.Attrs, want.Attrs) {
			t.Errorf("delete %s: rebuilt attrs %v, want %v", del.ID, got.Attrs, want.Attrs)
		}
		if got.Owner != want.Owner {
			t.Errorf("delete %s: rebuilt owner %q, want %q", del.ID, got.Owner, want.Owner)
		}
	}
}

// rebuildFromProvenance simulates store.DeleteEnrichmentRule's rebuild:
// concatenate the surviving tag arrays in order, merge the attr objects in
// order, take the first owner entry.
func rebuildFromProvenance(prov []store.CIDeriveRule) store.CIDerive {
	out := store.CIDerive{Attrs: map[string]any{}}
	for _, p := range prov {
		switch p.Effect {
		case "tags":
			var tags []string
			json.Unmarshal(p.Value, &tags)
			for _, t := range tags {
				if !slices.Contains(out.Tags, t) {
					out.Tags = append(out.Tags, t)
				}
			}
		case "attrs":
			var attrs map[string]any
			json.Unmarshal(p.Value, &attrs)
			for k, v := range attrs {
				out.Attrs[k] = v
			}
		case "owner":
			if out.Owner == "" {
				var owner string
				json.Unmarshal(p.Value, &owner)
				out.Owner = owner
			}
		}
	}
	return out
}

func mapsEqual(a, b map[string]any) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}
