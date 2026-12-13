package enrichment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/jw6ventures/baseline/internal/store"
)

// fakeStore is a Runner.Store backed by in-memory slices.
type fakeStore struct {
	rules   []store.EnrichmentRule
	hosts   []store.Host
	cis     []store.CI
	facts   map[string]map[string]string // ContainerFacts by CI id
	apply   []store.CIDerive             // what ApplyDerived received
	err     error                        // returned by every method when set
	applied bool
	// wantAllStatus is set by tests that call RunAll or RunHost: both must
	// list CIs with Status "all" (every status, not just the default
	// active+planned set), so missing and retired CIs are in scope and their
	// stale derived values get cleared.
	wantAllStatus bool
}

func (f *fakeStore) ListEnrichmentRules(ctx context.Context) ([]store.EnrichmentRule, error) {
	return f.rules, f.err
}

func (f *fakeStore) ListHosts(ctx context.Context) ([]store.Host, error) {
	return f.hosts, f.err
}

// ListCIs mimics store.ListCIs's real filter semantics: HostIDs gates
// discovered CIs (only those living on one of the given hosts are returned),
// while agentless CIs — manual and unifi sourced — are always visible.
func (f *fakeStore) ListCIs(ctx context.Context, filt store.CIFilter) ([]store.CI, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.wantAllStatus && filt.Status != "all" {
		return nil, fmt.Errorf("must list CIs with Status \"all\", got %q", filt.Status)
	}
	var out []store.CI
	for _, ci := range f.cis {
		if ci.Source == "manual" || ci.Source == "unifi" {
			out = append(out, ci)
			continue
		}
		for _, hid := range filt.HostIDs {
			if ci.HostID == hid {
				out = append(out, ci)
				break
			}
		}
	}
	return out, nil
}

func (f *fakeStore) ContainerFacts(ctx context.Context, ciIDs []string) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	for _, id := range ciIDs {
		if m, ok := f.facts[id]; ok {
			out[id] = m
		}
	}
	return out, f.err
}

func (f *fakeStore) ApplyDerived(ctx context.Context, actor store.Actor, derives []store.CIDerive) error {
	f.applied = true
	f.apply = append(f.apply, derives...)
	return f.err
}

// ruleJSON builds the JSON a rule carries for a condition and effects.
func ruleJSON(t *testing.T, cond, effects any) (json.RawMessage, json.RawMessage) {
	t.Helper()
	c, err := json.Marshal(cond)
	if err != nil {
		t.Fatal(err)
	}
	e, err := json.Marshal(effects)
	if err != nil {
		t.Fatal(err)
	}
	return c, e
}

// taggingRule is a rule that tags every CI with "managed".
func taggingRule(t *testing.T) store.EnrichmentRule {
	cond, effects := ruleJSON(t, nil, []Effect{{Kind: "tag", Op: "add", Value: "managed"}})
	return store.EnrichmentRule{ID: "r1", Name: "tag-all", Enabled: true, Position: 1, Condition: cond, Effects: effects}
}

func TestRunnerRunConvertsAndApplies(t *testing.T) {
	fs := &fakeStore{rules: []store.EnrichmentRule{taggingRule(t)}, cis: []store.CI{
		{ID: "ci1", Type: "container", Name: "web", Tags: []string{"x"}},
	}}
	r := &Runner{Store: fs}
	if err := r.Run(context.Background(), store.System, fs.cis); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !fs.applied {
		t.Fatal("ApplyDerived was not called")
	}
	if len(fs.apply) != 1 {
		t.Fatalf("got %d derives, want 1", len(fs.apply))
	}
	if fs.apply[0].CIID != "ci1" {
		t.Errorf("derive CIID = %q, want ci1", fs.apply[0].CIID)
	}
}

func TestRunnerRunEmptyDerivesForUnmatched(t *testing.T) {
	// A rule that matches nothing: every CI still yields a derive, and it must
	// be empty — no tags, attrs, owner or provenance — so stale values clear.
	cond, effects := ruleJSON(t, map[string]any{"ci_types": []string{"nonexistent"}},
		[]Effect{{Kind: "tag", Op: "add", Value: "never"}})
	fs := &fakeStore{
		rules: []store.EnrichmentRule{{ID: "r1", Name: "never-matches", Enabled: true, Condition: cond, Effects: effects}},
		cis:   []store.CI{{ID: "ci1", Type: "container", Name: "web", Tags: []string{"stale"}}},
	}
	r := &Runner{Store: fs}
	if err := r.Run(context.Background(), store.System, fs.cis); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(fs.apply) != 1 || fs.apply[0].CIID != "ci1" {
		t.Fatalf("want one derive for ci1, got %+v", fs.apply)
	}
	d := fs.apply[0]
	if len(d.Tags) != 0 || len(d.Attrs) != 0 || d.Owner != "" || len(d.Rules) != 0 {
		t.Errorf("derive for an unmatched CI must be empty, got %+v", d)
	}
}

func TestRunnerRunLogsRuleErrorsOnce(t *testing.T) {
	// A malformed condition makes Evaluate fail the same way for every CI. The
	// warn log must fire once per distinct rule error, not once per CI, and
	// both CIs must still be applied.
	badCond := json.RawMessage(`{"ci_types": [`) // truncated JSON: unmarshal fails
	fs := &fakeStore{
		rules: []store.EnrichmentRule{{ID: "bad", Name: "bad-rule", Enabled: true, Condition: badCond, Effects: json.RawMessage(`[]`)}},
		cis: []store.CI{
			{ID: "ci1", Type: "container", Name: "web"},
			{ID: "ci2", Type: "vm", Name: "db"},
		},
	}
	var warns []string
	r := &Runner{Store: fs, Log: func(level, format string, args ...any) {
		if level == "warn" {
			warns = append(warns, format)
		}
	}}
	if err := r.Run(context.Background(), store.System, fs.cis); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(warns) != 1 {
		t.Errorf("expected the rule error logged once, got %d warns", len(warns))
	}
	if len(fs.apply) != 2 {
		t.Errorf("both CIs should still be applied, got %d derives", len(fs.apply))
	}
}

// With no rules left (the last one was deleted), RunAll still applies an
// empty derive per CI so the values the deleted rule derived are cleared.
func TestRunnerRunAllClearsWhenNoRules(t *testing.T) {
	fs := &fakeStore{rules: nil, wantAllStatus: true, cis: []store.CI{
		{ID: "ci1", Type: "service", Name: "web", Source: "manual"},
		{ID: "ci2", Type: "service", Name: "db", Source: "manual"},
	}}
	r := &Runner{Store: fs}
	if err := r.RunAll(context.Background(), store.System); err != nil {
		t.Fatalf("RunAll: %v", err)
	}
	if len(fs.apply) != 2 {
		t.Fatalf("want an empty derive per CI, got %+v", fs.apply)
	}
	for _, d := range fs.apply {
		if len(d.Tags) != 0 || len(d.Attrs) != 0 || d.Owner != "" || len(d.Rules) != 0 {
			t.Errorf("derive must be empty with no rules, got %+v", d)
		}
	}
}

// A container's discovered facts reach conditions: the settings-page example
// matches a postgres container's image, and a ci.attrs value wins over a fact
// of the same key.
func TestRunnerRunMatchesContainerFacts(t *testing.T) {
	cond, effects := ruleJSON(t,
		map[string]any{"ci_types": []string{"container"}, "attrs": []map[string]string{{"key": "image", "op": "regex", "value": "postgres:[0-9.]+"}}},
		[]Effect{{Kind: "tag", Op: "add", Value: "database"}})
	fs := &fakeStore{
		rules: []store.EnrichmentRule{{ID: "r1", Name: "postgres", Enabled: true, Condition: cond, Effects: effects}},
		cis: []store.CI{
			{ID: "pg", Type: "container", Name: "db"},
			{ID: "pinned", Type: "container", Name: "other", Attrs: map[string]any{"image": "nginx:1.27"}},
		},
		facts: map[string]map[string]string{
			"pg":     {"image": "postgres:17", "label.app": "db"},
			"pinned": {"image": "postgres:17"},
		},
	}
	r := &Runner{Store: fs}
	if err := r.Run(context.Background(), store.System, fs.cis); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got := map[string][]string{}
	for _, d := range fs.apply {
		got[d.CIID] = d.Tags
	}
	if len(got["pg"]) != 1 || got["pg"][0] != "database" {
		t.Errorf("postgres container not matched via facts: %+v", fs.apply)
	}
	if len(got["pinned"]) != 0 {
		t.Errorf("ci.attrs image must win over the fact: %+v", fs.apply)
	}
	if len(fs.cis[1].Attrs) != 1 {
		t.Errorf("store CI attrs mutated: %+v", fs.cis[1].Attrs)
	}
}

// discoveredOnHost is the blocker-1 regression: RunAll must reach a discovered
// CI living on a host, which store.ListCIs only returns when that host's id is
// in HostIDs.
func TestRunnerRunAllReachesDiscoveredCIOnHost(t *testing.T) {
	fs := &fakeStore{
		rules: []store.EnrichmentRule{taggingRule(t)}, wantAllStatus: true,
		hosts: []store.Host{{ID: "host-ci-id", Revoked: false}},
		cis: []store.CI{
			{ID: "container-ci", Type: "container", Name: "web", HostID: "host-ci-id", Source: "agent"},
		},
	}
	r := &Runner{Store: fs}
	if err := r.RunAll(context.Background(), store.System); err != nil {
		t.Fatalf("RunAll: %v", err)
	}
	if len(fs.apply) != 1 || fs.apply[0].CIID != "container-ci" {
		t.Fatalf("RunAll should reach the container CI on the host, got %+v", fs.apply)
	}
}

// A manual CI is evaluated by RunAll even when there are no hosts, because
// agentless CIs are always in scope.
func TestRunnerRunAllEvaluatesManualCIWithoutHosts(t *testing.T) {
	fs := &fakeStore{
		rules: []store.EnrichmentRule{taggingRule(t)}, wantAllStatus: true,
		hosts: nil, // no hosts at all
		cis: []store.CI{
			{ID: "manual-ci", Type: "service", Name: "made by hand", Source: "manual"},
		},
	}
	r := &Runner{Store: fs}
	if err := r.RunAll(context.Background(), store.System); err != nil {
		t.Fatalf("RunAll: %v", err)
	}
	if len(fs.apply) != 1 || fs.apply[0].CIID != "manual-ci" {
		t.Fatalf("a manual CI should be evaluated with no hosts, got %+v", fs.apply)
	}
}

// A revoked host's CIs are still in scope for RunAll, so stale derived
// values on them get cleared.
func TestRunnerRunAllIncludesRevokedHostCIs(t *testing.T) {
	fs := &fakeStore{
		rules: []store.EnrichmentRule{taggingRule(t)}, wantAllStatus: true,
		hosts: []store.Host{{ID: "revoked-host", Revoked: true}},
		cis: []store.CI{
			{ID: "orphan-ci", Type: "container", Name: "web", HostID: "revoked-host", Source: "agent"},
		},
	}
	r := &Runner{Store: fs}
	if err := r.RunAll(context.Background(), store.System); err != nil {
		t.Fatalf("RunAll: %v", err)
	}
	if len(fs.apply) != 1 || fs.apply[0].CIID != "orphan-ci" {
		t.Fatalf("RunAll should reach the CI on the revoked host, got %+v", fs.apply)
	}
}

func TestRunnerRunAllApplies(t *testing.T) {
	fs := &fakeStore{
		rules: []store.EnrichmentRule{taggingRule(t)}, wantAllStatus: true,
		hosts: []store.Host{{ID: "host-ci-id"}},
		cis: []store.CI{
			{ID: "ci1", Type: "container", Name: "web", HostID: "host-ci-id", Source: "agent"},
			{ID: "ci2", Type: "vm", Name: "db", HostID: "host-ci-id", Source: "agent"},
		},
	}
	r := &Runner{Store: fs}
	if err := r.RunAll(context.Background(), store.System); err != nil {
		t.Fatalf("RunAll: %v", err)
	}
	if len(fs.apply) != 2 {
		t.Fatalf("want 2 derives, got %d", len(fs.apply))
	}
}

func TestRunnerRunHostFiltersByHost(t *testing.T) {
	fs := &fakeStore{rules: []store.EnrichmentRule{taggingRule(t)}, wantAllStatus: true, cis: []store.CI{
		{ID: "ci1", Type: "container", Name: "web", HostID: "hostA", Source: "agent"},
		{ID: "ci2", Type: "container", Name: "api", HostID: "hostB", Source: "agent"},
		{ID: "ci3", Type: "manual", Name: "made by hand", Source: "manual"}, // agentless: always in scope
	}}
	r := &Runner{Store: fs}
	if err := r.RunHost(context.Background(), store.System, "hostA"); err != nil {
		t.Fatalf("RunHost: %v", err)
	}
	got := map[string]bool{}
	for _, d := range fs.apply {
		got[d.CIID] = true
	}
	if !got["ci1"] {
		t.Error("hostA's CI was not enriched")
	}
	if got["ci2"] {
		t.Error("hostB's CI should not be enriched by hostA's RunHost")
	}
	if !got["ci3"] {
		t.Error("agentless CI should be enriched regardless of host")
	}
}

func TestRunnerRunNoCIs(t *testing.T) {
	fs := &fakeStore{rules: []store.EnrichmentRule{taggingRule(t)}}
	r := &Runner{Store: fs}
	if err := r.Run(context.Background(), store.System, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if fs.applied {
		t.Error("ApplyDerived should not be called with no CIs")
	}
}

func TestRunnerPropagatesStoreError(t *testing.T) {
	fs := &fakeStore{err: errors.New("boom"), rules: []store.EnrichmentRule{taggingRule(t)}, cis: []store.CI{{ID: "ci1"}}}
	r := &Runner{Store: fs}
	if err := r.Run(context.Background(), store.System, fs.cis); err == nil {
		t.Fatal("expected an error from a failing store")
	}
}
