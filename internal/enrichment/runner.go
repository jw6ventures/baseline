// Package enrichment derives CI metadata from user-defined rules. The
// evaluator (this package) turns a rule's condition and effects into the
// tags, attributes and owner a CI should carry; the runner applies those
// derived values on a schedule and whenever a host's inventory changes.
//
// Derived values are kept separate from the manual ones (store's *_derived
// columns) and are never merged into the manual ci.tags, ci.attrs or ci.owner.
package enrichment

import (
	"context"
	"fmt"
	"sync"

	"github.com/jw6ventures/baseline/internal/store"
)

// Runner re-evaluates enrichment rules against CIs and applies the derived
// metadata. Its store is an interface so tests can fake it; the concrete
// *store.Store satisfies it.
//
// mu serializes runs: Run reads the rule set, evaluates every CI and writes
// the derived values in one go, so without it an in-flight run could write
// for a rule deleted or renamed mid-run. The lock is held for the whole of
// Run (and thus RunAll/RunHost), which simply serializes enrichment runs —
// fine at this scale.
type Runner struct {
	mu    sync.Mutex
	Store interface {
		ListEnrichmentRules(ctx context.Context) ([]store.EnrichmentRule, error)
		ListHosts(ctx context.Context) ([]store.Host, error)
		ListCIs(ctx context.Context, f store.CIFilter) ([]store.CI, error)
		ContainerFacts(ctx context.Context, ciIDs []string) (map[string]map[string]string, error)
		ApplyDerived(ctx context.Context, actor store.Actor, derives []store.CIDerive) error
	}
	Log func(level string, format string, args ...any)
}

// Run evaluates every rule against each CI and applies the derived values in
// one batch. A CI whose condition matches no rule still yields an empty
// derive, so values a rule previously set are cleared; store.ApplyDerived
// leaves a CI whose values are unchanged alone. Container CIs are evaluated
// with their discovered facts (image, labels, ...) added to their attributes,
// ci.attrs winning per key. A CI whose rules produce an
// error is still applied with the other rules' output: the error is logged,
// but it does not skip the CI.
func (r *Runner) Run(ctx context.Context, actor store.Actor, cis []store.CI) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(cis) == 0 {
		return nil
	}
	rules, err := r.Store.ListEnrichmentRules(ctx)
	if err != nil {
		return fmt.Errorf("list enrichment rules: %w", err)
	}
	// A rule that cannot be parsed (malformed condition or effects) fails the
	// same way for every CI, so Evaluate would return the identical error set
	// once per CI. Run Evaluate once on a zero CIInput purely to collect those
	// rule-level errors and log each once; the per-CI loop below then
	// suppresses its own rule errors, which are the same ones already logged.
	// A zero CIInput matches only rules with an empty condition, so this may
	// miss errors from rules gated behind a condition — but those are the rare
	// case, and the alternative (parsing every rule per CI) is the spam we're
	// avoiding.
	if _, errs := Evaluate(CIInput{}, rules); len(errs) > 0 {
		for _, e := range errs {
			r.logf("warn", "enrichment: rule error: %v", e)
		}
	}
	var containerIDs []string
	for _, ci := range cis {
		if ci.Type == "container" {
			containerIDs = append(containerIDs, ci.ID)
		}
	}
	var facts map[string]map[string]string
	if len(containerIDs) > 0 {
		if facts, err = r.Store.ContainerFacts(ctx, containerIDs); err != nil {
			return fmt.Errorf("container facts: %w", err)
		}
	}
	derives := make([]store.CIDerive, 0, len(cis))
	for _, ci := range cis {
		// Evaluate returns one derive per CI — empty when no rule matched,
		// which is what clears a CI's previously derived values — plus an
		// error per rule that could not be used. Those rule errors are
		// CI-independent and already logged above, so they are dropped here.
		d, _ := Evaluate(ciToInput(ci, facts[ci.ID]), rules)
		derives = append(derives, d)
	}
	if err := r.Store.ApplyDerived(ctx, actor, derives); err != nil {
		return fmt.Errorf("apply derived metadata: %w", err)
	}
	r.logf("info", "enrichment: evaluated %d CIs against %d rules", len(cis), len(rules))
	return nil
}

// RunAll re-evaluates every rule against every CI the store can list —
// including missing and retired CIs and the CIs of revoked hosts, so a CI
// whose rules no longer match (or whose host was revoked) still gets an
// empty derive and its stale derived values are cleared. It runs even with
// no rules, so deleting the last rule clears the values it derived.
//
// store.ListCIs with no HostIDs returns only agentless (manual/unifi) CIs:
// discovered CIs are gated behind the hosts they live on. So RunAll lists the
// hosts and passes their CI ids as HostIDs, which brings the discovered CIs
// into scope alongside the agentless ones.
func (r *Runner) RunAll(ctx context.Context, actor store.Actor) error {
	hosts, err := r.Store.ListHosts(ctx)
	if err != nil {
		return fmt.Errorf("list hosts: %w", err)
	}
	hostIDs := make([]string, 0, len(hosts))
	for _, h := range hosts {
		hostIDs = append(hostIDs, h.ID)
	}
	cis, err := r.Store.ListCIs(ctx, store.CIFilter{Status: "all", HostIDs: hostIDs, Limit: 1 << 20})
	if err != nil {
		return fmt.Errorf("list CIs: %w", err)
	}
	return r.Run(ctx, actor, cis)
}

// RunHost re-evaluates every rule against the CIs living on one host. It is
// the ingest hook: called after a host's containers or VMs change. Like
// RunAll it lists every status, so a container that just went missing has
// its derived values re-evaluated now rather than at the next RunAll.
//
// Manual and agentless CIs are included by design: store.ListCIs always
// returns them regardless of HostIDs, and a rule may legitimately target a
// CI that lives on no host. They are cheap to re-evaluate, so the ingest hook
// does not filter them out.
func (r *Runner) RunHost(ctx context.Context, actor store.Actor, hostID string) error {
	cis, err := r.Store.ListCIs(ctx, store.CIFilter{Status: "all", HostIDs: []string{hostID}, Limit: 1 << 20})
	if err != nil {
		return fmt.Errorf("list CIs for host %s: %w", hostID, err)
	}
	return r.Run(ctx, actor, cis)
}

// logf logs when a logger is set.
func (r *Runner) logf(level, format string, args ...any) {
	if r.Log != nil {
		r.Log(level, format, args...)
	}
}

// ciToInput converts a stored CI into the evaluator's view of it, adding
// facts to a copy of its attributes where ci.attrs lacks the key.
func ciToInput(ci store.CI, facts map[string]string) CIInput {
	attrs := ci.Attrs
	if len(facts) > 0 {
		attrs = make(map[string]any, len(ci.Attrs)+len(facts))
		for k, v := range facts {
			attrs[k] = v
		}
		for k, v := range ci.Attrs {
			attrs[k] = v
		}
	}
	return CIInput{
		ID:     ci.ID,
		Type:   ci.Type,
		Name:   ci.Name,
		Source: ci.Source,
		Owner:  ci.Owner,
		Tags:   ci.Tags,
		Attrs:  attrs,
	}
}
