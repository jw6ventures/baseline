package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/jw6ventures/baseline/internal/enrichment"
	"github.com/jw6ventures/baseline/internal/store"
)

// Enricher applies the enrichment rules to every CI. Slice C's runner
// implements it; the server is left without one when the runner isn't built
// in (tests).
type Enricher interface {
	RunAll(ctx context.Context, actor store.Actor) error
}

// SetEnricher gives the server its enrichment runner; nil turns applying
// rules off.
func (s *Server) SetEnricher(r Enricher) { s.enricher = r }

// enrichmentView is Settings → Enrichment: the rules in evaluation order,
// the rule being edited, and one-line messages.
type enrichmentView struct {
	Rules  []enrichmentRuleView
	Edit   enrichmentRuleForm // zero for a new rule
	Error  string
	Notice string
}

// enrichmentRuleView is a rule row as the list shows it.
type enrichmentRuleView struct {
	store.EnrichmentRule
	Condition, Effects string // the JSON as text: templates print []byte as numbers
	Summary            string // what its effects do, in one line
}

// enrichmentRuleForm is the editable rule, the JSON as text for the form.
type enrichmentRuleForm struct {
	ID          string
	Name        string
	Description string
	Enabled     bool
	Position    int
	Condition   string // JSON text; blank defaults to "any CI"
	Effects     string // JSON text; blank defaults to "no effect"
}

// enrichmentSettings is Settings → Enrichment: the user-defined rules that
// derive tags, attributes and owners on CIs.
func (s *Server) enrichmentSettings(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListEnrichmentRules(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	q := r.URL.Query()
	v := enrichmentView{Error: q.Get("error"), Notice: q.Get("notice")}
	for _, rule := range rules {
		v.Rules = append(v.Rules, enrichmentRuleView{EnrichmentRule: rule,
			Condition: string(rule.Condition), Effects: string(rule.Effects), Summary: effectSummary(rule.Effects)})
	}
	if id := q.Get("edit"); id != "" {
		rule, err := s.store.GetEnrichmentRule(r.Context(), id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return
		}
		if err == nil {
			v.Edit = enrichmentRuleForm{ID: rule.ID, Name: rule.Name, Description: rule.Description,
				Enabled: rule.Enabled, Position: rule.Position,
				Condition: string(rule.Condition), Effects: string(rule.Effects)}
		}
	}
	s.pages.render(w, http.StatusOK, "enrichment", s.data(r, "Enrichment", v))
}

func (s *Server) backToEnrichment(w http.ResponseWriter, r *http.Request, kind, msg string) {
	http.Redirect(w, r, s.url("/settings/enrichment?"+kind+"="+url.QueryEscape(msg)), http.StatusSeeOther)
}

// enrichmentSave creates (no id) or updates a rule. The condition and the
// effects are JSON textareas, validated as JSON; the evaluator interprets
// them when the rules run. Saving re-runs every rule: the runner serializes
// runs, so this one, issued after the save commits, overwrites anything a
// run in flight derived from the rule's old version.
func (s *Server) enrichmentSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.serverError(w, r, err)
		return
	}
	in := store.EnrichmentRuleInput{
		ID:          r.PathValue("id"),
		Name:        strings.TrimSpace(r.FormValue("name")),
		Description: strings.TrimSpace(r.FormValue("description")),
		Enabled:     r.FormValue("enabled") == "1",
		Condition:   json.RawMessage(strings.TrimSpace(r.FormValue("condition"))),
		Effects:     json.RawMessage(strings.TrimSpace(r.FormValue("effects"))),
	}
	if len(in.Condition) == 0 {
		in.Condition = json.RawMessage("{}")
	}
	if len(in.Effects) == 0 {
		in.Effects = json.RawMessage("[]")
	}
	pos, err := strconv.Atoi(strings.TrimSpace(r.FormValue("position")))
	if err != nil || pos < 0 {
		s.backToEnrichment(w, r, "error", "Enter the evaluation order as a whole number, 0 or more: lower runs first.")
		return
	}
	in.Position = pos
	if in.Name == "" {
		s.backToEnrichment(w, r, "error", "Enter a name.")
		return
	}
	if !json.Valid(in.Condition) || !json.Valid(in.Effects) {
		s.backToEnrichment(w, r, "error", "The condition and the effects must be valid JSON.")
		return
	}
	// The evaluator's types give the shape a useful error message.
	var cond enrichment.Condition
	var effects []enrichment.Effect
	// Decode strictly: a typo'd key (ci_type for ci_types) would otherwise
	// save as an empty condition that matches every CI.
	strict := func(raw []byte, v any) error {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		return dec.Decode(v)
	}
	if err := strict(in.Condition, &cond); err != nil {
		s.backToEnrichment(w, r, "error", "The condition doesn't fit a rule: "+err.Error())
		return
	}
	if err := strict(in.Effects, &effects); err != nil {
		s.backToEnrichment(w, r, "error", "The effects don't fit a rule: "+err.Error())
		return
	}
	if err := enrichment.Validate(cond, effects); err != nil {
		s.backToEnrichment(w, r, "error", "The rule doesn't make sense: "+err.Error())
		return
	}
	if _, err := s.store.SaveEnrichmentRule(r.Context(), s.actor(r), in); err != nil {
		switch {
		case errors.Is(err, store.ErrConflict):
			s.backToEnrichment(w, r, "error", "A rule called "+in.Name+" already exists.")
		case errors.Is(err, store.ErrNotFound) && in.ID != "":
			s.errorPage(w, r, http.StatusNotFound, "No such enrichment rule.")
		default:
			s.serverError(w, r, err)
		}
		return
	}
	if s.enricher != nil {
		if err := s.enricher.RunAll(r.Context(), s.actor(r)); err != nil {
			s.backToEnrichment(w, r, "notice", "Saved "+in.Name+", but re-evaluating the rules failed: "+err.Error())
			return
		}
	}
	s.backToEnrichment(w, r, "notice", "Saved "+in.Name+".")
}

// enrichmentDelete removes a rule, stripping its contributions from the CIs
// it touched, then re-runs every rule: the strip can't undo what other rules
// derived from the deleted rule's values, and a run in flight may still write
// them; the re-run, serialized after both, leaves what the remaining rules
// produce.
func (s *Server) enrichmentDelete(w http.ResponseWriter, r *http.Request) {
	err := s.store.DeleteEnrichmentRule(r.Context(), s.actor(r), r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.backToEnrichment(w, r, "error", "That rule was already removed.")
	case err != nil:
		s.serverError(w, r, err)
	default:
		if s.enricher != nil {
			if err := s.enricher.RunAll(r.Context(), s.actor(r)); err != nil {
				s.backToEnrichment(w, r, "notice", "Rule removed and its values stripped from the CIs it touched, but re-evaluating the rules failed: "+err.Error())
				return
			}
		}
		msg := "Rule removed and the remaining rules re-applied."
		if s.enricher == nil {
			msg = "Rule removed and its values stripped from the CIs it touched."
		}
		s.backToEnrichment(w, r, "notice", msg)
	}
}

// enrichmentApply runs every rule over every CI now, on demand.
func (s *Server) enrichmentApply(w http.ResponseWriter, r *http.Request) {
	if s.enricher == nil {
		s.backToEnrichment(w, r, "error", "The enrichment runner isn't running.")
		return
	}
	if err := s.enricher.RunAll(r.Context(), s.actor(r)); err != nil {
		s.backToEnrichment(w, r, "error", "Applying the rules failed: "+err.Error())
		return
	}
	s.backToEnrichment(w, r, "notice", "Rules applied.")
}

// effectSummary is a one-line summary of a rule's effects for the list:
// tags it adds, attribute keys it sets, the owner it sets.
func effectSummary(effects json.RawMessage) string {
	var effs []struct {
		Kind string `json:"kind"`
		Op   string `json:"op"`
		Key  string `json:"key"`
	}
	if err := json.Unmarshal(effects, &effs); err != nil {
		return "—"
	}
	var parts []string
	for _, e := range effs {
		switch e.Kind {
		case "tag":
			if e.Op == "add" {
				parts = append(parts, "tags")
			} else {
				parts = append(parts, "removes tags")
			}
		case "attr":
			if e.Op == "set" {
				parts = append(parts, "sets "+e.Key)
			} else {
				parts = append(parts, "clears "+e.Key)
			}
		case "owner":
			if e.Op == "set" {
				parts = append(parts, "sets owner")
			} else {
				parts = append(parts, "clears owner")
			}
		}
	}
	return strings.Join(parts, ", ")
}
