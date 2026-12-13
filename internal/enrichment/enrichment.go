// Package enrichment is the rule evaluator behind the CMDB's enrichment
// rules. It turns a rule's condition and effects into the tags, attributes
// and owner a CI should carry, without touching the database: the runner
// (runner.go) turns stored CIs into CIInputs, calls Evaluate, and hands the
// derived values to store.ApplyDerived.
//
// The JSON contract every slice shares lives in Condition and Effect:
//
//	condition: {"ci_types": ["container","compose_stack"],   // empty = any type
//	            "tags_any": ["database"], "tags_all": [],    // the CI needs >=1 / all of these tags
//	            "attrs": [{"key": "image", "op": "regex", "value": "postgres:[0-9.]+"}],
//	            "name_regex": "^prod-", "source": ""}        // source: "", "agent", "manual", "unifi", ...
//	effects: [{"kind": "tag"|"attr"|"owner",
//	           "op": "add"|"remove"|"set"|"clear",           // tag: add/remove; attr: set/clear; owner: set/clear
//	           "key": "",                                     // attribute key, for kind=attr
//	           "value": ""}]                                  // string value
//
// Rules run in (position, name) order. Later effects on the same attribute
// key overwrite earlier ones, tags accumulate (deduped), and the owner is
// last-write-wins. A rule whose JSON is malformed is skipped and reported as
// an error; a CI no rule matched derives nothing, which clears what earlier
// runs derived on it.
package enrichment

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/jw6ventures/baseline/internal/store"
)

// Condition is a rule's match clause. Every conjunct present must hold for
// the rule to apply; empty conjuncts match anything, so a zero Condition
// matches every CI.
type Condition struct {
	CITypes   []string   `json:"ci_types"` // empty = any type
	TagsAny   []string   `json:"tags_any"` // the CI needs at least one of these tags
	TagsAll   []string   `json:"tags_all"` // the CI needs every one of these tags
	Attrs     []AttrCond `json:"attrs"`
	NameRegex string     `json:"name_regex"`
	Source    string     `json:"source"` // "", "agent", "manual", "unifi", ...; "" = any
}

// AttrCond matches one attribute of a CI. Ops:
//
//	is       the stringified attribute equals Value
//	is_not   the stringified attribute does not equal Value (missing matches)
//	contains Value is a substring of the stringified attribute
//	regex    Value is a regexp matching the stringified attribute
//
// Numbers, bools and other attribute values are compared as their string
// form, so an attr of 80 matches `is` "80" and a regex over "80".
type AttrCond struct {
	Key   string `json:"key"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

// Effect is one thing a matched rule derives on a CI.
//
//	kind  tag, attr or owner
//	op    tag: add (append) or remove (drop);
//	      attr: set or clear (drop the key);
//	      owner: set or clear (clear drops the derived owner)
//
// Key is the attribute key for kind=attr; Value is the string value.
type Effect struct {
	Kind  string `json:"kind"`
	Op    string `json:"op"`
	Key   string `json:"key"`
	Value string `json:"value"`
}

// CIInput is the evaluator's view of a CI: what rules can match on, and what
// they can derive.
type CIInput struct {
	ID     string
	Type   string
	Name   string
	Source string
	Owner  string
	Tags   []string
	Attrs  map[string]any
}

// regexCache caches compiled patterns across evaluations. Rule patterns are
// few and hand-written, so the cache is unbounded in practice.
var regexCache sync.Map // pattern -> *regexp.Regexp or error

// cachedRegex compiles pattern once and reuses the result. A pattern that
// does not compile is cached as an error, so a bad rule is not recompiled on
// every CI.
func cachedRegex(pattern string) (*regexp.Regexp, error) {
	if v, ok := regexCache.Load(pattern); ok {
		if re, ok := v.(*regexp.Regexp); ok {
			return re, nil
		}
		return nil, v.(error)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		regexCache.Store(pattern, err)
		return nil, err
	}
	regexCache.Store(pattern, re)
	return re, nil
}

// Match reports whether cond holds for ci.
func Match(ci CIInput, cond Condition) bool {
	if len(cond.CITypes) > 0 && !slices.Contains(cond.CITypes, ci.Type) {
		return false
	}
	if cond.Source != "" && cond.Source != ci.Source {
		return false
	}
	if cond.NameRegex != "" {
		re, err := cachedRegex(cond.NameRegex)
		if err != nil {
			return false // a bad pattern matches nothing rather than panicking
		}
		if !re.MatchString(ci.Name) {
			return false
		}
	}
	if len(cond.TagsAny) > 0 && !slices.ContainsFunc(cond.TagsAny, func(t string) bool {
		return slices.Contains(ci.Tags, t)
	}) {
		return false
	}
	for _, t := range cond.TagsAll {
		if !slices.Contains(ci.Tags, t) {
			return false
		}
	}
	for _, a := range cond.Attrs {
		if !matchAttr(ci, a) {
			return false
		}
	}
	return true
}

// matchAttr applies one attribute condition.
func matchAttr(ci CIInput, a AttrCond) bool {
	val, has := ci.Attrs[a.Key]
	s := stringify(val)
	switch a.Op {
	case "is":
		return has && s == a.Value
	case "is_not":
		return !has || s != a.Value
	case "contains":
		return has && strings.Contains(s, a.Value)
	case "regex":
		re, err := cachedRegex(a.Value)
		if err != nil {
			return false
		}
		return has && re.MatchString(s)
	}
	return false // an unknown op matches nothing
}

// Evaluate derives what rules produce on one CI. It returns one
// store.CIDerive — possibly empty, when no rule matched, which is what
// clears a CI's previously derived values — plus an error per rule that
// could not be used (malformed JSON), which the runner logs and moves on
// from.
//
// Rules apply in order: tags accumulate (deduped), later effects on the
// same attribute key overwrite earlier ones, and the owner is
// last-write-wins. Disabled rules are skipped. Provenance credits each
// surviving value to exactly one rule: a surviving tag to the first rule
// that added it, a surviving attribute key to the last rule that set it,
// the owner to the rule that set the final one. A value a later rule
// removed or cleared gets no entry.
//
// store.DeleteEnrichmentRule rebuilds a CI's derived metadata from the
// surviving rules' provenance. That rebuild is exact only where the rules
// don't overwrite each other's values: when two rules set the same attr
// key or the owner, only the last setter keeps a provenance entry, so the
// rebuilt value can differ from a fresh Evaluate until the next run
// (and its post-delete re-run) re-derives it.
func Evaluate(ci CIInput, rules []store.EnrichmentRule) (store.CIDerive, []error) {
	d := store.CIDerive{CIID: ci.ID, Attrs: map[string]any{}}

	// Crediting state: who owns each surviving value. A surviving tag is
	// credited to the first rule that added it; a surviving attribute key
	// to the last rule that set it; the owner to the rule that set the
	// final one. A value a later rule removed or cleared loses its credit
	// (no entry), so the store's rebuild of the remaining rules reproduces
	// the derive minus the deleted one.
	tagCredit := map[string]store.CIDeriveRule{}  // tag -> credit
	attrCredit := map[string]store.CIDeriveRule{} // attr key -> credit
	attrOrder := []string{}                       // attr keys in first-set order
	ownerCredit := store.CIDeriveRule{}           // the rule that set the final owner
	ownerSet := false

	var errs []error
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		cond, err := unmarshalCondition(rule.Condition)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %q: condition: %w", rule.Name, err))
			continue
		}
		// The condition sees the tags derived so far: a rule can match on
		// what an earlier rule derived. For attributes the manual value
		// wins (EnrichedCI documents manual-wins-per-key), so a derived
		// attr is only shown where the CI has no manual one.
		view := ci
		if len(d.Tags) > 0 {
			view.Tags = append(slices.Clone(ci.Tags), d.Tags...)
		}
		if len(d.Attrs) > 0 {
			view.Attrs = maps.Clone(ci.Attrs)
			if view.Attrs == nil {
				view.Attrs = map[string]any{}
			}
			for k, v := range d.Attrs {
				if _, has := ci.Attrs[k]; !has {
					view.Attrs[k] = v
				}
			}
		}
		if !Match(view, cond) {
			continue
		}
		effects, err := unmarshalEffects(rule.Effects)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %q: effects: %w", rule.Name, err))
			continue
		}

		credit := func() store.CIDeriveRule {
			return store.CIDeriveRule{RuleID: rule.ID, RuleName: rule.Name}
		}

		for _, eff := range effects {
			switch eff.Kind {
			case "tag":
				switch eff.Op {
				case "add":
					if eff.Value == "" {
						continue // nothing to add
					}
					if !slices.Contains(d.Tags, eff.Value) {
						d.Tags = append(d.Tags, eff.Value)
						// Credit the adder: a remove clears the credit, so a
						// re-add re-credits to the rule that made the tag
						// survive. This is what makes the store's rebuild of
						// the remaining rules reproduce the derive minus any
						// one deleted rule.
						tagCredit[eff.Value] = credit()
					}
				case "remove":
					if slices.Contains(d.Tags, eff.Value) {
						d.Tags = slices.DeleteFunc(d.Tags, func(t string) bool { return t == eff.Value })
						delete(tagCredit, eff.Value)
					}
				default:
					errs = append(errs, fmt.Errorf("rule %q: tag effect op %q: want add or remove", rule.Name, eff.Op))
				}
			case "attr":
				if eff.Key == "" {
					errs = append(errs, fmt.Errorf("rule %q: attr effect without a key", rule.Name))
					continue
				}
				switch eff.Op {
				case "set":
					// Guard on attrOrder, not d.Attrs: a clear removes the
					// key, and a later set must not append it a second time
					// (two entries would then be emitted for one key).
					if !slices.Contains(attrOrder, eff.Key) {
						attrOrder = append(attrOrder, eff.Key)
					}
					d.Attrs[eff.Key] = eff.Value
					// Last setter owns the credit for a surviving key.
					attrCredit[eff.Key] = credit()
				case "clear":
					if _, has := d.Attrs[eff.Key]; has {
						delete(d.Attrs, eff.Key)
						delete(attrCredit, eff.Key)
					}
				default:
					errs = append(errs, fmt.Errorf("rule %q: attr effect op %q: want set or clear", rule.Name, eff.Op))
				}
			case "owner":
				switch eff.Op {
				case "set":
					d.Owner = eff.Value
					ownerCredit, ownerSet = credit(), true
				case "clear":
					d.Owner = ""
					ownerSet = false
				default:
					errs = append(errs, fmt.Errorf("rule %q: owner effect op %q: want set or clear", rule.Name, eff.Op))
				}
			default:
				errs = append(errs, fmt.Errorf("rule %q: effect kind %q: want tag, attr or owner", rule.Name, eff.Kind))
			}
		}
	}

	// Emit provenance from the final derive, in the order the tags and
	// attrs appear in it, so the store's ordered rebuild is stable. Each
	// surviving value is emitted once, credited to its one rule.
	for _, t := range d.Tags {
		if c, ok := tagCredit[t]; ok {
			c.Effect, c.Value = "tags", marshalJSON([]string{t})
			d.Rules = append(d.Rules, c)
		}
	}
	for _, k := range attrOrder {
		if c, ok := attrCredit[k]; ok {
			if _, has := d.Attrs[k]; has {
				c.Effect, c.Value = "attrs", marshalJSON(map[string]any{k: d.Attrs[k]})
				d.Rules = append(d.Rules, c)
			}
		}
	}
	if ownerSet && d.Owner != "" {
		ownerCredit.Effect, ownerCredit.Value = "owner", marshalJSON(d.Owner)
		d.Rules = append(d.Rules, ownerCredit)
	}
	return d, errs
}

// Validate checks a parsed condition and its effects for the kind of mistakes
// the evaluator would otherwise swallow: an attribute op it doesn't know, a
// regex that doesn't compile, an effect kind or op outside the contract, a tag
// effect without a value, an attr effect without a key. It returns the first
// problem, or nil.
func Validate(cond Condition, effects []Effect) error {
	if cond.NameRegex != "" {
		if _, err := cachedRegex(cond.NameRegex); err != nil {
			return fmt.Errorf("name_regex %q doesn't compile: %w", cond.NameRegex, err)
		}
	}
	for _, a := range cond.Attrs {
		switch a.Op {
		case "is", "is_not", "contains":
		case "regex":
			if _, err := cachedRegex(a.Value); err != nil {
				return fmt.Errorf("attr %q regex %q doesn't compile: %w", a.Key, a.Value, err)
			}
		default:
			return fmt.Errorf("attr %q: op %q: want is, is_not, contains or regex", a.Key, a.Op)
		}
		if a.Key == "" {
			return errors.New("attr condition without a key")
		}
	}
	for _, eff := range effects {
		switch eff.Kind {
		case "tag":
			switch eff.Op {
			case "add", "remove":
				if eff.Value == "" {
					return fmt.Errorf("tag %s: needs a value", eff.Op)
				}
			default:
				return fmt.Errorf("tag effect: op %q: want add or remove", eff.Op)
			}
		case "attr":
			if eff.Key == "" {
				return errors.New("attr effect without a key")
			}
			switch eff.Op {
			case "set", "clear":
			default:
				return fmt.Errorf("attr effect: op %q: want set or clear", eff.Op)
			}
		case "owner":
			switch eff.Op {
			case "set", "clear":
			default:
				return fmt.Errorf("owner effect: op %q: want set or clear", eff.Op)
			}
			if eff.Op == "set" && eff.Value == "" {
				return errors.New("owner set: needs a value")
			}
		default:
			return fmt.Errorf("effect kind %q: want tag, attr or owner", eff.Kind)
		}
	}
	return nil
}

// unmarshalCondition parses a rule's condition. Absent or null is an empty
// one, matching every CI.
func unmarshalCondition(raw json.RawMessage) (Condition, error) {
	var c Condition
	if len(raw) == 0 || string(raw) == "null" {
		return c, nil
	}
	err := json.Unmarshal(raw, &c)
	return c, err
}

// unmarshalEffects parses a rule's effects. Absent or null is empty: the
// rule matches but derives nothing.
func unmarshalEffects(raw json.RawMessage) ([]Effect, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var e []Effect
	err := json.Unmarshal(raw, &e)
	return e, err
}

// marshalJSON renders v as compact JSON, for a provenance value.
func marshalJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`null`)
	}
	return b
}

// stringify renders an attribute value as the string its conditions compare
// against.
func stringify(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "true"
		}
		return "false"
	case float64: // JSON numbers
		if t == math.Trunc(t) && math.Abs(t) < 1e15 {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case json.Number:
		return t.String()
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprint(t)
		}
		return string(b)
	}
}
