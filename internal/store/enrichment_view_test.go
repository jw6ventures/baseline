package store_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/jw6ventures/baseline/internal/store"
)

func TestCIDerived(t *testing.T) {
	s := newTestStore(t)

	enriched, err := s.CreateCI(ctx, admin, store.CIInput{Type: "server", Name: "srv-a", Status: "active",
		Owner: "alice", Tags: []string{"manual"}, Attrs: map[string]string{"env": "lab"}})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := s.CreateCI(ctx, admin, store.CIInput{Type: "server", Name: "srv-b", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	rules := []store.CIDeriveRule{
		{RuleID: "r1", RuleName: "tagger", Effect: "tags", Value: json.RawMessage(`["auto"]`)},
		{RuleID: "r2", RuleName: "owner", Effect: "owner", Value: json.RawMessage(`"bob"`)},
		{RuleID: "r2", RuleName: "owner", Effect: "attrs", Value: json.RawMessage(`{"env": "prod"}`)},
	}
	if err := s.ApplyDerived(ctx, store.System, []store.CIDerive{{
		CIID: enriched, Tags: []string{"auto"}, Attrs: map[string]any{"env": "prod"}, Owner: "bob", Rules: rules,
	}}); err != nil {
		t.Fatal(err)
	}

	// The derived columns, not the manual ones.
	d, err := s.CIDerived(ctx, enriched)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d.Tags, []string{"auto"}) || !reflect.DeepEqual(d.Attrs, map[string]any{"env": "prod"}) || d.Owner != "bob" {
		t.Fatalf("derived = %+v", d)
	}
	if len(d.Rules) != 3 || d.Rules[0].RuleName != "tagger" || d.Rules[1].Effect != "owner" || string(d.Rules[2].Value) != `{"env": "prod"}` {
		t.Fatalf("provenance = %+v", d.Rules)
	}

	d, err = s.CIDerived(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Empty() || d.Tags == nil || d.Attrs == nil || d.Rules == nil {
		t.Fatalf("unenriched CI = %#v", d)
	}

	for _, id := range []string{"00000000-0000-0000-0000-00000000dead", "not-a-uuid"} {
		if _, err := s.CIDerived(ctx, id); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("CIDerived(%q) = %v, want ErrNotFound", id, err)
		}
	}
}
