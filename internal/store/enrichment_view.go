package store

import (
	"context"
	"encoding/json"

	"github.com/lib/pq"
)

// CIDerivedValues is what enrichment derived on one CI, with its provenance,
// for display next to the manual values. Empty (never nil) when nothing is
// derived.
type CIDerivedValues struct {
	Tags  []string
	Attrs map[string]any
	Owner string
	Rules []CIDeriveRule
}

// Empty reports whether nothing is derived.
func (d CIDerivedValues) Empty() bool {
	return len(d.Tags) == 0 && len(d.Attrs) == 0 && d.Owner == "" && len(d.Rules) == 0
}

// CIDerived returns the derived columns of one CI. A missing or malformed id
// is ErrNotFound.
func (s *Store) CIDerived(ctx context.Context, id string) (CIDerivedValues, error) {
	var d CIDerivedValues
	var tags pq.StringArray
	var attrs, prov []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT tags_derived, attrs_derived, owner_derived, enriched_by FROM ci WHERE id = $1`, id).
		Scan(&tags, &attrs, &d.Owner, &prov)
	if err != nil {
		return d, mapErr(err)
	}
	if err := json.Unmarshal(attrs, &d.Attrs); err != nil {
		return d, err
	}
	if err := json.Unmarshal(prov, &d.Rules); err != nil {
		return d, err
	}
	d.Tags = nonNil(tags)
	d.Attrs = nonNilAny(d.Attrs)
	d.Rules = nonNilSlice(d.Rules)
	return d, nil
}
