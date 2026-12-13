package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"
)

// Enrichment rules ---------------------------------------------------------------

// EnrichmentRule is a user-defined rule deriving metadata on CIs. Condition
// and Effects are kept as the JSON the evaluator (internal/enrichment) and
// the API pass through untouched.
type EnrichmentRule struct {
	ID          string
	Name        string
	Description string
	Enabled     bool
	Position    int
	Condition   json.RawMessage
	Effects     json.RawMessage
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// EnrichmentRuleInput is the editable part of an enrichment rule; a blank
// ID creates, an ID updates.
type EnrichmentRuleInput struct {
	ID          string
	Name        string
	Description string
	Enabled     bool
	Position    int
	Condition   json.RawMessage
	Effects     json.RawMessage
}

const enrichmentRuleCols = `id, name, description, enabled, position, condition::text, effects::text,
	created_at, updated_at FROM enrichment_rule `

func scanEnrichmentRule(row interface{ Scan(...any) error }) (EnrichmentRule, error) {
	var r EnrichmentRule
	var cond, eff string
	err := row.Scan(&r.ID, &r.Name, &r.Description, &r.Enabled, &r.Position, &cond, &eff,
		&r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return r, err
	}
	r.Condition, r.Effects = json.RawMessage(cond), json.RawMessage(eff)
	return r, nil
}

func enrichmentRuleParams(in EnrichmentRuleInput) (string, string, error) {
	if !json.Valid(in.Condition) || !json.Valid(in.Effects) {
		return "", "", fmt.Errorf("enrichment rule %q: condition and effects must be JSON", in.Name)
	}
	return string(in.Condition), string(in.Effects), nil
}

// ListEnrichmentRules lists rules in evaluation order: position, then name.
// The runner reads them on every host's inventory change, so they are
// cached; saving or deleting a rule invalidates them. Callers must not
// modify the result.
func (s *Store) ListEnrichmentRules(ctx context.Context) ([]EnrichmentRule, error) {
	return s.enrichmentRules.load(func() ([]EnrichmentRule, error) {
		rows, err := s.db.QueryContext(ctx, `SELECT `+enrichmentRuleCols+`ORDER BY position, name`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []EnrichmentRule
		for rows.Next() {
			r, err := scanEnrichmentRule(rows)
			if err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, rows.Err()
	})
}

// GetEnrichmentRule returns one rule, or ErrNotFound.
func (s *Store) GetEnrichmentRule(ctx context.Context, id string) (EnrichmentRule, error) {
	r, err := scanEnrichmentRule(s.db.QueryRowContext(ctx, `SELECT `+enrichmentRuleCols+`WHERE id = $1`, id))
	return r, mapErr(err)
}

// SaveEnrichmentRule creates (ID "") or updates a rule. Names are unique: a
// duplicate is ErrConflict. Updating a rule whose name changes updates the
// name in the provenance of every CI the rule derived.
func (s *Store) SaveEnrichmentRule(ctx context.Context, actor Actor, in EnrichmentRuleInput) (string, error) {
	cond, eff, err := enrichmentRuleParams(in)
	if err != nil {
		return "", err
	}
	id := in.ID
	defer s.enrichmentRules.invalidate()
	err = s.tx(ctx, func(tx *sql.Tx) error {
		ev := "enrichment_rule.create"
		if id == "" {
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO enrichment_rule (name, description, enabled, position, condition, effects)
				VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb) RETURNING id`,
				in.Name, in.Description, in.Enabled, in.Position, cond, eff).Scan(&id); err != nil {
				return mapErr(err)
			}
		} else {
			ev = "enrichment_rule.update"
			var oldName string
			if err := tx.QueryRowContext(ctx, `SELECT name FROM enrichment_rule WHERE id = $1 FOR UPDATE`, id).
				Scan(&oldName); err != nil {
				return mapErr(err)
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE enrichment_rule SET name = $2, description = $3, enabled = $4, position = $5,
				                       condition = $6::jsonb, effects = $7::jsonb, updated_at = now()
				WHERE id = $1`,
				id, in.Name, in.Description, in.Enabled, in.Position, cond, eff); err != nil {
				return mapErr(err)
			}
			if oldName != in.Name {
				// The provenance of every CI the rule derived names the rule.
				if _, err := tx.ExecContext(ctx, `
					UPDATE ci SET enriched_by = (
						SELECT jsonb_agg(CASE WHEN e->>'rule_id' = $1::text
						                     THEN jsonb_set(e, '{rule_name}', to_jsonb($2::text))
						                     ELSE e END ORDER BY x.n)
						FROM jsonb_array_elements(enriched_by) WITH ORDINALITY x(e, n))
					WHERE enriched_by @> jsonb_build_array(jsonb_build_object('rule_id', $1::text))`,
					id, in.Name); err != nil {
					return err
				}
			}
		}
		return appendAudit(ctx, tx, actor, AuditEvent{Action: ev, ObjectType: "enrichment_rule", ObjectID: id,
			Details: map[string]any{"name": in.Name, "enabled": in.Enabled, "position": in.Position,
				"condition": json.RawMessage(cond), "effects": json.RawMessage(eff)}})
	})
	return id, err
}

// DeleteEnrichmentRule removes a rule and strips its contributions from every
// CI it touched, rebuilding the derived columns from the provenance entries
// that remain. That is only a stopgap: it can't undo what later rules derived
// because of the deleted rule's values, nor restore what it overwrote, so
// callers re-run the rules afterwards. It does guarantee no provenance names
// a deleted rule even if that re-run fails.
func (s *Store) DeleteEnrichmentRule(ctx context.Context, actor Actor, id string) error {
	defer s.enrichmentRules.invalidate()
	return s.tx(ctx, func(tx *sql.Tx) error {
		var rid, name string
		if err := tx.QueryRowContext(ctx, `DELETE FROM enrichment_rule WHERE id = $1 RETURNING id::text, name`, id).
			Scan(&rid, &name); err != nil {
			return mapErr(err)
		}
		cis := nonNilSlice([]string(nil))
		rows, err := tx.QueryContext(ctx, `
			UPDATE ci SET
			    tags_derived = COALESCE((SELECT array_agg(v ORDER BY x.n)
			                              FROM jsonb_array_elements(enriched_by) WITH ORDINALITY x(e, n)
			                              CROSS JOIN LATERAL jsonb_array_elements_text(x.e->'value') v
			                              WHERE x.e->>'rule_id' <> $1 AND x.e->>'effect' = 'tags'), '{}'::text[]),
			    attrs_derived = COALESCE((SELECT jsonb_object_agg(kv.k, kv.val ORDER BY x.n)
			                              FROM jsonb_array_elements(enriched_by) WITH ORDINALITY x(e, n)
			                              CROSS JOIN LATERAL jsonb_each(x.e->'value') kv(k, val)
			                              WHERE x.e->>'rule_id' <> $1 AND x.e->>'effect' = 'attrs'), '{}'::jsonb),
			    owner_derived = COALESCE((SELECT x.e->'value' #>> '{}'
			                              FROM jsonb_array_elements(enriched_by) WITH ORDINALITY x(e, n)
			                              WHERE x.e->>'rule_id' <> $1 AND x.e->>'effect' = 'owner'
			                              ORDER BY x.n LIMIT 1), ''),
			    enriched_by = COALESCE((SELECT jsonb_agg(x.e ORDER BY x.n)
			                              FROM jsonb_array_elements(enriched_by) WITH ORDINALITY x(e, n)
			                              WHERE x.e->>'rule_id' <> $1), '[]'::jsonb),
			    updated_at = now()
			WHERE enriched_by @> jsonb_build_array(jsonb_build_object('rule_id', $1::text))
			RETURNING id::text`, rid)
		if err != nil {
			return err
		}
		for rows.Next() {
			var ciID string
			if err := rows.Scan(&ciID); err != nil {
				rows.Close()
				return err
			}
			cis = append(cis, ciID)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		return appendAudit(ctx, tx, actor, AuditEvent{Action: "enrichment_rule.delete",
			ObjectType: "enrichment_rule", ObjectID: rid, Details: map[string]any{"name": name, "cis": cis}})
	})
}

// ApplyDerived ------------------------------------------------------------------

// CIDeriveRule says which rule derived what on a CI. Effect names the part
// of the rule's effects the derived value came from: tags, attrs or owner.
// Value is what the rule contributed for that effect: the tag list, the
// attribute object, or the owner string.
type CIDeriveRule struct {
	RuleID   string          `json:"rule_id"`
	RuleName string          `json:"rule_name"`
	Effect   string          `json:"effect"`
	Value    json.RawMessage `json:"value"`
}

// CIDerive is what the evaluator derived for one CI.
type CIDerive struct {
	CIID  string
	Tags  []string
	Attrs map[string]any
	Owner string
	Rules []CIDeriveRule
}

// ApplyDerived writes the derived metadata of every CI in one transaction.
// A CI whose derived values already match is left alone — not locked, not
// written, no updated_at bump, no audit row — so a runner can apply every CI
// every run without churning the database. A CI that doesn't exist is
// skipped silently. ci.tags, ci.attrs and ci.owner are the manual values and
// are never written.
//
// The changed CIs are locked first, in id order, and audited last:
// appendAudit takes a transaction-wide lock that UpdateCI takes while holding
// its CI row, so locking another CI row after the first audit could deadlock.
func (s *Store) ApplyDerived(ctx context.Context, actor Actor, derives []CIDerive) error {
	if len(derives) == 0 {
		return nil
	}
	type row struct {
		ID    string         `json:"id"`
		Tags  []string       `json:"tags"`
		Attrs map[string]any `json:"attrs"`
		Owner string         `json:"owner"`
		Prov  []CIDeriveRule `json:"prov"`
	}
	// A CI listed twice takes its last derive, as when rows were applied in turn.
	byID := make(map[string]CIDerive, len(derives))
	batch := make([]row, 0, len(derives))
	for i := len(derives) - 1; i >= 0; i-- {
		d := derives[i]
		// Only a canonical (lowercase) uuid names a CI. Anything else matches
		// none, and leaving it out keeps it from failing the batch's uuid cast.
		if !uuidRe.MatchString(d.CIID) || strings.ToLower(d.CIID) != d.CIID {
			continue
		}
		if _, dup := byID[d.CIID]; dup {
			continue
		}
		byID[d.CIID] = d
		batch = append(batch, row{d.CIID, nonNil(d.Tags), nonNilAny(d.Attrs), d.Owner, nonNilSlice(d.Rules)})
	}
	if len(batch) == 0 {
		return nil
	}
	raw, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	const derived = `WITH d AS (
		SELECT d.id, ARRAY(SELECT t FROM jsonb_array_elements_text(d.tags) WITH ORDINALITY x(t, n) ORDER BY n) AS tags,
		       d.attrs, d.owner, d.prov
		FROM jsonb_to_recordset($1::jsonb) AS d(id uuid, tags jsonb, attrs jsonb, owner text, prov jsonb)) `
	return s.tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, derived+`
			SELECT ci.id::text FROM ci JOIN d ON ci.id = d.id
			WHERE (ci.tags_derived, ci.attrs_derived, ci.owner_derived, ci.enriched_by)
			      IS DISTINCT FROM (d.tags, d.attrs, d.owner, d.prov)
			ORDER BY ci.id FOR UPDATE OF ci`, string(raw))
		if err != nil {
			return mapErr(err)
		}
		var changed []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			changed = append(changed, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(changed) == 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, derived+`
			UPDATE ci SET tags_derived = d.tags, attrs_derived = d.attrs, owner_derived = d.owner,
			              enriched_by = d.prov, updated_at = now()
			FROM d WHERE ci.id = d.id AND ci.id = ANY($2::uuid[])`, string(raw), pq.Array(changed)); err != nil {
			return mapErr(err)
		}
		for _, id := range changed {
			d := byID[id]
			if err := appendAudit(ctx, tx, actor, AuditEvent{Action: "enrichment.apply",
				ObjectType: "ci", ObjectID: d.CIID,
				Details: map[string]any{"rules": d.Rules, "tags": d.Tags, "attrs": d.Attrs, "owner": d.Owner}}); err != nil {
				return err
			}
		}
		return nil
	})
}
