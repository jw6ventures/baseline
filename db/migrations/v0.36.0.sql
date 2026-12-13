-- CMDB enrichment rules (docs/data-model.md): user-defined rules derive
-- metadata on CIs — tags, attributes, an owner — from what's already on
-- them. ci.tags, ci.attrs and ci.owner stay what discovery or a hand edit
-- put there and enrichment never writes them: derived values land in the
-- new *_derived columns, and enriched_by records which rules derived each
-- CI's values, so a list page can show provenance and the derived values
-- can be dropped again by removing their rule.
CREATE TABLE IF NOT EXISTS enrichment_rule (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    enabled     bool NOT NULL DEFAULT true,
    position    int NOT NULL DEFAULT 0,
    condition   jsonb NOT NULL,
    effects     jsonb NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Derived metadata, kept apart from the manual columns above. enriched_by
-- holds one entry per rule that derived something on the CI:
-- [{"rule_id": ..., "rule_name": ..., "effect": ...}].
ALTER TABLE ci ADD COLUMN IF NOT EXISTS tags_derived  text[]  NOT NULL DEFAULT '{}';
ALTER TABLE ci ADD COLUMN IF NOT EXISTS attrs_derived jsonb   NOT NULL DEFAULT '{}';
ALTER TABLE ci ADD COLUMN IF NOT EXISTS owner_derived text    NOT NULL DEFAULT '';
ALTER TABLE ci ADD COLUMN IF NOT EXISTS enriched_by   jsonb   NOT NULL DEFAULT '[]';
