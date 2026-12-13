package store

import (
	"context"

	"github.com/lib/pq"
)

// HostGroups maps every host, revoked ones included, to its host group IDs:
// what scheduling needs to see which windows and freezes cover a host,
// without the per-host counts of ListHosts. Hosts in no group map to none,
// as global windows and freezes still cover them.
func (s *Store) HostGroups(ctx context.Context) (map[string][]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT h.ci_id::text, ARRAY(SELECT m.group_id::text FROM host_group_member m WHERE m.ci_id = h.ci_id)
		FROM host h`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var id string
		var groups []string
		if err := rows.Scan(&id, pq.Array(&groups)); err != nil {
			return nil, err
		}
		out[id] = groups
	}
	return out, rows.Err()
}

// ScheduledStacks returns the CI IDs of the stacks whose updates the
// scheduler starts: ones that update themselves or are in an enabled patch
// group. Nothing else is worth reading update groups for.
func (s *Store) ScheduledStacks(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT s.ci_id::text FROM compose_stack s
		WHERE s.auto_update OR EXISTS (SELECT 1 FROM patch_group g WHERE g.enabled AND s.ci_id = ANY(g.stacks))`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
