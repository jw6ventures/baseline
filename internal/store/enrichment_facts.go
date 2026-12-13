package store

import (
	"context"
	"encoding/json"

	"github.com/lib/pq"
)

// ContainerFacts returns the discovered facts of the given container CIs,
// keyed by CI id, for enrichment conditions to match on: discovery keeps them
// in the container table, not in ci.attrs. Keys are image, engine, state,
// health, compose_project, compose_service and one label.<key> per label;
// empty values are omitted. CIs without a container row are absent.
func (s *Store) ContainerFacts(ctx context.Context, ciIDs []string) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	if len(ciIDs) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT ci_id, image_ref, engine, state, health, compose_project, compose_service, labels
		FROM container WHERE ci_id = ANY($1::uuid[])`, pq.Array(ciIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, image, engine, state, health, project, service string
		var labelsJSON []byte
		if err := rows.Scan(&id, &image, &engine, &state, &health, &project, &service, &labelsJSON); err != nil {
			return nil, err
		}
		var labels map[string]string
		if err := json.Unmarshal(labelsJSON, &labels); err != nil {
			return nil, err
		}
		facts := make(map[string]string, 6+len(labels))
		for k, v := range map[string]string{
			"image": image, "engine": engine, "state": state, "health": health,
			"compose_project": project, "compose_service": service,
		} {
			if v != "" {
				facts[k] = v
			}
		}
		for k, v := range labels {
			if v != "" {
				facts["label."+k] = v
			}
		}
		out[id] = facts
	}
	return out, rows.Err()
}
