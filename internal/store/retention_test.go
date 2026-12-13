package store_test

import (
	"testing"
	"time"

	"github.com/jw6ventures/baseline/internal/action"
	"github.com/jw6ventures/baseline/internal/store"
)

// Retention deletes history past a year and the output of jobs that ended
// over six months ago, and nothing newer. An old hardware entry whose alert
// is open stays: the alert would resolve without it.
func TestPurgeHistory(t *testing.T) {
	s := newTestStore(t)
	h := host(t, s, 1)
	ann := user(t, s, "ann")
	if _, err := s.DB().Exec(`
		INSERT INTO ci_history (ci_id, actor, section, diff, at) VALUES
		    ($1, 'system', 'retention-old', '{}', now() - interval '400 days'),
		    ($1, 'system', 'retention-new', '{}', now() - interval '300 days')`, h.HostID); err != nil {
		t.Fatal(err)
	}
	var openHW, resolvedHW int64
	for _, hw := range []struct {
		id    *int64
		state string
	}{{&openHW, "firing"}, {&resolvedHW, "resolved"}} {
		if err := s.DB().QueryRow(`
			INSERT INTO ci_history (ci_id, actor, section, diff, at)
			VALUES ($1, 'agent:x', 'hardware', '{}', now() - interval '400 days') RETURNING id`, h.HostID).Scan(hw.id); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB().Exec(`
			INSERT INTO alert (rule_id, ci_id, key, severity, state)
			VALUES ((SELECT id FROM alert_rule LIMIT 1), $1, 'hardware:' || $2, 'critical', $3)`,
			h.HostID, *hw.id, hw.state); err != nil {
			t.Fatal(err)
		}
	}
	var jobIDs []string
	for _, ended := range []string{"200 days", "100 days"} {
		c, err := s.CreateChange(ctx, ann, store.NewChange{Title: ended, Risk: action.Low,
			Steps: []store.PlanStep{step(t, action.ServiceRestart, action.UnitParams{Unit: "a"}, h.HostID)}})
		if err != nil {
			t.Fatal(err)
		}
		j := jobs(t, s, c.ID)[0]
		if _, err := s.AppendJobOutput(ctx, h.HostID, j.ID, 1, "stdout", "hello"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.DB().Exec(`UPDATE job SET state = 'succeeded', finished_at = now() - $2::interval WHERE id = $1`,
			j.ID, ended); err != nil {
			t.Fatal(err)
		}
		jobIDs = append(jobIDs, j.ID)
	}
	// A job still queued keeps its output whatever its age.
	c, _ := s.CreateChange(ctx, ann, store.NewChange{Title: "open", Risk: action.Low,
		Steps: []store.PlanStep{step(t, action.ServiceRestart, action.UnitParams{Unit: "b"}, h.HostID)}})
	open := jobs(t, s, c.ID)[0]
	s.AppendJobOutput(ctx, h.HostID, open.ID, 1, "stdout", "hi")
	jobIDs = append(jobIDs, open.ID)

	n, err := s.PurgeHistory(ctx, time.Now())
	if err != nil || n != 3 {
		t.Fatalf("purge = %d, %v; want 3", n, err)
	}
	var sections []string
	rows, _ := s.DB().Query(`SELECT section FROM ci_history WHERE section LIKE 'retention-%' OR id IN ($1, $2) ORDER BY id`,
		openHW, resolvedHW)
	for rows.Next() {
		var sec string
		rows.Scan(&sec)
		sections = append(sections, sec)
	}
	rows.Close()
	if len(sections) != 2 || sections[0] != "retention-new" || sections[1] != "hardware" {
		t.Fatalf("history left: %v", sections)
	}
	var kept int64
	if err := s.DB().QueryRow(`SELECT id FROM ci_history WHERE id IN ($1, $2)`, openHW, resolvedHW).Scan(&kept); err != nil || kept != openHW {
		t.Fatalf("hardware entry left: %d, %v; want %d (open alert), not %d", kept, err, openHW, resolvedHW)
	}
	for i, want := range []int{0, 1, 1} {
		out, err := s.JobOutput(ctx, jobIDs[i], 0, 10)
		if err != nil || len(out) != want {
			t.Fatalf("job %d output: %d chunks, %v; want %d", i, len(out), err, want)
		}
	}
}
