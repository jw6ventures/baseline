package store

import (
	"context"
	"time"
)

// retentionBatch caps one delete statement, so the first purge of a large
// table doesn't hold its locks and write its WAL in one go.
const retentionBatch = 10000

// PurgeHistory deletes change history older than a year and the output of
// jobs that ended more than six months before now (the jobs stay), and
// returns how many rows it removed. Hardware entries an open alert is about
// are kept: the alert holds only while its entry exists.
func (s *Store) PurgeHistory(ctx context.Context, now time.Time) (int64, error) {
	history, err := s.deleteBatched(ctx, `
		DELETE FROM ci_history WHERE id IN (
			SELECT x.id FROM ci_history x
			WHERE x.at < $1
			  AND NOT (x.section = 'hardware' AND EXISTS (
			      SELECT 1 FROM alert a WHERE a.ci_id = x.ci_id AND a.key = 'hardware:' || x.id AND a.state <> 'resolved'))
			LIMIT $2)`,
		now.AddDate(-1, 0, 0))
	if err != nil {
		return history, err
	}
	output, err := s.deleteBatched(ctx, `
		DELETE FROM job_output WHERE id IN (
			SELECT o.id FROM job j JOIN job_output o ON o.job_id = j.id WHERE j.finished_at < $1 LIMIT $2)`,
		now.AddDate(0, -6, 0))
	return history + output, err
}

// deleteBatched runs query, a DELETE taking a cutoff ($1) and a batch size
// ($2), until a batch comes up short.
func (s *Store) deleteBatched(ctx context.Context, query string, before time.Time) (int64, error) {
	var total int64
	for {
		res, err := s.db.ExecContext(ctx, query, before, retentionBatch)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < retentionBatch {
			return total, nil
		}
	}
}
