-- Indexes for queries that ran often and scanned (docs/data-model.md).
-- The migration runs in a transaction, so they are built without
-- CONCURRENTLY; each table stays locked against writes until the whole
-- migration commits, which on a large install is a slower first start.

-- Deleting a CI cascades to the relationships pointing at it, and a CI's
-- page lists relationships by either end; (from_ci, ...) only covers one.
CREATE INDEX IF NOT EXISTS ci_relationship_to_idx ON ci_relationship (to_ci);

-- The rollup reads raw samples by time alone every five minutes; the key
-- leads with the series. Samples arrive in time order, which BRIN suits.
-- Created on the parent, it is created on every partition, future ones too.
CREATE INDEX IF NOT EXISTS metric_raw_ts_brin ON metric_raw USING brin (ts) WITH (pages_per_range = 32);

-- Alert rules read the latest filesystem readings by kind and name across
-- every host; the unique key leads with the host.
CREATE INDEX IF NOT EXISTS metric_series_kind_name_idx ON metric_series (kind, name);

-- The notifier checks, for each due message, for an earlier one of its
-- channel still waiting for a retry.
CREATE INDEX IF NOT EXISTS notification_channel_pending_idx ON notification (channel_id, id)
    WHERE sent_at IS NULL AND next_at IS NOT NULL;
-- The hourly purge deletes old messages by age.
CREATE INDEX IF NOT EXISTS notification_created_idx ON notification (created_at);

-- The unplanned change rule reads recent history, and retention deletes
-- entries older than a year.
CREATE INDEX IF NOT EXISTS ci_history_at_idx ON ci_history (at);

-- The jobs list sorts by queue time, newest first.
CREATE INDEX IF NOT EXISTS job_queued_idx ON job (queued_at DESC);

-- Retention deletes the output of jobs that ended over six months ago.
CREATE INDEX IF NOT EXISTS job_finished_idx ON job (finished_at) WHERE finished_at IS NOT NULL;
