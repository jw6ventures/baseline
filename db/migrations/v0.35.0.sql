-- Changes that stack several actions, such as running a script and then
-- updating a Compose stack (docs/change-management.md §2.2). Each action is
-- a stage, numbered from 0: a job waits until every job of its change in an
-- earlier stage has ended, and is skipped when one on its host didn't
-- succeed. Changes of one action have every job in stage 0.
ALTER TABLE job ADD COLUMN IF NOT EXISTS stage int NOT NULL DEFAULT 0;
