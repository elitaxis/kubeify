-- The current restore test of a backup: the ID of the job queued for it.
-- Each test's agent command is keyed by it
-- (`backup-restore-test:<backup>:<run>`), so testing the same backup
-- again on the same server dispatches a new command instead of returning
-- the last test's finished one, and the scheduler's sweep and a re-run of
-- the job find the command of the current test only. Older releases never
-- set it (their commands are keyed `backup-restore-test:<backup>`).
ALTER TABLE backups ADD COLUMN restore_test_run UUID;
