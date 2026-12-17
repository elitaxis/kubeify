-- The last webhook URL Kubeify itself gave GitHub for the app (the one the
-- manifest registered, or one it changed GitHub's to) or found there as
-- its own. At start-up Kubeify changes GitHub's URL only when it is this
-- one, so an owner's relay or proxy (even one keeping Kubeify's path) is
-- never replaced without an admin asking (n84). A failed or foreign check
-- keeps it. NULL: none known (apps from before 1.4.6 until a check finds
-- GitHub on Kubeify's URL).
--
-- Expand-only: a new nullable column the previous release never reads.
ALTER TABLE github_app_webhook_sync ADD COLUMN own_url TEXT;
