-- What each control-plane instance's release understands (n88, council
-- round 2): this release writes `build_only_marker` (build-only
-- deployments stored as `restart` + `config.build_only`, `deploy.upload`
-- jobs). Releases before it never write the column (NULL), so while one of
-- them is live (a rolling upgrade, or after a rollback of the control
-- plane) `kubeify build` refuses new uploads (`upload_needs_upgrade`).
-- Nullable, no default: the previous release's upsert leaves it alone.
ALTER TABLE control_plane_instances ADD COLUMN features TEXT[];
