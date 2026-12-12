-- kubeify:phase=contract
-- Once no previous release runs, Cloudflare DNS providers no longer exist
-- (`20280201120001`): the mirror trigger of `20280220120000` goes.
DROP TRIGGER IF EXISTS kubeify_cloudflare_provider_mirror ON dns_providers;
DROP FUNCTION IF EXISTS kubeify_cloudflare_provider_mirror();
