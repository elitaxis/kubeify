-- Origin protection behind Cloudflare (decision n77). Expand-only: new
-- columns with defaults; older servers ignore them.

-- The instance is behind Cloudflare: edges trust `X-Forwarded-For` from
-- Cloudflare's ranges (and read the visitor from it), the panel reads
-- `CF-Connecting-IP` from them, and servers in `auto` restrict 80/443 to
-- Cloudflare when every name they answer is proxied. Off by default.
ALTER TABLE routing_settings
    ADD COLUMN behind_cloudflare BOOLEAN NOT NULL DEFAULT FALSE;

-- Per server: the host firewall lets only Cloudflare reach the edge's
-- public web ports: `auto` (when the instance is behind Cloudflare and
-- every name the server answers is proxied), `on` (always), `off`.
ALTER TABLE servers
    ADD COLUMN cloudflare_only TEXT NOT NULL DEFAULT 'auto'
        CHECK (cloudflare_only IN ('auto', 'on', 'off'));
