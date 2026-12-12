-- Credentials belong to the account. Threads and their disclosure scopes
-- belong to one organization. A provider never owns a Kubeify credential.
CREATE TABLE ai_settings (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('openrouter', 'openai_compatible')),
    base_url TEXT,
    model TEXT NOT NULL,
    api_key BYTEA,
    CHECK ((provider = 'openrouter') = (base_url IS NULL))
);

CREATE TABLE ai_chats (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    read_scope JSONB NOT NULL,
    messages JSONB NOT NULL CHECK (jsonb_typeof(messages) = 'array'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ai_chats_org_recent ON ai_chats (org_id, updated_at DESC, id);
CREATE INDEX ai_chats_owner_recent ON ai_chats (owner_id, org_id, updated_at DESC, id);
