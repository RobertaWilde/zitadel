CREATE TYPE zitadel.invite_link_state AS ENUM (
    'active'
    , 'revoked'
    , 'expired'
    , 'redeemed'
);

CREATE TABLE zitadel.invite_links (
    instance_id TEXT NOT NULL
    , id TEXT NOT NULL CHECK (id <> '')
    , token_hash TEXT NOT NULL CHECK (token_hash <> '')
    -- The binding tuple: email, organization (tenant) and role keys.
    , organization_id TEXT
    , email TEXT NOT NULL CHECK (email <> '')
    , role_keys TEXT[] NOT NULL CHECK (cardinality(role_keys) > 0)
    , expires_at TIMESTAMPTZ NOT NULL
    , state zitadel.invite_link_state NOT NULL DEFAULT 'active'

    , created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    , updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    , revoked_at TIMESTAMPTZ
    , redeemed_at TIMESTAMPTZ
    , redeemed_by_user_id TEXT

    , PRIMARY KEY (instance_id, id)
    , UNIQUE (instance_id, token_hash)
    , FOREIGN KEY (instance_id) REFERENCES zitadel.instances(id) ON DELETE CASCADE
    -- Keep the audit record if the tenant is deleted. The invite becomes unusable
    -- because organization_id is set to NULL and redemption rejects the missing tenant.
    , FOREIGN KEY (instance_id, organization_id) REFERENCES zitadel.organizations(instance_id, id) ON DELETE SET NULL (organization_id)
);

-- Token redemption always performs a single indexed lookup, independent of the table size.
CREATE UNIQUE INDEX idx_invite_links_token_hash ON zitadel.invite_links (instance_id, token_hash);
-- Supports administrative listing/revocation and case-insensitive email lookups.
CREATE INDEX idx_invite_links_organization_email ON zitadel.invite_links (instance_id, organization_id, lower(email));
CREATE INDEX idx_invite_links_email_lower ON zitadel.invite_links (lower(email));
-- Supports expiry cleanup and state based listings.
CREATE INDEX idx_invite_links_state_expires_at ON zitadel.invite_links (state, expires_at);

CREATE OR REPLACE TRIGGER trigger_set_updated_at
BEFORE UPDATE ON zitadel.invite_links
FOR EACH ROW
WHEN (NEW.updated_at IS NULL)
EXECUTE FUNCTION zitadel.set_updated_at();
