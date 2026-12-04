CREATE TYPE zitadel.device_binding_state AS ENUM (
    'active',
    'old_pending_unbind',
    'new_pending_confirm',
    'dual_conflict',
    'unbound',
    'revoked'
);

-- Device bindings connect a device fingerprint, a user and the credential
-- (e.g. zitadel.user_passkeys.token_id) that authenticates the device.
--
-- The table records the required tuple (fingerprint, user_id, credential_id,
-- state, effective_at). The migration state machine lives in
-- backend/v3/domain/devicebinding.
CREATE TABLE zitadel.device_bindings
(
    id              TEXT                        NOT NULL CHECK ( id <> '' ),
    instance_id     TEXT                        NOT NULL CHECK ( instance_id <> '' ),
    fingerprint     TEXT                        NOT NULL CHECK ( fingerprint <> '' ),
    user_id         TEXT                        NOT NULL CHECK ( user_id <> '' ),
    credential_id   TEXT                        NOT NULL CHECK ( credential_id <> '' ),
    state           zitadel.device_binding_state NOT NULL DEFAULT 'active',
    effective_at    TIMESTAMPTZ                 NOT NULL DEFAULT NOW(),
    migration_id    TEXT                        NOT NULL DEFAULT '',
    migration_role  TEXT                        NOT NULL DEFAULT '' CHECK ( migration_role IN ('', 'old', 'new') ),
    version         BIGINT                      NOT NULL DEFAULT 1 CHECK ( version > 0 ),
    reason          TEXT                        NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ                 NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ                 NOT NULL DEFAULT NOW(),

    PRIMARY KEY (instance_id, id)
);

-- Same credential may have at most one effective (active) binding.
CREATE UNIQUE INDEX ux_device_bindings_active_credential
    ON zitadel.device_bindings (instance_id, credential_id)
    WHERE state = 'active';

-- A user has at most one current device binding; migration pairs keep the
-- old/new rows in non-active states until cut-over.
CREATE UNIQUE INDEX ux_device_bindings_active_user
    ON zitadel.device_bindings (instance_id, user_id)
    WHERE state = 'active';

-- A device fingerprint has at most one live (non-terminal) binding, which
-- makes repeated bind requests of the same device safe under retries.
CREATE UNIQUE INDEX ux_device_bindings_live_fingerprint
    ON zitadel.device_bindings (instance_id, fingerprint)
    WHERE state IN ('active', 'old_pending_unbind', 'new_pending_confirm', 'dual_conflict');

-- Migration sweep: state-filtered scan with keyset ordering on effective_at.
-- This is the index backing the 100k-bindings / 500ms migration scan.
CREATE INDEX idx_device_bindings_migration_scan
    ON zitadel.device_bindings (instance_id, state, effective_at, id);

-- Full-table keyset sweep ordered by effective time.
CREATE INDEX idx_device_bindings_effective_at
    ON zitadel.device_bindings (instance_id, effective_at, id);

-- Migration pair lookup.
CREATE INDEX idx_device_bindings_migration
    ON zitadel.device_bindings (instance_id, migration_id)
    WHERE migration_id <> '';

-- Credential revocation reconciliation.
CREATE INDEX idx_device_bindings_credential
    ON zitadel.device_bindings (instance_id, credential_id);

CREATE TRIGGER trigger_set_updated_at
    BEFORE UPDATE
    ON zitadel.device_bindings
    FOR EACH ROW
    WHEN (NEW.updated_at IS NULL)
EXECUTE FUNCTION zitadel.set_updated_at();
