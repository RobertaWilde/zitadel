package pgstore

import (
	"context"
	"errors"

	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding"
	"github.com/zitadel/zitadel/backend/v3/storage/database"
)

// PasskeyCredentialLookup adapts the existing WebAuthn/passkey credential
// table `zitadel.user_passkeys` to the devicebinding.CredentialLookup port.
//
// The binding credential_id is the passkey token_id (the primary key together
// with instance_id). In the relational model credential removal is the
// revocation path (passkey rows are deleted when a credential is removed),
// so a missing credential is reported as CredentialStatusRevoked. An
// operational revocation status table can be wired behind the same interface
// if explicit revoked tombstones are introduced later.
type PasskeyCredentialLookup struct {
	pool database.Pool
}

// NewPasskeyCredentialLookup creates a credential lookup backed by
// zitadel.user_passkeys.
func NewPasskeyCredentialLookup(pool database.Pool) *PasskeyCredentialLookup {
	return &PasskeyCredentialLookup{pool: pool}
}

var _ devicebinding.CredentialLookup = (*PasskeyCredentialLookup)(nil)

// GetCredential implements [devicebinding.CredentialLookup].
func (l *PasskeyCredentialLookup) GetCredential(ctx context.Context, instanceID, credentialID string) (*devicebinding.Credential, error) {
	var userID string
	err := l.pool.QueryRow(ctx, `
		SELECT user_id
		FROM zitadel.user_passkeys
		WHERE instance_id = $1 AND token_id = $2`,
		instanceID, credentialID,
	).Scan(&userID)
	if err != nil {
		var noRow *database.NoRowFoundError
		if errors.As(err, &noRow) {
			return &devicebinding.Credential{
				InstanceID: instanceID,
				ID:         credentialID,
				Status:     devicebinding.CredentialStatusRevoked,
			}, nil
		}
		return nil, err
	}
	return &devicebinding.Credential{
		InstanceID: instanceID,
		ID:         credentialID,
		UserID:     userID,
		Status:     devicebinding.CredentialStatusActive,
	}, nil
}
