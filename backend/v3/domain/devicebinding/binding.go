package devicebinding

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

// Migration roles distinguish the two rows of a migration pair.
const (
	// RoleOld marks the binding of the device being replaced.
	RoleOld = "old"
	// RoleNew marks the binding of the replacement device.
	RoleNew = "new"
)

// Binding is one row of the `device_bindings` table.
//
// The required record tuple is represented by Fingerprint (device
// fingerprint), UserID (user), CredentialID (credential), State (status)
// and EffectiveAt (moment the current state became effective).
type Binding struct {
	// ID is the primary key within an instance.
	ID string `json:"id" db:"id"`
	// InstanceID is the ZITADEL instance (tenant) the binding belongs to.
	InstanceID string `json:"instance_id" db:"instance_id"`
	// Fingerprint is the stable device fingerprint, using the same
	// identifier space as session UserAgent.FingerprintID.
	Fingerprint string `json:"fingerprint" db:"fingerprint"`
	// UserID is the owner of the device binding.
	UserID string `json:"user_id" db:"user_id"`
	// CredentialID references the credential that authenticates the device
	// (e.g. zitadel.user_passkeys.token_id).
	CredentialID string `json:"credential_id" db:"credential_id"`
	// State is the lifecycle state of the binding.
	State State `json:"state" db:"state"`
	// EffectiveAt is the moment the binding entered its current state.
	// For StateActive rows this is the binding effective time.
	EffectiveAt time.Time `json:"effective_at" db:"effective_at"`
	// MigrationID groups the old and new rows of one device migration.
	MigrationID string `json:"migration_id,omitempty" db:"migration_id"`
	// MigrationRole is RoleOld or RoleNew for migration rows, empty for
	// standalone bindings.
	MigrationRole string `json:"migration_role,omitempty" db:"migration_role"`
	// Version is the optimistic concurrency version, bumped on every CAS
	// transition.
	Version int64 `json:"version" db:"version"`
	// Reason records why the current state was entered (audit/debug).
	Reason string `json:"reason,omitempty" db:"reason"`
	// CreatedAt is the row creation time.
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	// UpdatedAt is the last mutation time.
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
}

// Clone returns a deep-ish copy so callers cannot mutate store internals.
func (b *Binding) Clone() *Binding {
	if b == nil {
		return nil
	}
	cp := *b
	return &cp
}

// Validate checks the structurally required fields of a binding.
func (b *Binding) Validate() error {
	if b == nil {
		return fmt.Errorf("%w: binding is nil", ErrInvalidBinding)
	}
	if b.InstanceID == "" {
		return fmt.Errorf("%w: instance_id is required", ErrInvalidBinding)
	}
	if b.Fingerprint == "" {
		return fmt.Errorf("%w: fingerprint is required", ErrInvalidBinding)
	}
	if b.UserID == "" {
		return fmt.Errorf("%w: user_id is required", ErrInvalidBinding)
	}
	if b.CredentialID == "" {
		return fmt.Errorf("%w: credential_id is required", ErrInvalidBinding)
	}
	if b.EffectiveAt.IsZero() {
		return fmt.Errorf("%w: effective_at is required", ErrInvalidBinding)
	}
	if b.Version <= 0 {
		return fmt.Errorf("%w: version must be positive", ErrInvalidBinding)
	}
	if _, err := ParseState(b.State.String()); err != nil {
		return err
	}
	if b.MigrationRole != "" && b.MigrationRole != RoleOld && b.MigrationRole != RoleNew {
		return fmt.Errorf("%w: invalid migration_role %q", ErrInvalidBinding, b.MigrationRole)
	}
	if b.MigrationRole != "" && b.MigrationID == "" {
		return fmt.Errorf("%w: migration_role requires migration_id", ErrInvalidBinding)
	}
	return nil
}

// Cursor is the keyset pagination position ordered by (effective_at, id).
type Cursor struct {
	EffectiveAt time.Time `json:"effective_at"`
	ID          string    `json:"id"`
}

// Encode encodes the cursor into an opaque string.
func (c Cursor) Encode() string {
	if c.ID == "" && c.EffectiveAt.IsZero() {
		return ""
	}
	raw, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// DecodeCursor decodes a cursor produced by [Cursor.Encode].
func DecodeCursor(encoded string) (Cursor, error) {
	var cursor Cursor
	if encoded == "" {
		return cursor, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return cursor, fmt.Errorf("devicebinding: invalid cursor: %w", err)
	}
	if err := json.Unmarshal(raw, &cursor); err != nil {
		return cursor, fmt.Errorf("devicebinding: invalid cursor payload: %w", err)
	}
	return cursor, nil
}

// Repository is the persistence port for device bindings.
//
// Implementations must enforce the uniqueness invariants
// (active per credential, active per user, live per fingerprint) and
// return errors wrapping the package sentinels on violation. CAS operations
// are atomic and return the number of affected rows (0 means the expected
// version/state no longer matches).
type Repository interface {
	// Insert persists a new binding.
	Insert(ctx context.Context, binding *Binding) error
	// Get returns the binding with the given id within an instance.
	Get(ctx context.Context, instanceID, id string) (*Binding, error)
	// GetActiveByUser returns the single active binding of a user.
	GetActiveByUser(ctx context.Context, instanceID, userID string) (*Binding, error)
	// GetActiveByCredential returns the active binding of a credential.
	GetActiveByCredential(ctx context.Context, instanceID, credentialID string) (*Binding, error)
	// FindLiveByFingerprint returns the non-terminal binding of a device
	// fingerprint, if any.
	FindLiveByFingerprint(ctx context.Context, instanceID, fingerprint string) (*Binding, error)
	// FindMigrationByUser returns the non-terminal migration rows of a user
	// (the in-flight migration pair), if any.
	FindMigrationByUser(ctx context.Context, instanceID, userID string) ([]*Binding, error)
	// ListByMigration returns all rows of one migration pair.
	ListByMigration(ctx context.Context, instanceID, migrationID string) ([]*Binding, error)
	// ListByCredential returns all bindings referencing a credential.
	ListByCredential(ctx context.Context, instanceID, credentialID string) ([]*Binding, error)
	// CAS atomically transitions a binding from one of fromStates to to when
	// its version equals expectVersion. It bumps the version and stamps
	// effectiveAt/reason.
	CAS(ctx context.Context, instanceID, id string, expectVersion int64, fromStates []State, to State, effectiveAt time.Time, reason string) (*Binding, int64, error)
	// AttachMigration links an existing binding row to a migration pair and
	// records its role (RoleOld/RoleNew). Used for the old side whose state
	// transition and migration linkage happen in the same transaction.
	AttachMigration(ctx context.Context, instanceID, id, migrationID, role string) error
	// ListByCursor pages bindings ordered by (effective_at, id). An empty
	// cursor starts at the beginning.
	ListByCursor(ctx context.Context, instanceID string, cursor Cursor, limit int) ([]*Binding, Cursor, error)
}

// Store is a [Repository] with an atomic transaction boundary. The function
// passed to WithTransaction receives a repository bound to the transaction.
type Store interface {
	Repository
	WithTransaction(ctx context.Context, fn func(tx Repository) error) error
}

// CredentialStatus is the lifecycle status of a referenced credential.
type CredentialStatus uint8

const (
	// CredentialStatusUnknown means the lookup could not determine status.
	CredentialStatusUnknown CredentialStatus = iota
	// CredentialStatusActive means the credential exists and is usable.
	CredentialStatusActive
	// CredentialStatusRevoked means the credential was revoked/removed.
	CredentialStatusRevoked
)

// Credential is the minimal credential view required by the binding flow.
type Credential struct {
	InstanceID string
	ID         string
	UserID     string
	Status     CredentialStatus
}

// CredentialLookup resolves credential status. Production adapters back this
// with the credential tables (e.g. zitadel.user_passkeys).
type CredentialLookup interface {
	GetCredential(ctx context.Context, instanceID, credentialID string) (*Credential, error)
}

// CredentialLookupFunc adapts a function to a [CredentialLookup].
type CredentialLookupFunc func(ctx context.Context, instanceID, credentialID string) (*Credential, error)

// GetCredential implements [CredentialLookup].
func (f CredentialLookupFunc) GetCredential(ctx context.Context, instanceID, credentialID string) (*Credential, error) {
	return f(ctx, instanceID, credentialID)
}
