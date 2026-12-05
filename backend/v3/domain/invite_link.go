package domain

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/zitadel/zitadel/backend/v3/storage/database"
	"github.com/zitadel/zitadel/internal/zerrors"
)

// InviteLinkState is the lifecycle state of an invite link.
// The states are persisted as the zitadel.invite_link_state PostgreSQL enum.
type InviteLinkState string

const (
	InviteLinkStateUnspecified InviteLinkState = ""
	InviteLinkStateActive      InviteLinkState = "active"
	InviteLinkStateRevoked     InviteLinkState = "revoked"
	InviteLinkStateExpired     InviteLinkState = "expired"
	InviteLinkStateRedeemed    InviteLinkState = "redeemed"
)

func (s InviteLinkState) String() string {
	return string(s)
}

func (s InviteLinkState) Valid() bool {
	switch s {
	case InviteLinkStateActive, InviteLinkStateRevoked, InviteLinkStateExpired, InviteLinkStateRedeemed:
		return true
	default:
		return false
	}
}

// Scan implements [database/sql.Scanner].
func (s *InviteLinkState) Scan(value any) error {
	if value == nil {
		*s = InviteLinkStateUnspecified
		return nil
	}

	var str string
	switch v := value.(type) {
	case string:
		str = v
	case []byte:
		str = string(v)
	case fmt.Stringer:
		str = v.String()
	default:
		return fmt.Errorf("invalid value of InviteLinkState: %[1]T(%[1]v)", value)
	}

	state := InviteLinkState(strings.ToLower(str))
	if !state.Valid() {
		return fmt.Errorf("%s does not belong to InviteLinkState values", str)
	}
	*s = state
	return nil
}

// Value implements [database/sql/driver.Valuer].
func (s InviteLinkState) Value() (driver.Value, error) {
	return string(s), nil
}

// InviteLinkBinding is the immutable tuple an invite link is bound to:
// the invited email address, the target tenant/organization and the role keys.
type InviteLinkBinding struct {
	Email          string   `json:"email,omitempty"`
	OrganizationID string   `json:"organizationId,omitempty"`
	RoleKeys       []string `json:"roleKeys,omitempty"`
}

// Normalize returns a copy of the binding with canonical email and role keys.
// Email comparison is case-insensitive and role comparison is order-insensitive.
func (b InviteLinkBinding) Normalize() InviteLinkBinding {
	return InviteLinkBinding{
		Email:          NormalizeInviteLinkEmail(b.Email),
		OrganizationID: strings.TrimSpace(b.OrganizationID),
		RoleKeys:       normalizeInviteLinkRoleKeys(b.RoleKeys),
	}
}

// InviteLink is a tokenized invitation bound to an email, an organization and one or more roles.
type InviteLink struct {
	InstanceID string `json:"instanceId,omitempty" db:"instance_id"`
	ID         string `json:"id,omitempty" db:"id"`
	// TokenHash is the SHA-256 hash of the token. The plaintext token is never persisted.
	TokenHash string `json:"tokenHash,omitempty" db:"token_hash"`
	// OrganizationID is nil if the bound organization was deleted. In that case
	// redemption is rejected because the tenant binding can no longer be satisfied.
	OrganizationID *string         `json:"organizationId,omitempty" db:"organization_id"`
	Email          string          `json:"email,omitempty" db:"email"`
	RoleKeys       []string        `json:"roleKeys,omitempty" db:"role_keys"`
	ExpiresAt      time.Time       `json:"expiresAt,omitzero" db:"expires_at"`
	State          InviteLinkState `json:"state,omitempty" db:"state"`

	CreatedAt time.Time `json:"createdAt,omitzero" db:"created_at"`
	UpdatedAt time.Time `json:"updatedAt,omitzero" db:"updated_at"`

	RevokedAt        *time.Time `json:"revokedAt,omitzero" db:"revoked_at"`
	RedeemedAt       *time.Time `json:"redeemedAt,omitzero" db:"redeemed_at"`
	RedeemedByUserID *string    `json:"redeemedByUserId,omitempty" db:"redeemed_by_user_id"`
}

// RedeemInviteLink contains everything needed to validate and redeem an invite link.
// TokenHash can be set instead of Token when the caller already hashed the token.
type RedeemInviteLink struct {
	InstanceID string
	Token      string
	TokenHash  string
	Binding    InviteLinkBinding
	// Now is injectable for deterministic tests. When zero, the repository uses time.Now().UTC().
	Now time.Time
	// RedeemedByUserID is optional and recorded for auditing.
	RedeemedByUserID string
}

type inviteLinkColumns interface {
	PrimaryKeyColumns() []database.Column
	InstanceIDColumn() database.Column
	IDColumn() database.Column
	TokenHashColumn() database.Column
	OrganizationIDColumn() database.Column
	EmailColumn() database.Column
	RoleKeysColumn() database.Column
	ExpiresAtColumn() database.Column
	StateColumn() database.Column
	CreatedAtColumn() database.Column
	UpdatedAtColumn() database.Column
	RevokedAtColumn() database.Column
	RedeemedAtColumn() database.Column
	RedeemedByUserIDColumn() database.Column
}

type inviteLinkConditions interface {
	PrimaryKeyCondition(instanceID, inviteLinkID string) database.Condition
	InstanceIDCondition(instanceID string) database.Condition
	IDCondition(inviteLinkID string) database.Condition
	TokenHashCondition(tokenHash string) database.Condition
	OrganizationIDCondition(organizationID string) database.Condition
	EmailCondition(op database.TextOperation, email string) database.Condition
	StateCondition(state InviteLinkState) database.Condition
	ExpiresBeforeCondition(expiresAt time.Time) database.Condition
}

type inviteLinkChanges interface {
	SetState(state InviteLinkState) database.Change
	SetRevokedAt(revokedAt *time.Time) database.Change
	SetRedeemedAt(redeemedAt *time.Time) database.Change
	SetRedeemedByUserID(userID *string) database.Change
	SetUpdatedAt(updatedAt time.Time) database.Change
}

//go:generate mockgen -typed -package domainmock -destination ./mock/invite_link.mock.go . InviteLinkRepository

// InviteLinkRepository persists and validates invite links.
//
// Redeem validates the state, expiry, tenant, email and role binding one by one.
// The repository only looks up a single invite by its indexed token hash, so
// validation cost does not depend on the total number of stored invitations.
type InviteLinkRepository interface {
	Repository

	inviteLinkColumns
	inviteLinkConditions
	inviteLinkChanges

	Get(ctx context.Context, client database.QueryExecutor, opts ...database.QueryOption) (*InviteLink, error)
	List(ctx context.Context, client database.QueryExecutor, opts ...database.QueryOption) ([]*InviteLink, error)
	Create(ctx context.Context, client database.QueryExecutor, invite *InviteLink) error
	Update(ctx context.Context, client database.QueryExecutor, condition database.Condition, changes ...database.Change) (int64, error)
	Delete(ctx context.Context, client database.QueryExecutor, condition database.Condition) (int64, error)

	// Revoke permanently invalidates an invite link. The condition must restrict
	// the primary key columns (instance_id and id).
	Revoke(ctx context.Context, client database.QueryExecutor, condition database.Condition, revokedAt time.Time) (int64, error)

	// Redeem validates all binding dimensions and atomically consumes the invite.
	// Callers should pass a transaction to keep the organization and account checks
	// consistent with the state transition.
	Redeem(ctx context.Context, client database.QueryExecutor, request *RedeemInviteLink) (*InviteLink, error)
}

var (
	// SlugInviteLinkNotFound is returned when no invite matches the token hash.
	SlugInviteLinkNotFound = NewSlug("invite_link", "not_found")
	// SlugInviteLinkRevoked is returned when an invite was revoked.
	SlugInviteLinkRevoked = NewSlug("invite_link", "revoked")
	// SlugInviteLinkExpired is returned when an invite is past its expiry.
	SlugInviteLinkExpired = NewSlug("invite_link", "expired")
	// SlugInviteLinkRedeemed is returned when an invite was already consumed.
	SlugInviteLinkRedeemed = NewSlug("invite_link", "already_redeemed")
	// SlugInviteLinkEmailMismatch is returned when the redeemed email does not match the binding.
	SlugInviteLinkEmailMismatch = NewSlug("invite_link", "email_mismatch")
	// SlugInviteLinkTenantMismatch is returned when the redeemed tenant does not match the binding.
	SlugInviteLinkTenantMismatch = NewSlug("invite_link", "tenant_mismatch")
	// SlugInviteLinkTenantDeleted is returned when the bound tenant no longer exists.
	SlugInviteLinkTenantDeleted = NewSlug("invite_link", "tenant_deleted")
	// SlugInviteLinkRoleMismatch is returned when the redeemed roles do not match the binding.
	SlugInviteLinkRoleMismatch = NewSlug("invite_link", "role_mismatch")
	// SlugInviteLinkAccountExists is returned when an account with the invited email already exists.
	SlugInviteLinkAccountExists = NewSlug("invite_link", "account_exists")
)

var (
	ErrInviteLinkNotFound = func(err error) error {
		return zerrors.CreateZitadelError(zerrors.KindNotFound, err, string(SlugInviteLinkNotFound), "invite link not found", 1)
	}
	ErrInviteLinkRevoked = func(err error) error {
		return zerrors.CreateZitadelError(zerrors.KindPreconditionFailed, err, string(SlugInviteLinkRevoked), "invite link was revoked", 1)
	}
	ErrInviteLinkExpired = func(err error) error {
		return zerrors.CreateZitadelError(zerrors.KindPreconditionFailed, err, string(SlugInviteLinkExpired), "invite link expired", 1)
	}
	ErrInviteLinkRedeemed = func(err error) error {
		return zerrors.CreateZitadelError(zerrors.KindPreconditionFailed, err, string(SlugInviteLinkRedeemed), "invite link was already redeemed", 1)
	}
	ErrInviteLinkEmailMismatch = func(err error) error {
		return zerrors.CreateZitadelError(zerrors.KindPermissionDenied, err, string(SlugInviteLinkEmailMismatch), "invite link email binding mismatch", 1).
			WithDetails(zerrors.ErrorDetailsMap{"field": "email"})
	}
	ErrInviteLinkTenantMismatch = func(err error) error {
		return zerrors.CreateZitadelError(zerrors.KindPermissionDenied, err, string(SlugInviteLinkTenantMismatch), "invite link tenant binding mismatch", 1).
			WithDetails(zerrors.ErrorDetailsMap{"field": "organization_id"})
	}
	ErrInviteLinkTenantDeleted = func(err error) error {
		return zerrors.CreateZitadelError(zerrors.KindPreconditionFailed, err, string(SlugInviteLinkTenantDeleted), "invite link tenant no longer exists", 1).
			WithDetails(zerrors.ErrorDetailsMap{"field": "organization_id"})
	}
	ErrInviteLinkRoleMismatch = func(err error) error {
		return zerrors.CreateZitadelError(zerrors.KindPermissionDenied, err, string(SlugInviteLinkRoleMismatch), "invite link role binding mismatch", 1).
			WithDetails(zerrors.ErrorDetailsMap{"field": "role_keys"})
	}
	ErrInviteLinkAccountExists = func(err error) error {
		return zerrors.CreateZitadelError(zerrors.KindAlreadyExists, err, string(SlugInviteLinkAccountExists), "an account with the invited email already exists", 1)
	}
)

// ValidateBinding validates the invite state, expiry and every binding dimension.
// Each dimension is checked separately so callers can distinguish the exact mismatch.
func (i *InviteLink) ValidateBinding(binding InviteLinkBinding, now time.Time) error {
	if i == nil {
		return ErrInviteLinkNotFound(nil)
	}

	switch i.State {
	case InviteLinkStateActive:
		// continue with the remaining checks below
	case InviteLinkStateRevoked:
		return ErrInviteLinkRevoked(nil)
	case InviteLinkStateExpired:
		return ErrInviteLinkExpired(nil)
	case InviteLinkStateRedeemed:
		return ErrInviteLinkRedeemed(nil)
	default:
		return ErrInviteLinkNotFound(nil)
	}

	if i.ExpiresAt.IsZero() || !i.ExpiresAt.After(now) {
		return ErrInviteLinkExpired(nil)
	}

	// Tenant binding: distinguish a deleted tenant from a mismatched tenant.
	if i.OrganizationID == nil {
		return ErrInviteLinkTenantDeleted(nil)
	}
	if *i.OrganizationID != strings.TrimSpace(binding.OrganizationID) {
		return ErrInviteLinkTenantMismatch(nil)
	}

	// Email binding: compare in canonical form, making the check case-insensitive.
	if NormalizeInviteLinkEmail(i.Email) != NormalizeInviteLinkEmail(binding.Email) {
		return ErrInviteLinkEmailMismatch(nil)
	}

	// Role binding: compare normalized role sets, making the check order-insensitive.
	if !slices.Equal(normalizeInviteLinkRoleKeys(i.RoleKeys), normalizeInviteLinkRoleKeys(binding.RoleKeys)) {
		return ErrInviteLinkRoleMismatch(nil)
	}

	return nil
}

// Validate checks that the invite can be persisted.
func (i *InviteLink) Validate() error {
	if i == nil {
		return ErrInvalidRequest("invite link is required")
	}
	if strings.TrimSpace(i.InstanceID) == "" {
		return ErrInstanceIDMissing()
	}
	if strings.TrimSpace(i.ID) == "" {
		return ErrIDMissing()
	}
	if strings.TrimSpace(i.TokenHash) == "" {
		return ErrInvalidRequest("invite token hash is required")
	}
	if i.OrganizationID == nil || strings.TrimSpace(*i.OrganizationID) == "" {
		return ErrInvalidRequest("organization_id is required")
	}
	if NormalizeInviteLinkEmail(i.Email) == "" {
		return ErrInvalidRequest("email is required")
	}
	if len(normalizeInviteLinkRoleKeys(i.RoleKeys)) == 0 {
		return ErrInvalidRequest("at least one role is required")
	}
	if i.ExpiresAt.IsZero() {
		return ErrInvalidRequest("expires_at is required")
	}
	if i.State != InviteLinkStateUnspecified && !i.State.Valid() {
		return ErrInvalidRequest("invalid invite link state")
	}
	return nil
}

// NormalizeInviteLinkEmail returns the canonical email representation used for
// storage and binding comparison.
func NormalizeInviteLinkEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func normalizeInviteLinkRoleKeys(roleKeys []string) []string {
	normalized := make([]string, 0, len(roleKeys))
	for _, roleKey := range roleKeys {
		roleKey = strings.TrimSpace(roleKey)
		if roleKey != "" {
			normalized = append(normalized, roleKey)
		}
	}
	sort.Strings(normalized)
	return slices.Compact(normalized)
}

// NewInviteLinkToken generates a random URL-safe token and its SHA-256 hash.
// Only the hash should be persisted; the plaintext token is returned to the caller once.
func NewInviteLinkToken() (token, hash string, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("generate invite link token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, HashInviteLinkToken(token), nil
}

// HashInviteLinkToken returns the hex encoded SHA-256 hash of the token.
func HashInviteLinkToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}
