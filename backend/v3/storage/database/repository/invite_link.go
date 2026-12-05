package repository

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/zitadel/zitadel/backend/v3/domain"
	"github.com/zitadel/zitadel/backend/v3/storage/database"
)

var _ domain.InviteLinkRepository = (*inviteLink)(nil)

const queryInviteLinkStmt = `SELECT invite_links.instance_id, invite_links.id, invite_links.token_hash` +
	`, invite_links.organization_id, invite_links.email, invite_links.role_keys` +
	`, invite_links.expires_at, invite_links.state, invite_links.created_at, invite_links.updated_at` +
	`, invite_links.revoked_at, invite_links.redeemed_at, invite_links.redeemed_by_user_id` +
	` FROM zitadel.invite_links`

type inviteLink struct{}

// InviteLinkRepository returns the relational invite link repository.
func InviteLinkRepository() domain.InviteLinkRepository {
	return inviteLink{}
}

func (inviteLink) qualifiedTableName() string {
	return "zitadel.invite_links"
}

func (inviteLink) unqualifiedTableName() string {
	return "invite_links"
}

// -------------------------------------------------------------
// repository
// -------------------------------------------------------------

// Get implements [domain.InviteLinkRepository].
func (i inviteLink) Get(ctx context.Context, client database.QueryExecutor, opts ...database.QueryOption) (*domain.InviteLink, error) {
	options := new(database.QueryOpts)
	for _, opt := range opts {
		opt(options)
	}
	if !options.Condition.IsRestrictingColumn(i.InstanceIDColumn()) {
		return nil, database.NewMissingConditionError(i.InstanceIDColumn())
	}

	builder := database.NewStatementBuilder(queryInviteLinkStmt)
	options.Write(builder)
	return getOne[domain.InviteLink](ctx, client, builder)
}

// List implements [domain.InviteLinkRepository].
func (i inviteLink) List(ctx context.Context, client database.QueryExecutor, opts ...database.QueryOption) ([]*domain.InviteLink, error) {
	options := new(database.QueryOpts)
	for _, opt := range opts {
		opt(options)
	}
	if !options.Condition.IsRestrictingColumn(i.InstanceIDColumn()) {
		return nil, database.NewMissingConditionError(i.InstanceIDColumn())
	}

	builder := database.NewStatementBuilder(queryInviteLinkStmt)
	options.Write(builder)
	return getMany[domain.InviteLink](ctx, client, builder)
}

// Create implements [domain.InviteLinkRepository].
func (i inviteLink) Create(ctx context.Context, client database.QueryExecutor, invite *domain.InviteLink) error {
	if err := invite.Validate(); err != nil {
		return err
	}
	if invite.State == domain.InviteLinkStateUnspecified {
		invite.State = domain.InviteLinkStateActive
	}
	invite.Email = domain.NormalizeInviteLinkEmail(invite.Email)
	invite.RoleKeys = normalizeInviteRoleKeys(invite.RoleKeys)

	var (
		builder              database.StatementBuilder
		createdAt, updatedAt any = database.DefaultInstruction, database.DefaultInstruction
	)
	if !invite.CreatedAt.IsZero() {
		createdAt = invite.CreatedAt
	}
	if !invite.UpdatedAt.IsZero() {
		updatedAt = invite.UpdatedAt
	}

	builder.WriteString(`INSERT INTO `)
	builder.WriteString(i.qualifiedTableName())
	builder.WriteString(` (instance_id, id, token_hash, organization_id, email, role_keys, expires_at, state, created_at, updated_at, revoked_at, redeemed_at, redeemed_by_user_id) VALUES (`)
	builder.WriteArgs(
		invite.InstanceID,
		invite.ID,
		invite.TokenHash,
		invite.OrganizationID,
		invite.Email,
		invite.RoleKeys,
		invite.ExpiresAt,
		invite.State,
		createdAt,
		updatedAt,
		invite.RevokedAt,
		invite.RedeemedAt,
		invite.RedeemedByUserID,
	)
	builder.WriteString(`) RETURNING created_at, updated_at`)

	return client.QueryRow(ctx, builder.String(), builder.Args()...).Scan(&invite.CreatedAt, &invite.UpdatedAt)
}

// Update implements [domain.InviteLinkRepository].
func (i inviteLink) Update(ctx context.Context, client database.QueryExecutor, condition database.Condition, changes ...database.Change) (int64, error) {
	return updateOne(ctx, client, i, condition, changes...)
}

// Delete implements [domain.InviteLinkRepository].
func (i inviteLink) Delete(ctx context.Context, client database.QueryExecutor, condition database.Condition) (int64, error) {
	return deleteOne(ctx, client, i, condition)
}

// Revoke implements [domain.InviteLinkRepository].
func (i inviteLink) Revoke(ctx context.Context, client database.QueryExecutor, condition database.Condition, revokedAt time.Time) (int64, error) {
	if revokedAt.IsZero() {
		revokedAt = time.Now().UTC()
	}
	return i.Update(
		ctx,
		client,
		condition,
		i.SetState(domain.InviteLinkStateRevoked),
		i.SetRevokedAt(&revokedAt),
	)
}

// Redeem implements [domain.InviteLinkRepository].
//
// The invite is looked up by the indexed token hash only. Afterwards every
// binding dimension is validated separately:
//  1. state (revoked / already redeemed)
//  2. expiry
//  3. tenant existence and tenant match
//  4. email (case-insensitive)
//  5. role set (order-insensitive)
//  6. whether an account with the invited email already exists
func (i inviteLink) Redeem(ctx context.Context, client database.QueryExecutor, request *domain.RedeemInviteLink) (*domain.InviteLink, error) {
	if request == nil {
		return nil, domain.ErrInvalidRequest("redeem request is required")
	}
	if strings.TrimSpace(request.InstanceID) == "" {
		return nil, domain.ErrInstanceIDMissing()
	}
	if request.Now.IsZero() {
		request.Now = time.Now().UTC()
	}

	tokenHash := strings.TrimSpace(request.TokenHash)
	if tokenHash == "" {
		if strings.TrimSpace(request.Token) == "" {
			return nil, domain.ErrInvalidRequest("invite token is required")
		}
		tokenHash = domain.HashInviteLinkToken(request.Token)
	}

	invite, err := i.Get(ctx, client, database.WithCondition(database.And(
		i.InstanceIDCondition(request.InstanceID),
		i.TokenHashCondition(tokenHash),
	)))
	if err != nil {
		if errors.Is(err, &database.NoRowFoundError{}) {
			return nil, domain.ErrInviteLinkNotFound(err)
		}
		return nil, domain.ErrInternal(err, "failed fetching invite link")
	}

	if err := invite.ValidateBinding(request.Binding, request.Now); err != nil {
		if errors.Is(err, domain.ErrInviteLinkExpired(nil)) {
			_, _ = i.markExpired(ctx, client, invite.InstanceID, invite.ID)
		}
		return nil, err
	}

	organizationExists, err := i.organizationExists(ctx, client, invite.InstanceID, request.Binding.OrganizationID)
	if err != nil {
		return nil, domain.ErrInternal(err, "failed checking invite link tenant")
	}
	if !organizationExists {
		return nil, domain.ErrInviteLinkTenantDeleted(nil)
	}

	accountExists, err := i.accountExists(ctx, client, invite.InstanceID, request.Binding.OrganizationID, invite.Email)
	if err != nil {
		return nil, domain.ErrInternal(err, "failed checking existing account")
	}
	if accountExists {
		return nil, domain.ErrInviteLinkAccountExists(nil)
	}

	redeemedAt := request.Now
	var redeemedBy *string
	if request.RedeemedByUserID != "" {
		userID := request.RedeemedByUserID
		redeemedBy = &userID
	}

	rows, err := i.Update(
		ctx,
		client,
		database.And(
			i.PrimaryKeyCondition(invite.InstanceID, invite.ID),
			i.StateCondition(domain.InviteLinkStateActive),
		),
		i.SetState(domain.InviteLinkStateRedeemed),
		i.SetRedeemedAt(&redeemedAt),
		i.SetRedeemedByUserID(redeemedBy),
	)
	if err != nil {
		return nil, domain.ErrInternal(err, "failed redeeming invite link")
	}
	if rows == 0 {
		return nil, domain.ErrInviteLinkRedeemed(nil)
	}

	invite.State = domain.InviteLinkStateRedeemed
	invite.RedeemedAt = &redeemedAt
	invite.RedeemedByUserID = redeemedBy
	return invite, nil
}

func (i inviteLink) markExpired(ctx context.Context, client database.QueryExecutor, instanceID, inviteLinkID string) (int64, error) {
	return i.Update(
		ctx,
		client,
		i.PrimaryKeyCondition(instanceID, inviteLinkID),
		i.SetState(domain.InviteLinkStateExpired),
	)
}

func (i inviteLink) organizationExists(ctx context.Context, client database.QueryExecutor, instanceID, organizationID string) (bool, error) {
	org, err := OrganizationRepository().Get(ctx, client, database.WithCondition(
		OrganizationRepository().PrimaryKeyCondition(instanceID, organizationID),
	))
	if err != nil {
		if errors.Is(err, &database.NoRowFoundError{}) {
			return false, nil
		}
		return false, err
	}
	return org != nil, nil
}

const accountExistsStmt = `SELECT EXISTS (` +
	`SELECT 1 FROM zitadel.users` +
	` WHERE instance_id = $1` +
	` AND organization_id = $2` +
	` AND (lower(email) = lower($3) OR lower(unverified_email) = lower($3))` +
	`)`

func (i inviteLink) accountExists(ctx context.Context, client database.QueryExecutor, instanceID, organizationID, email string) (bool, error) {
	var exists bool
	err := client.QueryRow(ctx, accountExistsStmt, instanceID, organizationID, domain.NormalizeInviteLinkEmail(email)).Scan(&exists)
	return exists, err
}

// -------------------------------------------------------------
// changes
// -------------------------------------------------------------

// SetState implements [domain.inviteLinkChanges].
func (i inviteLink) SetState(state domain.InviteLinkState) database.Change {
	return database.NewChange(i.StateColumn(), state)
}

// SetRevokedAt implements [domain.inviteLinkChanges].
func (i inviteLink) SetRevokedAt(revokedAt *time.Time) database.Change {
	return database.NewChangePtr(i.RevokedAtColumn(), revokedAt)
}

// SetRedeemedAt implements [domain.inviteLinkChanges].
func (i inviteLink) SetRedeemedAt(redeemedAt *time.Time) database.Change {
	return database.NewChangePtr(i.RedeemedAtColumn(), redeemedAt)
}

// SetRedeemedByUserID implements [domain.inviteLinkChanges].
func (i inviteLink) SetRedeemedByUserID(userID *string) database.Change {
	return database.NewChangePtr(i.RedeemedByUserIDColumn(), userID)
}

// SetUpdatedAt implements [domain.inviteLinkChanges].
func (i inviteLink) SetUpdatedAt(updatedAt time.Time) database.Change {
	return database.NewChange(i.UpdatedAtColumn(), updatedAt)
}

// -------------------------------------------------------------
// conditions
// -------------------------------------------------------------

// PrimaryKeyCondition implements [domain.inviteLinkConditions].
func (i inviteLink) PrimaryKeyCondition(instanceID, inviteLinkID string) database.Condition {
	return database.And(
		i.InstanceIDCondition(instanceID),
		i.IDCondition(inviteLinkID),
	)
}

// InstanceIDCondition implements [domain.inviteLinkConditions].
func (i inviteLink) InstanceIDCondition(instanceID string) database.Condition {
	return database.NewTextCondition(i.InstanceIDColumn(), database.TextOperationEqual, instanceID)
}

// IDCondition implements [domain.inviteLinkConditions].
func (i inviteLink) IDCondition(inviteLinkID string) database.Condition {
	return database.NewTextCondition(i.IDColumn(), database.TextOperationEqual, inviteLinkID)
}

// TokenHashCondition implements [domain.inviteLinkConditions].
func (i inviteLink) TokenHashCondition(tokenHash string) database.Condition {
	return database.NewTextCondition(i.TokenHashColumn(), database.TextOperationEqual, tokenHash)
}

// OrganizationIDCondition implements [domain.inviteLinkConditions].
func (i inviteLink) OrganizationIDCondition(organizationID string) database.Condition {
	return database.NewTextCondition(i.OrganizationIDColumn(), database.TextOperationEqual, organizationID)
}

// EmailCondition implements [domain.inviteLinkConditions].
func (i inviteLink) EmailCondition(op database.TextOperation, email string) database.Condition {
	return database.NewTextCondition(i.EmailColumn(), op, email)
}

// StateCondition implements [domain.inviteLinkConditions].
func (i inviteLink) StateCondition(state domain.InviteLinkState) database.Condition {
	return database.NewTextCondition(i.StateColumn(), database.TextOperationEqual, state.String())
}

// ExpiresBeforeCondition implements [domain.inviteLinkConditions].
func (i inviteLink) ExpiresBeforeCondition(expiresAt time.Time) database.Condition {
	return database.NewNumberCondition(i.ExpiresAtColumn(), database.NumberOperationLessThan, expiresAt)
}

// -------------------------------------------------------------
// columns
// -------------------------------------------------------------

// PrimaryKeyColumns implements [domain.inviteLinkColumns].
func (i inviteLink) PrimaryKeyColumns() []database.Column {
	return []database.Column{i.InstanceIDColumn(), i.IDColumn()}
}

// InstanceIDColumn implements [domain.inviteLinkColumns].
func (i inviteLink) InstanceIDColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "instance_id")
}

// IDColumn implements [domain.inviteLinkColumns].
func (i inviteLink) IDColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "id")
}

// TokenHashColumn implements [domain.inviteLinkColumns].
func (i inviteLink) TokenHashColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "token_hash")
}

// OrganizationIDColumn implements [domain.inviteLinkColumns].
func (i inviteLink) OrganizationIDColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "organization_id")
}

// EmailColumn implements [domain.inviteLinkColumns].
func (i inviteLink) EmailColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "email")
}

// RoleKeysColumn implements [domain.inviteLinkColumns].
func (i inviteLink) RoleKeysColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "role_keys")
}

// ExpiresAtColumn implements [domain.inviteLinkColumns].
func (i inviteLink) ExpiresAtColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "expires_at")
}

// StateColumn implements [domain.inviteLinkColumns].
func (i inviteLink) StateColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "state")
}

// CreatedAtColumn implements [domain.inviteLinkColumns].
func (i inviteLink) CreatedAtColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "created_at")
}

// UpdatedAtColumn implements [domain.inviteLinkColumns].
func (i inviteLink) UpdatedAtColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "updated_at")
}

// RevokedAtColumn implements [domain.inviteLinkColumns].
func (i inviteLink) RevokedAtColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "revoked_at")
}

// RedeemedAtColumn implements [domain.inviteLinkColumns].
func (i inviteLink) RedeemedAtColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "redeemed_at")
}

// RedeemedByUserIDColumn implements [domain.inviteLinkColumns].
func (i inviteLink) RedeemedByUserIDColumn() database.Column {
	return database.NewColumn(i.unqualifiedTableName(), "redeemed_by_user_id")
}

func normalizeInviteRoleKeys(roleKeys []string) []string {
	return domain.InviteLinkBinding{RoleKeys: roleKeys}.Normalize().RoleKeys
}
