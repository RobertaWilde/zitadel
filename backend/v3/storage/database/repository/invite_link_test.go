package repository_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/brianvoe/gofakeit/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/backend/v3/domain"
	"github.com/zitadel/zitadel/backend/v3/storage/database"
	"github.com/zitadel/zitadel/backend/v3/storage/database/repository"
	"github.com/zitadel/zitadel/internal/zerrors"
)

func createInviteLink(t *testing.T, tx database.QueryExecutor, instanceID, organizationID, email string, roleKeys []string, expiresAt time.Time) (*domain.InviteLink, string) {
	t.Helper()
	token, hash, err := domain.NewInviteLinkToken()
	require.NoError(t, err)

	invite := &domain.InviteLink{
		InstanceID:     instanceID,
		ID:             gofakeit.UUID(),
		TokenHash:      hash,
		OrganizationID: &organizationID,
		Email:          email,
		RoleKeys:       roleKeys,
		ExpiresAt:      expiresAt,
	}
	require.NoError(t, repository.InviteLinkRepository().Create(t.Context(), tx, invite))
	return invite, token
}

func createHumanUserWithEmail(t *testing.T, tx database.QueryExecutor, instanceID, organizationID, email string) string {
	t.Helper()
	user := &domain.User{
		InstanceID:     instanceID,
		OrganizationID: organizationID,
		ID:             gofakeit.UUID(),
		Username:       gofakeit.Username(),
		State:          domain.UserStateActive,
		Human: &domain.HumanUser{
			FirstName: gofakeit.FirstName(),
			LastName:  gofakeit.LastName(),
			Email: domain.HumanEmail{
				Address: email,
			},
			Password: domain.HumanPassword{
				Hash: "hashed-password",
			},
		},
	}
	require.NoError(t, repository.UserRepository().Create(t.Context(), tx, user))
	return user.ID
}

func requireInviteLinkErrorID(t *testing.T, err error, want zerrors.Slug) {
	t.Helper()
	require.Error(t, err)
	zitadelErr, ok := zerrors.AsZitadelError(err)
	require.True(t, ok, "expected a zitadel error, got %T", err)
	assert.Equal(t, string(want), zitadelErr.ID)
}

func TestInviteLinkRedeem(t *testing.T) {
	now := time.Now().UTC()

	tests := []struct {
		name    string
		prepare func(t *testing.T, tx database.QueryExecutor, instanceID, organizationID string, invite *domain.InviteLink, token string) *domain.RedeemInviteLink
		action  func(t *testing.T, tx database.QueryExecutor, instanceID, organizationID string, invite *domain.InviteLink, token string)
		wantErr zerrors.Slug
	}{
		{
			name: "email binding is case insensitive",
			prepare: func(_ *testing.T, _ database.QueryExecutor, _, organizationID string, invite *domain.InviteLink, token string) *domain.RedeemInviteLink {
				return &domain.RedeemInviteLink{
					InstanceID: invite.InstanceID,
					Token:      token,
					Binding: domain.InviteLinkBinding{
						Email:          "Invitee@Example.COM",
						OrganizationID: organizationID,
						RoleKeys:       []string{"member"},
					},
					Now: now,
				}
			},
		},
		{
			name: "email mismatch is rejected",
			prepare: func(_ *testing.T, _ database.QueryExecutor, _, organizationID string, invite *domain.InviteLink, token string) *domain.RedeemInviteLink {
				return &domain.RedeemInviteLink{
					InstanceID: invite.InstanceID,
					Token:      token,
					Binding: domain.InviteLinkBinding{
						Email:          "other@example.com",
						OrganizationID: organizationID,
						RoleKeys:       []string{"member"},
					},
					Now: now,
				}
			},
			wantErr: domain.SlugInviteLinkEmailMismatch,
		},
		{
			name: "tenant mismatch is rejected",
			prepare: func(t *testing.T, tx database.QueryExecutor, instanceID, _ string, invite *domain.InviteLink, token string) *domain.RedeemInviteLink {
				otherOrgID := createOrganization(t, tx, instanceID)
				return &domain.RedeemInviteLink{
					InstanceID: invite.InstanceID,
					Token:      token,
					Binding: domain.InviteLinkBinding{
						Email:          invite.Email,
						OrganizationID: otherOrgID,
						RoleKeys:       []string{"member"},
					},
					Now: now,
				}
			},
			wantErr: domain.SlugInviteLinkTenantMismatch,
		},
		{
			name: "role mismatch is rejected",
			prepare: func(_ *testing.T, _ database.QueryExecutor, _, organizationID string, invite *domain.InviteLink, token string) *domain.RedeemInviteLink {
				return &domain.RedeemInviteLink{
					InstanceID: invite.InstanceID,
					Token:      token,
					Binding: domain.InviteLinkBinding{
						Email:          invite.Email,
						OrganizationID: organizationID,
						RoleKeys:       []string{"admin"},
					},
					Now: now,
				}
			},
			wantErr: domain.SlugInviteLinkRoleMismatch,
		},
		{
			name: "revoked invite is rejected",
			prepare: func(_ *testing.T, _ database.QueryExecutor, _, organizationID string, invite *domain.InviteLink, token string) *domain.RedeemInviteLink {
				return &domain.RedeemInviteLink{
					InstanceID: invite.InstanceID,
					Token:      token,
					Binding: domain.InviteLinkBinding{
						Email:          invite.Email,
						OrganizationID: organizationID,
						RoleKeys:       []string{"member"},
					},
					Now: now,
				}
			},
			action: func(t *testing.T, tx database.QueryExecutor, _, _ string, invite *domain.InviteLink, _ string) {
				inviteRepo := repository.InviteLinkRepository()
				rows, err := inviteRepo.Revoke(t.Context(), tx, inviteRepo.PrimaryKeyCondition(invite.InstanceID, invite.ID), now)
				require.NoError(t, err)
				require.EqualValues(t, 1, rows)
			},
			wantErr: domain.SlugInviteLinkRevoked,
		},
		{
			name: "expired invite is rejected and marked expired",
			prepare: func(_ *testing.T, _ database.QueryExecutor, _, organizationID string, invite *domain.InviteLink, token string) *domain.RedeemInviteLink {
				return &domain.RedeemInviteLink{
					InstanceID: invite.InstanceID,
					Token:      token,
					Binding: domain.InviteLinkBinding{
						Email:          invite.Email,
						OrganizationID: organizationID,
						RoleKeys:       []string{"member"},
					},
					Now: now,
				}
			},
			action: func(t *testing.T, tx database.QueryExecutor, _, _ string, invite *domain.InviteLink, _ string) {
				invite.ExpiresAt = now.Add(-time.Minute)
				inviteRepo := repository.InviteLinkRepository()
				_, err := inviteRepo.Update(t.Context(), tx, inviteRepo.PrimaryKeyCondition(invite.InstanceID, invite.ID),
					inviteRepo.SetState(domain.InviteLinkStateActive),
					inviteRepo.SetUpdatedAt(invite.ExpiresAt),
				)
				require.NoError(t, err)
				// Set the expiry in the database directly, the repository does not expose
				// an update method for immutable binding columns.
				_, err = tx.Exec(t.Context(), `UPDATE zitadel.invite_links SET expires_at = $1, state = 'active', updated_at = now() WHERE instance_id = $2 AND id = $3`, invite.ExpiresAt, invite.InstanceID, invite.ID)
				require.NoError(t, err)
			},
			wantErr: domain.SlugInviteLinkExpired,
		},
		{
			name: "tenant deleted is rejected",
			prepare: func(_ *testing.T, _ database.QueryExecutor, _, organizationID string, invite *domain.InviteLink, token string) *domain.RedeemInviteLink {
				return &domain.RedeemInviteLink{
					InstanceID: invite.InstanceID,
					Token:      token,
					Binding: domain.InviteLinkBinding{
						Email:          invite.Email,
						OrganizationID: organizationID,
						RoleKeys:       []string{"member"},
					},
					Now: now,
				}
			},
			action: func(t *testing.T, tx database.QueryExecutor, instanceID, organizationID string, _ *domain.InviteLink, _ string) {
				orgRepo := repository.OrganizationRepository()
				rows, err := orgRepo.Delete(t.Context(), tx, database.And(
					orgRepo.InstanceIDCondition(instanceID),
					orgRepo.IDCondition(organizationID),
				))
				require.NoError(t, err)
				require.EqualValues(t, 1, rows)
			},
			wantErr: domain.SlugInviteLinkTenantDeleted,
		},
		{
			name: "existing account with invited email is rejected",
			prepare: func(t *testing.T, tx database.QueryExecutor, _, organizationID string, invite *domain.InviteLink, token string) *domain.RedeemInviteLink {
				createHumanUserWithEmail(t, tx, invite.InstanceID, organizationID, "INVITEE@example.com")
				return &domain.RedeemInviteLink{
					InstanceID: invite.InstanceID,
					Token:      token,
					Binding: domain.InviteLinkBinding{
						Email:          invite.Email,
						OrganizationID: organizationID,
						RoleKeys:       []string{"member"},
					},
					Now: now,
				}
			},
			wantErr: domain.SlugInviteLinkAccountExists,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tx, err := pool.Begin(t.Context(), nil)
			require.NoError(t, err)
			t.Cleanup(func() {
				require.NoError(t, tx.Rollback(t.Context()))
			})

			instanceID := createInstance(t, tx)
			organizationID := createOrganization(t, tx, instanceID)
			invite, token := createInviteLink(t, tx, instanceID, organizationID, "Invitee@Example.COM", []string{"member"}, now.Add(time.Hour))

			request := tt.prepare(t, tx, instanceID, organizationID, invite, token)
			if tt.action != nil {
				tt.action(t, tx, instanceID, organizationID, invite, token)
			}

			_, err = repository.InviteLinkRepository().Redeem(t.Context(), tx, request)
			if tt.wantErr != "" {
				requireInviteLinkErrorID(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)

			stored, err := repository.InviteLinkRepository().Get(t.Context(), tx, database.WithCondition(database.And(
				repository.InviteLinkRepository().InstanceIDCondition(instanceID),
				repository.InviteLinkRepository().TokenHashCondition(invite.TokenHash),
			)))
			require.NoError(t, err)
			assert.Equal(t, domain.InviteLinkStateRedeemed, stored.State)
			require.NotNil(t, stored.RedeemedAt)
		})
	}
}

func TestInviteLinkRedeemTwice(t *testing.T) {
	tx, err := pool.Begin(t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, tx.Rollback(t.Context()))
	})

	instanceID := createInstance(t, tx)
	organizationID := createOrganization(t, tx, instanceID)
	now := time.Now().UTC()
	invite, token := createInviteLink(t, tx, instanceID, organizationID, "invitee@example.com", []string{"member"}, now.Add(time.Hour))

	request := &domain.RedeemInviteLink{
		InstanceID:       instanceID,
		Token:            token,
		RedeemedByUserID: gofakeit.UUID(),
		Binding: domain.InviteLinkBinding{
			Email:          "INVITEE@EXAMPLE.COM",
			OrganizationID: organizationID,
			RoleKeys:       []string{"member"},
		},
		Now: now,
	}
	redeemed, err := repository.InviteLinkRepository().Redeem(t.Context(), tx, request)
	require.NoError(t, err)
	assert.Equal(t, domain.InviteLinkStateRedeemed, redeemed.State)
	require.NotNil(t, redeemed.RedeemedAt)
	require.NotNil(t, redeemed.RedeemedByUserID)
	assert.Equal(t, request.RedeemedByUserID, *redeemed.RedeemedByUserID)

	_, err = repository.InviteLinkRepository().Redeem(t.Context(), tx, request)
	requireInviteLinkErrorID(t, err, domain.SlugInviteLinkRedeemed)
}

func TestInviteLinkRedeem50kUnder300ms(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 50k invite link performance test in short mode")
	}

	tx, err := pool.Begin(t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, tx.Rollback(t.Context()))
	})

	instanceID := createInstance(t, tx)
	organizationID := createOrganization(t, tx, instanceID)
	now := time.Now().UTC()
	inviteRepo := repository.InviteLinkRepository()

	invite, token := createInviteLink(t, tx, instanceID, organizationID, "perf@example.com", []string{"member"}, now.Add(time.Hour))

	const bulkInvites = 49_999
	_, err = tx.Exec(t.Context(), `INSERT INTO zitadel.invite_links
			(instance_id, id, token_hash, organization_id, email, role_keys, expires_at, state)
		SELECT $1, 'bulk-' || g, md5('bulk-' || g), $2, 'bulk-' || g || '@example.com', ARRAY['member'], now() + interval '1 day', 'active'
		FROM generate_series(1, $3) AS g`,
		instanceID,
		organizationID,
		bulkInvites,
	)
	require.NoError(t, err)

	start := time.Now()
	_, err = inviteRepo.Redeem(t.Context(), tx, &domain.RedeemInviteLink{
		InstanceID: instanceID,
		Token:      token,
		Binding: domain.InviteLinkBinding{
			Email:          invite.Email,
			OrganizationID: organizationID,
			RoleKeys:       []string{"member"},
		},
		Now: now,
	})
	elapsed := time.Since(start)
	require.NoError(t, err)

	require.Lessf(t, elapsed, 300*time.Millisecond,
		"binding validation for %d invites took %s, expected < 300ms", bulkInvites+1, elapsed,
	)
	t.Logf("validated one of %d invite bindings in %s", bulkInvites+1, elapsed)

	var count int64
	require.NoError(t, tx.QueryRow(t.Context(), `SELECT count(*) FROM zitadel.invite_links WHERE instance_id = $1`, instanceID).Scan(&count))
	require.EqualValues(t, bulkInvites+1, count, fmt.Sprintf("expected %d invites", bulkInvites+1))
}
