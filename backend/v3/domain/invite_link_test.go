package domain_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/backend/v3/domain"
	"github.com/zitadel/zitadel/internal/zerrors"
)

func TestInviteLinkBindingNormalize(t *testing.T) {
	binding := domain.InviteLinkBinding{
		Email:          "  Invitee@Example.COM ",
		OrganizationID: " org ",
		RoleKeys:       []string{" viewer ", "admin", "", "viewer"},
	}.Normalize()

	assert.Equal(t, "invitee@example.com", binding.Email)
	assert.Equal(t, "org", binding.OrganizationID)
	assert.Equal(t, []string{"admin", "viewer"}, binding.RoleKeys)
}

func TestInviteLinkValidateBinding(t *testing.T) {
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	organizationID := "org"

	tests := []struct {
		name    string
		invite  *domain.InviteLink
		binding domain.InviteLinkBinding
		wantErr zerrors.Slug
	}{
		{
			name: "success with case and order differences",
			invite: &domain.InviteLink{
				State:          domain.InviteLinkStateActive,
				OrganizationID: &organizationID,
				Email:          "Invitee@Example.COM",
				RoleKeys:       []string{"admin", "viewer"},
				ExpiresAt:      now.Add(time.Hour),
			},
			binding: domain.InviteLinkBinding{
				Email:          "invitee@example.com",
				OrganizationID: organizationID,
				RoleKeys:       []string{"viewer", "admin"},
			},
		},
		{
			name: "revoked",
			invite: &domain.InviteLink{
				State:          domain.InviteLinkStateRevoked,
				OrganizationID: &organizationID,
				Email:          "invitee@example.com",
				RoleKeys:       []string{"admin"},
				ExpiresAt:      now.Add(time.Hour),
			},
			binding: domain.InviteLinkBinding{
				Email:          "invitee@example.com",
				OrganizationID: organizationID,
				RoleKeys:       []string{"admin"},
			},
			wantErr: domain.SlugInviteLinkRevoked,
		},
		{
			name: "expired",
			invite: &domain.InviteLink{
				State:          domain.InviteLinkStateActive,
				OrganizationID: &organizationID,
				Email:          "invitee@example.com",
				RoleKeys:       []string{"admin"},
				ExpiresAt:      now.Add(-time.Minute),
			},
			binding: domain.InviteLinkBinding{
				Email:          "invitee@example.com",
				OrganizationID: organizationID,
				RoleKeys:       []string{"admin"},
			},
			wantErr: domain.SlugInviteLinkExpired,
		},
		{
			name: "already redeemed",
			invite: &domain.InviteLink{
				State:          domain.InviteLinkStateRedeemed,
				OrganizationID: &organizationID,
				Email:          "invitee@example.com",
				RoleKeys:       []string{"admin"},
				ExpiresAt:      now.Add(time.Hour),
			},
			binding: domain.InviteLinkBinding{
				Email:          "invitee@example.com",
				OrganizationID: organizationID,
				RoleKeys:       []string{"admin"},
			},
			wantErr: domain.SlugInviteLinkRedeemed,
		},
		{
			name: "tenant deleted",
			invite: &domain.InviteLink{
				State:     domain.InviteLinkStateActive,
				Email:     "invitee@example.com",
				RoleKeys:  []string{"admin"},
				ExpiresAt: now.Add(time.Hour),
			},
			binding: domain.InviteLinkBinding{
				Email:          "invitee@example.com",
				OrganizationID: organizationID,
				RoleKeys:       []string{"admin"},
			},
			wantErr: domain.SlugInviteLinkTenantDeleted,
		},
		{
			name: "tenant mismatch",
			invite: &domain.InviteLink{
				State:          domain.InviteLinkStateActive,
				OrganizationID: &organizationID,
				Email:          "invitee@example.com",
				RoleKeys:       []string{"admin"},
				ExpiresAt:      now.Add(time.Hour),
			},
			binding: domain.InviteLinkBinding{
				Email:          "invitee@example.com",
				OrganizationID: "other-org",
				RoleKeys:       []string{"admin"},
			},
			wantErr: domain.SlugInviteLinkTenantMismatch,
		},
		{
			name: "email mismatch",
			invite: &domain.InviteLink{
				State:          domain.InviteLinkStateActive,
				OrganizationID: &organizationID,
				Email:          "invitee@example.com",
				RoleKeys:       []string{"admin"},
				ExpiresAt:      now.Add(time.Hour),
			},
			binding: domain.InviteLinkBinding{
				Email:          "other@example.com",
				OrganizationID: organizationID,
				RoleKeys:       []string{"admin"},
			},
			wantErr: domain.SlugInviteLinkEmailMismatch,
		},
		{
			name: "role mismatch",
			invite: &domain.InviteLink{
				State:          domain.InviteLinkStateActive,
				OrganizationID: &organizationID,
				Email:          "invitee@example.com",
				RoleKeys:       []string{"viewer"},
				ExpiresAt:      now.Add(time.Hour),
			},
			binding: domain.InviteLinkBinding{
				Email:          "invitee@example.com",
				OrganizationID: organizationID,
				RoleKeys:       []string{"admin"},
			},
			wantErr: domain.SlugInviteLinkRoleMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.invite.ValidateBinding(tt.binding, now)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			zitadelErr, ok := zerrors.AsZitadelError(err)
			require.True(t, ok)
			assert.Equal(t, string(tt.wantErr), zitadelErr.ID)
		})
	}
}

func TestNewInviteLinkToken(t *testing.T) {
	token, hash, err := domain.NewInviteLinkToken()
	require.NoError(t, err)
	assert.NotEmpty(t, token)
	assert.Equal(t, domain.HashInviteLinkToken(token), hash)
	assert.NotContains(t, token, "=")
	assert.Len(t, hash, 64)

	otherToken, otherHash, err := domain.NewInviteLinkToken()
	require.NoError(t, err)
	assert.NotEqual(t, token, otherToken)
	assert.NotEqual(t, hash, otherHash)
	assert.False(t, strings.EqualFold(token, otherToken))
}
