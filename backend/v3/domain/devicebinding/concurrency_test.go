package devicebinding_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding"
)

// Concurrent migration starts for the same user must serialize on the old
// binding CAS: exactly one migration pair is created; all losers get a typed
// in-progress/conflict error and leave no rows behind.
func TestBind_ConcurrentMigrationRace(t *testing.T) {
	env := newTestEnv(t)
	env.bind("user-race", "fp-old", "cred-old")

	const goroutines = 32
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines)

	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			credentialID := fmt.Sprintf("cred-race-%02d", g)
			env.activeCredential(credentialID, "user-race")
			_, err := env.svc.Bind(context.Background(), devicebinding.BindCommand{
				InstanceID:   testInstance,
				UserID:       "user-race",
				Fingerprint:  fmt.Sprintf("fp-race-%02d", g),
				CredentialID: credentialID,
			})
			errCh <- err
		}(g)
	}
	wg.Wait()
	close(errCh)

	successes, rejected := 0, 0
	for err := range errCh {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, devicebinding.ErrMigrationInProgress), errors.Is(err, devicebinding.ErrConcurrentUpdate):
			rejected++
		default:
			t.Errorf("unexpected bind error: %v", err)
		}
	}
	assert.Equal(t, 1, successes, "exactly one concurrent migration start wins")
	assert.Equal(t, goroutines-1, rejected)

	// The original old row is updated in place and exactly one new row exists.
	assert.Equal(t, 2, env.store.Count())
	inFlight, err := env.store.FindMigrationByUser(t.Context(), testInstance, "user-race")
	require.NoError(t, err)
	assert.Len(t, inFlight, 2)

	var roles []devicebinding.State
	for _, b := range inFlight {
		roles = append(roles, b.State)
	}
	assert.ElementsMatch(t, []devicebinding.State{
		devicebinding.StateOldPendingUnbind,
		devicebinding.StateNewPendingConfirm,
	}, roles)
}
