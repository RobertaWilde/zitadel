package devicebinding_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding"
)

const perfBindingCount = 100_000

// seedPerfBindings inserts n distinct bindings into the store. A small share
// are pending migration rows so the scan exercises every classification branch.
func seedPerfBindings(t testing.TB, store *devicebinding.MemoryStore, n int) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	for i := 0; i < n; i++ {
		binding := &devicebinding.Binding{
			ID:           fmt.Sprintf("perf-b-%06d", i),
			InstanceID:   testInstance,
			Fingerprint:  fmt.Sprintf("perf-fp-%06d", i),
			UserID:       fmt.Sprintf("perf-user-%06d", i),
			CredentialID: fmt.Sprintf("perf-cred-%06d", i),
			State:        devicebinding.StateActive,
			EffectiveAt:  now.Add(time.Duration(i) * time.Millisecond),
			Version:      1,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if i%500 == 0 {
			binding.State = devicebinding.StateNewPendingConfirm
			binding.MigrationID = fmt.Sprintf("perf-mig-%06d", i/500)
			binding.MigrationRole = devicebinding.RoleNew
			binding.Reason = "perf pending"
		}
		require.NoError(t, store.Insert(ctx, binding))
	}
}

// Performance gate: scanning 100k bindings (including keyset paging and
// classification) must stay under 500 ms.
func TestScanMigrations_100k_Under500ms(t *testing.T) {
	store := devicebinding.NewMemoryStore()
	svc := devicebinding.NewService(store,
		devicebinding.WithClock(func() time.Time { return time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC) }),
		devicebinding.WithScanBatchSize(1000),
	)
	seedPerfBindings(t, store, perfBindingCount)
	require.Equal(t, perfBindingCount, store.Count())

	// Warm up the sorted cursor cache and assert correctness first.
	report, err := svc.ScanMigrations(t.Context(), testInstance)
	require.NoError(t, err)
	require.Equal(t, perfBindingCount, report.Scanned)

	start := time.Now()
	report, err = svc.ScanMigrations(t.Context(), testInstance)
	elapsed := time.Since(start)
	require.NoError(t, err)
	assert.Equal(t, perfBindingCount, report.Scanned)
	t.Logf("scan %d bindings took %s (gate: 500ms, report measured %s)",
		perfBindingCount, elapsed, report.Elapsed)
	assert.LessOrEqual(t, elapsed, 500*time.Millisecond,
		"migration scan of 100k bindings exceeded the 500ms performance gate")
}

// BenchmarkScanMigrations100k measures the sustained scan throughput.
func BenchmarkScanMigrations100k(b *testing.B) {
	store := devicebinding.NewMemoryStore()
	svc := devicebinding.NewService(store,
		devicebinding.WithClock(func() time.Time { return time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC) }),
		devicebinding.WithScanBatchSize(1000),
	)
	seedPerfBindings(b, store, perfBindingCount)

	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := svc.ScanMigrations(ctx, testInstance); err != nil {
			b.Fatal(err)
		}
	}
}
