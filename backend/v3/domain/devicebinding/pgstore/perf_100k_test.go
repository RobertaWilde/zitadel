package pgstore_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding"
	"github.com/zitadel/zitadel/backend/v3/domain/devicebinding/pgstore"
)

// TestPGScanMigrations_100k_PerfGate validates the 500ms migration-scan
// threshold against real Postgres and the migration-019 indexes. It is
// opt-in because it seeds 100k rows:
//
//	DEVICEBINDING_PG_PERF=1 go test ./backend/v3/domain/devicebinding/pgstore/ \
//	  -run TestPGScanMigrations_100k_PerfGate -count=1 -v
func TestPGScanMigrations_100k_PerfGate(t *testing.T) {
	if os.Getenv("DEVICEBINDING_PG_PERF") == "" {
		t.Skip("set DEVICEBINDING_PG_PERF=1 to run the 100k Postgres scan perf gate")
	}
	ctx := t.Context()
	pool := skipIfNoPG(t)

	const n = 100_000
	const batchRows = 500
	base := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	// Bulk seed with multi-row INSERT batches (13 columns * 500 rows keeps
	// the parameter count well below the Postgres limit).
	for start := 0; start < n; start += batchRows {
		end := start + batchRows
		if end > n {
			end = n
		}
		var sb strings.Builder
		sb.WriteString(`INSERT INTO zitadel.device_bindings (
			id, instance_id, fingerprint, user_id, credential_id, state,
			effective_at, migration_id, migration_role, version, reason, created_at, updated_at) VALUES `)
		args := make([]any, 0, (end-start)*13)
		placeholders := make([]string, 0, end-start)
		for i := start; i < end; i++ {
			row := i - start
			// Each row binds 8 parameters: the five key columns plus the
			// three timestamps (effective_at, created_at, updated_at).
			off := row * 8
			placeholders = append(placeholders, fmt.Sprintf(
				"($%d,$%d,$%d,$%d,$%d,'active',$%d,'','',1,'perf',$%d,$%d)",
				off+1, off+2, off+3, off+4, off+5, off+6, off+7, off+8))
			effectiveAt := base.Add(time.Duration(i) * time.Millisecond)
			args = append(args,
				fmt.Sprintf("pg100k-b-%06d", i), testInstance,
				fmt.Sprintf("pg100k-fp-%06d", i), fmt.Sprintf("pg100k-u-%06d", i),
				fmt.Sprintf("pg100k-cred-%06d", i),
				effectiveAt, effectiveAt, effectiveAt,
			)
		}
		sb.WriteString(strings.Join(placeholders, ","))
		affected, err := pool.Exec(ctx, sb.String(), args...)
		require.NoError(t, err)
		assert.Equal(t, int64(end-start), affected)
	}

	store := pgstore.NewStore(pool)
	svc := devicebinding.NewService(store, devicebinding.WithScanBatchSize(1000))

	// Warm up caches/plan.
	report, err := svc.ScanMigrations(ctx, testInstance)
	require.NoError(t, err)
	require.Equal(t, n, report.Scanned)

	start := time.Now()
	report, err = svc.ScanMigrations(ctx, testInstance)
	elapsed := time.Since(start)
	require.NoError(t, err)
	assert.Equal(t, n, report.Scanned)
	t.Logf("Postgres scan of %d bindings took %s (gate 500ms; scanner measured %s)", n, elapsed, report.Elapsed)
	assert.LessOrEqual(t, elapsed, 500*time.Millisecond, "Postgres migration scan exceeded 500ms")
}
