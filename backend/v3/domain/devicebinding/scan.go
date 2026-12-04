package devicebinding

import (
	"context"
	"time"
)

// Classification of a binding or migration group produced by [Service.ScanMigrations].
type Classification string

const (
	// ClassificationOK means the binding is healthy (active or terminal).
	ClassificationOK Classification = "ok"
	// ClassificationMigrationInFlight means a complete old/new pair is moving.
	ClassificationMigrationInFlight Classification = "migration_in_flight"
	// ClassificationMigrationStale means an in-flight pair exceeded the stale threshold.
	ClassificationMigrationStale Classification = "migration_stale"
	// ClassificationMigrationOrphan means a pending row has no complete pair
	// (e.g. the other side was concurrently unbound).
	ClassificationMigrationOrphan Classification = "migration_orphan"
	// ClassificationDualConflict means two bindings compete for the same
	// credential or user while both are active.
	ClassificationDualConflict Classification = "dual_conflict"
)

// ScanItem is a single classified finding.
type ScanItem struct {
	Classification Classification
	Binding        *Binding
	MigrationID    string
	Detail         string
}

// ScanReport is the result of a full migration sweep.
type ScanReport struct {
	InstanceID  string
	Scanned     int
	StateCounts map[State]int
	// Migrations is the number of migration groups observed.
	Migrations int
	// Anomalies contains every row/group requiring operator or state-machine
	// action. Healthy rows are counted but not retained.
	Anomalies []ScanItem
	// Elapsed is the wall-clock duration of the sweep itself.
	Elapsed time.Duration
}

// ScanMigrations sweeps every binding of an instance in keyset pages and
// classifies migration state.
//
// The sweep is a single O(n) pass over the rows with O(m) retained state for
// active credential/user maps and pending migration groups. The Postgres
// implementation pages through the covering index
// (instance_id, effective_at, id); the in-memory repository provides the same
// ordered cursor. The 100k-bindings performance gate is covered by
// TestScanMigrations_100k_Under500ms.
func (s *Service) ScanMigrations(ctx context.Context, instanceID string) (*ScanReport, error) {
	if instanceID == "" {
		return nil, ErrInvalidBinding
	}
	// Wall-clock duration must be measured with the real clock even when the
	// service clock is injected/fixed for deterministic state timestamps.
	startedAt := time.Now()

	report := &ScanReport{
		InstanceID:  instanceID,
		StateCounts: make(map[State]int, len(AllStates())),
	}

	activeByCredential := make(map[string]*Binding)
	activeByUser := make(map[string]*Binding)
	migrationGroups := make(map[string][]*Binding)
	conflictBindings := make(map[string]bool)

	cursor := Cursor{}
	for {
		page, next, err := s.store.ListByCursor(ctx, instanceID, cursor, s.batchSize)
		if err != nil {
			return nil, err
		}
		for _, binding := range page {
			report.Scanned++
			report.StateCounts[binding.State]++

			switch binding.State {
			case StateActive:
				if previous, ok := activeByCredential[binding.CredentialID]; ok && previous.ID != binding.ID {
					s.addDualConflict(report, conflictBindings, previous, binding,
						"credential "+binding.CredentialID+" has multiple active bindings")
				} else {
					activeByCredential[binding.CredentialID] = binding
				}
				if previous, ok := activeByUser[binding.UserID]; ok && previous.ID != binding.ID {
					s.addDualConflict(report, conflictBindings, previous, binding,
						"user "+binding.UserID+" has multiple active bindings")
				} else {
					activeByUser[binding.UserID] = binding
				}
			case StateOldPendingUnbind, StateNewPendingConfirm:
				if binding.MigrationID == "" {
					report.Anomalies = append(report.Anomalies, ScanItem{
						Classification: ClassificationMigrationOrphan,
						Binding:        binding,
						Detail:         "pending binding without migration_id",
					})
					continue
				}
				migrationGroups[binding.MigrationID] = append(migrationGroups[binding.MigrationID], binding)
			case StateDualConflict:
				if !conflictBindings[binding.ID] {
					conflictBindings[binding.ID] = true
					report.Anomalies = append(report.Anomalies, ScanItem{
						Classification: ClassificationDualConflict,
						Binding:        binding,
						MigrationID:    binding.MigrationID,
						Detail:         "binding already marked dual_conflict",
					})
				}
			}
		}
		if next.ID == "" {
			break
		}
		cursor = next
	}

	now := s.currentTime()
	for migrationID, rows := range migrationGroups {
		report.Migrations++
		var oldSide, newSide *Binding
		for _, row := range rows {
			switch row.MigrationRole {
			case RoleOld:
				oldSide = row
			case RoleNew:
				newSide = row
			}
		}
		if oldSide == nil || newSide == nil {
			detail := "migration pair incomplete"
			if oldSide != nil {
				report.Anomalies = append(report.Anomalies, ScanItem{
					Classification: ClassificationMigrationOrphan, Binding: oldSide,
					MigrationID: migrationID, Detail: detail + ": missing new side (possibly concurrently unbound)",
				})
			}
			if newSide != nil {
				report.Anomalies = append(report.Anomalies, ScanItem{
					Classification: ClassificationMigrationOrphan, Binding: newSide,
					MigrationID: migrationID, Detail: detail + ": missing old side",
				})
			}
			continue
		}
		age := now.Sub(latestTimestamp(oldSide, newSide))
		classification := ClassificationMigrationInFlight
		detail := "migration in flight"
		if s.staleTTL > 0 && age > s.staleTTL {
			classification = ClassificationMigrationStale
			detail = "migration in flight for " + age.String()
		}
		report.Anomalies = append(report.Anomalies, ScanItem{
			Classification: classification,
			MigrationID:    migrationID,
			Binding:        newSide,
			Detail:         detail,
		})
	}

	report.Elapsed = time.Since(startedAt)
	return report, nil
}

func (s *Service) addDualConflict(report *ScanReport, seen map[string]bool, first, second *Binding, detail string) {
	for _, binding := range []*Binding{first, second} {
		if seen[binding.ID] {
			continue
		}
		seen[binding.ID] = true
		report.Anomalies = append(report.Anomalies, ScanItem{
			Classification: ClassificationDualConflict,
			Binding:        binding,
			MigrationID:    binding.MigrationID,
			Detail:         detail,
		})
	}
}

func latestTimestamp(bindings ...*Binding) time.Time {
	var latest time.Time
	for _, binding := range bindings {
		if binding == nil {
			continue
		}
		if binding.UpdatedAt.After(latest) {
			latest = binding.UpdatedAt
		}
		if binding.EffectiveAt.After(latest) {
			latest = binding.EffectiveAt
		}
	}
	return latest
}
