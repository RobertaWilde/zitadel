package migration

import (
	_ "embed"
)

var (
	//go:embed 019_device_bindings_table/up.sql
	up019DeviceBindingsTable string
	//go:embed 019_device_bindings_table/down.sql
	down019DeviceBindingsTable string
)

func init() {
	registerSQLMigration(19, up019DeviceBindingsTable, down019DeviceBindingsTable)
}
