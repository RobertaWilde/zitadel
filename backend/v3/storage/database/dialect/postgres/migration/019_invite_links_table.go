package migration

import (
	_ "embed"
)

var (
	//go:embed 019_invite_links_table/up.sql
	up019InviteLinksTable string
	//go:embed 019_invite_links_table/down.sql
	down019InviteLinksTable string
)

func init() {
	registerSQLMigration(19, up019InviteLinksTable, down019InviteLinksTable)
}
