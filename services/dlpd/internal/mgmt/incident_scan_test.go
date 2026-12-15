package mgmt

import (
	"database/sql"
	"testing"
)

type fakeRow struct{ flag any }

func (f fakeRow) Scan(dest ...any) error {
	for _, d := range dest {
		switch p := d.(type) {
		case *int64:
			*p = 7
		case *sql.NullString:
			*p = sql.NullString{String: "x", Valid: true}
		case *any:
			*p = f.flag
		default:
			panic("unexpected scan target")
		}
	}
	return nil
}

// Regression: the flag columns are INTEGER on SQLite and BOOLEAN on PostgreSQL; scanning the PostgreSQL value
// into an int failed ("converting driver.Value type bool"), so GET /api/incidents returned 500 on PostgreSQL.
func TestScanIncidentFlagsSQLiteAndPostgres(t *testing.T) {
	for name, tc := range map[string]struct {
		flag any
		want bool
	}{
		"sqlite int 1": {int64(1), true}, "sqlite int 0": {int64(0), false},
		"postgres true": {true, true}, "postgres false": {false, false},
	} {
		item, err := scanIncidentRow(fakeRow{tc.flag})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if item["has_pan"] != tc.want || item["simulated"] != tc.want {
			t.Fatalf("%s: got has_pan=%v simulated=%v", name, item["has_pan"], item["simulated"])
		}
	}
}
