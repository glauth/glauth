package plugins

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"testing"

	"go.opentelemetry.io/otel/trace/noop"

	"github.com/glauth/glauth/v2/pkg/config"
)

// disabledUserDB is a database in which every user exists and is disabled.
type disabledUserDB struct{}

func (d disabledUserDB) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d disabledUserDB) Driver() driver.Driver                        { return nil }
func (d disabledUserDB) Prepare(string) (driver.Stmt, error)          { return nil, driver.ErrSkip }
func (d disabledUserDB) Begin() (driver.Tx, error)                    { return nil, driver.ErrSkip }
func (d disabledUserDB) Close() error                                 { return nil }
func (d disabledUserDB) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &disabledUserRow{}, nil
}

type disabledUserRow struct{ done bool }

func (r *disabledUserRow) Columns() []string {
	return []string{"uidnumber", "primarygroup", "passbcrypt", "passsha256", "otpsecret", "yubikey", "disabled"}
}
func (r *disabledUserRow) Close() error { return nil }
func (r *disabledUserRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dest, []driver.Value{int64(5001), int64(5501), "", "", "otp-secret", "", int64(1)})
	return nil
}

type questionMarkBackend struct{ SqlBackend }

func (questionMarkBackend) GetPrepareSymbol() string { return "?" }

// The proxy waives its checks for users it finds no record of, so a disabled
// user has to be found, and found disabled (GHSA-2xm6-24cj-jh9x).
func TestFindUserReportsDisabledUsers(t *testing.T) {
	cfg := &config.Config{}
	cfg.Behaviors.IgnoreCapabilities = true
	h := databaseHandler{
		cfg:        cfg,
		sqlBackend: questionMarkBackend{},
		database:   database{cnx: sql.OpenDB(disabledUserDB{})},
		tracer:     noop.NewTracerProvider().Tracer("sql-test"),
	}

	found, user, err := h.FindUser(t.Context(), "alice", false)
	if err != nil || !found || !user.Disabled {
		t.Fatalf("found=%v disabled=%v err=%v, want the disabled record", found, user.Disabled, err)
	}
}
