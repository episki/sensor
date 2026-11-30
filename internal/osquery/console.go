package osquery

import (
	"context"
	"errors"
	"fmt"

	"github.com/episki/sensor/internal/sqlguard"
)

// ErrNoConsoleUser means nobody is logged in at the console (the login window
// owns it), so a console_user query has no session to run in. The service
// loop records it as a run that returned no rows.
var ErrNoConsoleUser = errors.New("no one is logged in at the console")

// RunAsConsoleUser runs one guarded query as the user logged in at the
// console, inside their login session, instead of as the sensor.
//
// Some osquery tables read nothing from a launchd daemon: `screenlock` asks
// the user's login session, and `preferences` reads the calling user's own
// defaults (the screen saver's idle time is a per-user ByHost preference).
// The server marks such queries `run_as: console_user`; this only ever lowers
// the privilege a query runs with. The guard and the binary check are the same
// as Run's, and the output still comes straight back to the sensor over a pipe,
// so the user cannot hand the sensor a result of their own.
//
// macOS only (console_darwin.go); elsewhere it refuses.
func (r *Runner) RunAsConsoleUser(ctx context.Context, sql string) ([]Row, error) {
	if err := sqlguard.Check(sql); err != nil {
		return nil, fmt.Errorf("refused by local guard: %w", err)
	}
	bin, err := r.binary()
	if err != nil {
		return nil, err
	}
	l, err := consoleLaunch(bin)
	if err != nil {
		return nil, err
	}
	l.args = []string{shellFlag, "--json", "--disable_extensions=true", sql}
	out, err := r.start(ctx, l)
	if err != nil {
		return nil, err
	}
	return parseRows(out)
}
