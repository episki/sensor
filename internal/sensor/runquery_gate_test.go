package sensor

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Every server-pack query runs through runQuery, the one place that honours
// run_as. A direct Runner call elsewhere would run a console_user query as
// the sensor (runDocker did, until this test). Each allowed caller says why.
var directRunnerCallers = map[string]string{
	"sensor.go:runQuery":   "the dispatch itself",
	"enroll.go:gatherHost": "compiled-in identity queries (IdentityQueries): never from the server, never run_as",
}

func TestServerQueriesRunOnlyThroughRunQuery(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`\.Runner\.(Run|RunAsConsoleUser)\(`)
	fn := regexp.MustCompile(`^func (?:\([^)]*\) )?([A-Za-z0-9_]+)`)
	found := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		current := ""
		for i, line := range strings.Split(string(b), "\n") {
			if m := fn.FindStringSubmatch(line); m != nil {
				current = m[1]
			}
			if call.MatchString(line) {
				key := f + ":" + current
				found[key] = true
				if _, ok := directRunnerCallers[key]; !ok {
					t.Errorf("%s:%d calls the runner directly in %s; run server queries through runQuery so run_as is honoured", f, i+1, current)
				}
			}
		}
	}
	var stale []string
	for k := range directRunnerCallers {
		if !found[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("stale entries in directRunnerCallers: %v", stale)
	}
}
