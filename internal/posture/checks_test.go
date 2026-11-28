package posture

import (
	"bytes"
	"os"
	"testing"

	"github.com/episki/sensor/internal/fakecore"
	"github.com/episki/sensor/internal/sqlguard"
)

// TestChecksMirrorCore pins Checks to core's published list.
// testdata/core_checks.json is a byte-for-byte copy of episki core's
// tests/fixtures/endpointPostureChecks.json; when core changes the list, copy
// the file over and update Checks until this passes.
func TestChecksMirrorCore(t *testing.T) {
	want, err := os.ReadFile("testdata/core_checks.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Published()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(want)) {
		t.Fatalf("posture.Checks has drifted from core's list.\n--- core (testdata/core_checks.json)\n%s\n--- sensor (Published)\n%s", want, got)
	}
}

func TestEverySensorCheckHasAnEvaluator(t *testing.T) {
	for _, c := range SensorChecks() {
		if evaluators[c.ID] == nil {
			t.Errorf("no evaluator for %s", c.ID)
		}
		for p, names := range c.Platforms {
			if len(names) == 0 {
				t.Errorf("%s on %s reads no query", c.ID, p)
			}
		}
	}
}

// Every query a check reads is in the pack the fake core serves (which mirrors
// core's), for that platform, and passes the local guard.
func TestPostureQueriesAreInThePackAndPassTheGuard(t *testing.T) {
	byName := map[string]map[string]any{}
	for _, q := range fakecore.Pack {
		byName[q["name"].(string)] = q
	}
	for _, p := range []string{Darwin, Windows, Linux} {
		for _, n := range QueriesFor(p) {
			q, ok := byName[n]
			if !ok {
				t.Errorf("%s/%s: not in the pack", p, n)
				continue
			}
			if plat := q["platform"].(string); plat != p && plat != "all" {
				t.Errorf("%s/%s: pack runs it on %s", p, n, plat)
			}
			if err := sqlguard.Check(q["query"].(string)); err != nil {
				t.Errorf("%s/%s: refused by the guard: %v", p, n, err)
			}
		}
	}
}

func TestQueriesFor(t *testing.T) {
	if !IsPostureQuery(Darwin, "screenlock") || IsPostureQuery(Linux, "screenlock") {
		t.Fatal("screenlock is a macOS posture query only")
	}
	if !IsPostureQuery(Linux, "deb_packages") || IsPostureQuery(Linux, "system_info") {
		t.Fatal("unexpected posture query set for linux")
	}
}
