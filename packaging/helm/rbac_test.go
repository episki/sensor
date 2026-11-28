// Package helm_test holds the Helm chart's ClusterRole to what the in-cluster
// collector reads, and to read-only access without Secrets or ConfigMaps.
//
// There is no YAML parser in the standard library and the module takes no
// new dependencies, so the test does not parse YAML: it requires the rules
// in one fixed, flow-list shape and refuses anything else, template logic
// included. A rule the test cannot read is a failure, never a pass.
package helm_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/episki/sensor/internal/k8s"
)

const chartDir = "episki-sensor"

type rule struct {
	APIGroups       []string
	Resources       []string
	Verbs           []string
	NonResourceURLs []string
}

var (
	ruleStartRE = regexp.MustCompile(`^  - ([A-Za-z]+): (\[.*\])\s*$`)
	ruleKeyRE   = regexp.MustCompile(`^    ([A-Za-z]+): (\[.*\])\s*$`)
	topLevelRE  = regexp.MustCompile(`^[A-Za-z]`)
	roleKindRE  = regexp.MustCompile(`(?m)^kind:\s*(ClusterRole|Role)\s*$`)
)

// parseRules reads the `rules:` block of a role template.
func parseRules(t *testing.T, path string) []rule {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	start := -1
	for i, l := range lines {
		if strings.TrimRight(l, " ") == "rules:" {
			if start >= 0 {
				t.Fatalf("%s: more than one rules block", path)
			}
			start = i + 1
		}
	}
	if start < 0 {
		t.Fatalf("%s: no rules block", path)
	}
	var rules []rule
	for n, l := range lines[start:] {
		lineNo := start + n + 1
		if strings.TrimSpace(l) == "" {
			continue
		}
		if topLevelRE.MatchString(l) {
			t.Fatalf("%s:%d: a key after rules; keep rules last", path, lineNo)
		}
		if strings.Contains(l, "{{") || strings.Contains(l, "}}") {
			t.Fatalf("%s:%d: template logic inside rules is not allowed", path, lineNo)
		}
		var key, list string
		if m := ruleStartRE.FindStringSubmatch(l); m != nil {
			rules = append(rules, rule{})
			key, list = m[1], m[2]
		} else if m := ruleKeyRE.FindStringSubmatch(l); m != nil && len(rules) > 0 {
			key, list = m[1], m[2]
		} else {
			t.Fatalf("%s:%d: cannot read %q; rules must be `- key: [\"...\"]` flow lists", path, lineNo, l)
		}
		var vals []string
		if err := json.Unmarshal([]byte(list), &vals); err != nil {
			t.Fatalf("%s:%d: %q is not a list of quoted strings: %v", path, lineNo, list, err)
		}
		r := &rules[len(rules)-1]
		var dst *[]string
		switch key {
		case "apiGroups":
			dst = &r.APIGroups
		case "resources":
			dst = &r.Resources
		case "verbs":
			dst = &r.Verbs
		case "nonResourceURLs":
			dst = &r.NonResourceURLs
		default:
			// resourceNames, or anything newer, would need this test to
			// understand it first.
			t.Fatalf("%s:%d: rule key %q is not one this test understands", path, lineNo, key)
		}
		if *dst != nil {
			t.Fatalf("%s:%d: %s given twice in one rule", path, lineNo, key)
		}
		*dst = vals
	}
	if len(rules) == 0 {
		t.Fatalf("%s: rules block is empty", path)
	}
	return rules
}

// grant is one (group, resource, verb) or (non-resource URL, verb).
type grant struct{ group, resource, verb string }

func (g grant) String() string { return fmt.Sprintf("%q %s %s", g.group, g.resource, g.verb) }

func grants(t *testing.T, rules []rule) map[grant]bool {
	t.Helper()
	readOnly := map[string]bool{"get": true, "list": true, "watch": true}
	out := map[grant]bool{}
	for i, r := range rules {
		all := append(append(append(append([]string{}, r.APIGroups...), r.Resources...), r.Verbs...), r.NonResourceURLs...)
		for _, v := range all {
			if strings.Contains(v, "*") {
				t.Errorf("rule %d: wildcard %q", i, v)
			}
		}
		if len(r.Verbs) == 0 {
			t.Errorf("rule %d: no verbs", i)
		}
		for _, v := range r.Verbs {
			if !readOnly[v] {
				t.Errorf("rule %d: verb %q is not get, list or watch", i, v)
			}
		}
		for _, res := range r.Resources {
			low := strings.ToLower(res)
			if strings.Contains(low, "secret") || strings.Contains(low, "configmap") {
				t.Errorf("rule %d: grants %q", i, res)
			}
			if strings.Contains(res, "/") {
				t.Errorf("rule %d: subresource %q (pods/exec, pods/log, nodes/proxy, ... are never needed)", i, res)
			}
		}
		switch {
		case len(r.NonResourceURLs) > 0:
			if len(r.APIGroups) > 0 || len(r.Resources) > 0 {
				t.Errorf("rule %d: mixes nonResourceURLs with resources", i)
			}
			for _, u := range r.NonResourceURLs {
				for _, v := range r.Verbs {
					out[grant{"", u, v}] = true
				}
			}
		case len(r.APIGroups) == 0 || len(r.Resources) == 0:
			t.Errorf("rule %d: needs apiGroups and resources", i)
		default:
			for _, g := range r.APIGroups {
				for _, res := range r.Resources {
					for _, v := range r.Verbs {
						out[grant{g, res, v}] = true
					}
				}
			}
		}
	}
	return out
}

// needed maps the collector's API paths to what they require: a LIST of a
// cluster-wide collection, a GET of one object, a GET of /version.
func needed(t *testing.T) map[grant]bool {
	t.Helper()
	out := map[grant]bool{}
	for _, p := range k8s.AllowedPaths() {
		parts := strings.Split(strings.Trim(p, "/"), "/")
		switch {
		case p == k8s.PathVersion:
			out[grant{"", "/version", "get"}] = true
		case parts[0] == "api" && len(parts) == 3:
			out[grant{"", parts[2], "list"}] = true
		case parts[0] == "api" && len(parts) == 4:
			out[grant{"", parts[2], "get"}] = true
		case parts[0] == "apis" && len(parts) == 4:
			out[grant{parts[1], parts[3], "list"}] = true
		default:
			t.Fatalf("collector path %s: teach this test what it needs", p)
		}
	}
	return out
}

func TestClusterRoleIsReadOnlyAndMatchesTheCollector(t *testing.T) {
	rules := parseRules(t, filepath.Join(chartDir, "templates", "clusterrole.yaml"))
	granted := grants(t, rules)

	// Every path the collector reads is granted.
	for g := range needed(t) {
		if !granted[g] {
			t.Errorf("the collector needs %s, which the ClusterRole does not grant", g)
		}
	}
	// Nothing is granted on a resource the collector does not read (get /
	// list / watch on one it does read are all fine).
	reads := map[string]bool{}
	for g := range needed(t) {
		reads[g.group+"|"+g.resource] = true
	}
	var extra []string
	for g := range granted {
		if !reads[g.group+"|"+g.resource] {
			extra = append(extra, g.String())
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		t.Errorf("the ClusterRole grants what the collector never reads: %v", extra)
	}
	if !granted[grant{"", "/version", "get"}] || granted[grant{"", "/version", "list"}] {
		t.Error("nonResourceURLs /version must be get only")
	}
}

// The ClusterRole is the only role the chart defines, it is bound only to
// the chart's own ServiceAccount, and no other template carries rules.
func TestChartDefinesNoOtherAccess(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(chartDir, "templates", "*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("templates: %v", err)
	}
	roles := 0
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		base := filepath.Base(f)
		if m := roleKindRE.FindAllString(s, -1); len(m) > 0 {
			if base != "clusterrole.yaml" || len(m) != 1 || !strings.Contains(m[0], "ClusterRole") {
				t.Errorf("%s defines %v; the chart's only role is clusterrole.yaml's ClusterRole", base, m)
			}
			roles++
		}
		if base != "clusterrole.yaml" && regexp.MustCompile(`(?m)^\s*rules:`).MatchString(s) {
			t.Errorf("%s has a rules block", base)
		}
		if strings.Contains(s, "aggregationRule") || strings.Contains(s, "aggregate-to-") {
			t.Errorf("%s aggregates roles", base)
		}
		if regexp.MustCompile(`(?m)^kind:\s*(RoleBinding|ClusterRoleBinding)\s*$`).MatchString(s) && base != "clusterrolebinding.yaml" {
			t.Errorf("%s binds a role", base)
		}
	}
	if roles != 1 {
		t.Fatalf("found %d role definitions, want 1", roles)
	}
	b, err := os.ReadFile(filepath.Join(chartDir, "templates", "clusterrolebinding.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	binding := string(b)
	for _, want := range []string{
		"kind: ClusterRole\n  name: {{ include \"episki-sensor.fullname\" . }}",
		"  - kind: ServiceAccount\n    name: {{ include \"episki-sensor.fullname\" . }}\n    namespace: {{ .Release.Namespace }}",
	} {
		if !strings.Contains(binding, want) {
			t.Errorf("clusterrolebinding.yaml does not contain %q", want)
		}
	}
	if strings.Count(binding, "- kind:") != 1 {
		t.Error("the ClusterRoleBinding must have exactly one subject, the chart's ServiceAccount")
	}
}

// The Deployment runs the sensor as the hardened pod the README promises.
func TestDeploymentIsHardened(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(chartDir, "templates", "deployment.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	d := string(b)
	for _, want := range []string{
		"replicas: 1",
		"type: Recreate",
		"runAsNonRoot: true",
		"runAsUser: 65532",
		"fsGroupChangePolicy: OnRootMismatch",
		"type: RuntimeDefault",
		"privileged: false",
		"allowPrivilegeEscalation: false",
		"readOnlyRootFilesystem: true",
		"drop: [\"ALL\"]",
		"args: [\"k8s\"]",
		"readOnly: true",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("deployment.yaml lacks %q", want)
		}
	}
	for _, bad := range []string{"hostNetwork", "hostPID", "hostIPC", "hostPath", "add:", "privileged: true"} {
		if strings.Contains(d, bad) {
			t.Errorf("deployment.yaml contains %q", bad)
		}
	}
}
