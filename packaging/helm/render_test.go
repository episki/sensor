package helm_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"text/template"
)

// Helm is not a dependency of this repository, so this file renders the
// chart with text/template and stand-ins for the handful of Helm and Sprig
// functions the templates use. It is no substitute for `helm lint` /
// `helm template` (run those before a chart release), but it catches a
// template that does not parse, a value the templates read that values.yaml
// does not define, and a rendering that leaves a value out.

// parseValues reads values.yaml: block maps, scalars and flow lists only.
// Anything else (a block list, an anchor) is an error, so the test never
// renders with values it misread.
func parseValues(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	root := map[string]any{}
	type frame struct {
		indent int
		m      map[string]any
	}
	stack := []frame{{-1, root}}
	keyRE := regexp.MustCompile(`^( *)([A-Za-z][A-Za-z0-9_]*):(?: (.*))?$`)
	for n, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := keyRE.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("values.yaml:%d: cannot read %q", n+1, line)
		}
		indent, key, val := len(m[1]), m[2], strings.TrimSpace(m[3])
		for len(stack) > 1 && indent <= stack[len(stack)-1].indent {
			stack = stack[:len(stack)-1]
		}
		parent := stack[len(stack)-1].m
		if val == "" {
			child := map[string]any{}
			parent[key] = child
			stack = append(stack, frame{indent, child})
			continue
		}
		v, err := scalar(val)
		if err != nil {
			return nil, fmt.Errorf("values.yaml:%d: %w", n+1, err)
		}
		parent[key] = v
	}
	return root, nil
}

func scalar(s string) (any, error) {
	switch {
	case s == "[]":
		return []any{}, nil
	case s == "{}":
		return map[string]any{}, nil
	case strings.HasPrefix(s, "["):
		if !strings.HasSuffix(s, "]") {
			return nil, fmt.Errorf("unterminated list %q", s)
		}
		var out []any
		for _, p := range strings.Split(s[1:len(s)-1], ",") {
			out = append(out, strings.Trim(strings.TrimSpace(p), `"`))
		}
		return out, nil
	case strings.HasPrefix(s, `"`):
		u, err := strconv.Unquote(s)
		return u, err
	case s == "true" || s == "false":
		return s == "true", nil
	case strings.ContainsAny(s, "&*!|>{"):
		return nil, fmt.Errorf("unsupported YAML %q", s)
	}
	if i, err := strconv.Atoi(s); err == nil {
		return i, nil
	}
	return s, nil
}

// toYAML renders values the templates pass to toYaml: maps (sorted keys),
// lists and scalars.
func toYAML(v any) string {
	var b strings.Builder
	var walk func(v any, indent string)
	walk = func(v any, indent string) {
		switch t := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				switch c := t[k].(type) {
				case map[string]any, []any:
					if reflect.ValueOf(c).Len() == 0 {
						fmt.Fprintf(&b, "%s%s: %s\n", indent, k, map[bool]string{true: "{}", false: "[]"}[isMap(c)])
						continue
					}
					fmt.Fprintf(&b, "%s%s:\n", indent, k)
					walk(c, indent+"  ")
				default:
					fmt.Fprintf(&b, "%s%s: %v\n", indent, k, c)
				}
			}
		case []any:
			for _, it := range t {
				fmt.Fprintf(&b, "%s- %v\n", indent, it)
			}
		default:
			fmt.Fprintf(&b, "%s%v\n", indent, t)
		}
	}
	walk(v, "")
	return strings.TrimRight(b.String(), "\n")
}

func isMap(v any) bool { _, ok := v.(map[string]any); return ok }

func empty(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.String, reflect.Map, reflect.Slice:
		return rv.Len() == 0
	case reflect.Bool:
		return !rv.Bool()
	case reflect.Int:
		return rv.Int() == 0
	}
	return false
}

var errFail = errors.New("fail")

// render renders every template of the chart with vals; it returns the
// output per file.
func render(t *testing.T, vals map[string]any) (map[string]string, error) {
	t.Helper()
	root := template.New("chart")
	funcs := template.FuncMap{
		"include": func(name string, data any) (string, error) {
			var b bytes.Buffer
			err := root.ExecuteTemplate(&b, name, data)
			return b.String(), err
		},
		"nindent": func(n int, s string) string {
			pad := strings.Repeat(" ", n)
			return "\n" + pad + strings.ReplaceAll(s, "\n", "\n"+pad)
		},
		"toYaml": toYAML,
		"required": func(msg string, v any) (any, error) {
			if empty(v) {
				return nil, fmt.Errorf("%w: %s", errFail, msg)
			}
			return v, nil
		},
		"fail":    func(msg string) (string, error) { return "", fmt.Errorf("%w: %s", errFail, msg) },
		"default": func(d, v any) any { return map[bool]any{true: d, false: v}[empty(v)] },
		"quote":   func(v any) string { return strconv.Quote(fmt.Sprint(v)) },
		"trunc": func(n int, s string) string {
			if len(s) > n {
				return s[:n]
			}
			return s
		},
		"trimSuffix": func(suf, s string) string { return strings.TrimSuffix(s, suf) },
		"contains":   func(sub, s string) bool { return strings.Contains(s, sub) },
		"replace":    func(old, new, s string) string { return strings.ReplaceAll(s, old, new) },
	}
	root.Funcs(funcs)
	files, err := filepath.Glob(filepath.Join(chartDir, "templates", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := root.New(filepath.Base(f)).Parse(string(raw)); err != nil {
			t.Fatalf("%s does not parse: %v", f, err)
		}
	}
	data := map[string]any{
		"Values":  vals,
		"Chart":   map[string]any{"Name": "episki-sensor", "Version": "0.1.0", "AppVersion": "0.1.0"},
		"Release": map[string]any{"Name": "episki-sensor", "Namespace": "episki", "Service": "Helm"},
	}
	out := map[string]string{}
	for _, f := range files {
		base := filepath.Base(f)
		if strings.HasPrefix(base, "_") {
			continue
		}
		var b bytes.Buffer
		if err := root.Lookup(base).Option("missingkey=error").Execute(&b, data); err != nil {
			return nil, err
		}
		out[base] = b.String()
	}
	return out, nil
}

func defaults(t *testing.T) map[string]any {
	t.Helper()
	v, err := parseValues(filepath.Join(chartDir, "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func set(vals map[string]any, path string, v any) {
	parts := strings.Split(path, ".")
	m := vals
	for _, p := range parts[:len(parts)-1] {
		m = m[p].(map[string]any)
	}
	m[parts[len(parts)-1]] = v
}

// Every .Values path a template reads is defined in values.yaml.
func TestTemplatesReadOnlyDefinedValues(t *testing.T) {
	vals := defaults(t)
	files, _ := filepath.Glob(filepath.Join(chartDir, "templates", "*"))
	ref := regexp.MustCompile(`\.Values((?:\.[A-Za-z][A-Za-z0-9_]*)+)`)
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		for _, m := range ref.FindAllStringSubmatch(string(raw), -1) {
			var cur any = vals
			for _, p := range strings.Split(strings.TrimPrefix(m[1], "."), ".") {
				mm, ok := cur.(map[string]any)
				if !ok {
					t.Errorf("%s: .Values%s goes through a non-map", filepath.Base(f), m[1])
					break
				}
				if cur, ok = mm[p]; !ok {
					t.Errorf("%s: .Values%s is not in values.yaml", filepath.Base(f), m[1])
					break
				}
			}
		}
	}
}

func TestRenderRequiresURLClusterNameAndToken(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		mutate     func(map[string]any)
	}{
		{"no url", "episki.url is required", func(v map[string]any) { set(v, "episki.url", "") }},
		{"no cluster name", "cluster.name is required", func(v map[string]any) { set(v, "cluster.name", "") }},
		{"no token", "enrollment.existingSecret", func(v map[string]any) { set(v, "enrollment.existingSecret", "") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := defaults(t)
			set(v, "episki.url", "https://app.example.com")
			set(v, "cluster.name", "prod")
			set(v, "enrollment.existingSecret", "episki-enrollment")
			tc.mutate(v)
			_, err := render(t, v)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRenderWithAnExistingSecretAndPersistence(t *testing.T) {
	v := defaults(t)
	set(v, "episki.url", "https://app.example.com")
	set(v, "cluster.name", "prod")
	set(v, "cluster.cloudResourceId", "arn:aws:eks:us-east-1:123456789012:cluster/prod")
	set(v, "enrollment.existingSecret", "episki-enrollment")
	out, err := render(t, v)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range out {
		if strings.Contains(s, "<no value>") {
			t.Errorf("%s renders <no value>:\n%s", name, s)
		}
	}
	if strings.TrimSpace(out["secret.yaml"]) != "" {
		t.Error("a Secret was rendered although existingSecret is set")
	}
	if !strings.Contains(out["pvc.yaml"], "kind: PersistentVolumeClaim") {
		t.Error("no PVC with persistence enabled")
	}
	d := out["deployment.yaml"]
	for _, want := range []string{
		`image: "ghcr.io/episki/sensor:0.1.0"`,
		"value: \"https://app.example.com\"",
		"name: EPISKI_SENSOR_CLUSTER_CLOUD_RESOURCE_ID\n              value: \"arn:aws:eks:us-east-1:123456789012:cluster/prod\"",
		"secretName: episki-enrollment",
		"- key: token",
		"claimName: episki-sensor-state",
		"serviceAccountName: episki-sensor",
		"memory: 512Mi",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("deployment lacks %q:\n%s", want, d)
		}
	}
	if strings.Contains(d, "emptyDir") {
		t.Error("emptyDir with persistence enabled")
	}
	if !strings.Contains(out["clusterrolebinding.yaml"], "namespace: episki") {
		t.Error("binding subject is not in the release namespace")
	}
}

func TestRenderWithAnInlineTokenAndNoPersistence(t *testing.T) {
	v := defaults(t)
	set(v, "episki.url", "https://app.example.com")
	set(v, "cluster.name", "prod")
	set(v, "enrollment.token", "epe_"+strings.Repeat("A", 43))
	set(v, "persistence.enabled", false)
	out, err := render(t, v)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out["secret.yaml"], "name: episki-sensor-enrollment") || !strings.Contains(out["secret.yaml"], "token: \"epe_") {
		t.Errorf("secret = %s", out["secret.yaml"])
	}
	if strings.TrimSpace(out["pvc.yaml"]) != "" {
		t.Error("a PVC was rendered with persistence disabled")
	}
	d := out["deployment.yaml"]
	if !strings.Contains(d, "emptyDir:") || !strings.Contains(d, "secretName: episki-sensor-enrollment") || strings.Contains(d, "CLOUD_RESOURCE_ID") {
		t.Errorf("deployment:\n%s", d)
	}
	if !strings.Contains(out["NOTES.txt"], "persistence.enabled is false") {
		t.Error("NOTES does not warn about persistence")
	}
}
