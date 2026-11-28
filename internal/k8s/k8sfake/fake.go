// Package k8sfake is an in-process stand-in for the Kubernetes API server,
// for tests of the in-cluster collector. It serves LIST responses in pages
// (limit / continue, as the API server does), checks the bearer token,
// records every path requested, and can fail a path with a status.
package k8sfake

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"

	"github.com/episki/sensor/internal/k8s"
)

// Token is the bearer token the fake accepts.
const Token = "k8s-test-token"

// API is the fake API server.
type API struct {
	mu  sync.Mutex
	srv *httptest.Server
	// Objects are the items each LIST path returns; Singles are what a GET
	// of a path returns (/version, /api/v1/namespaces/kube-system).
	Objects map[string][]any
	Singles map[string]any
	// Fail makes a path answer with that status.
	Fail map[string]int
	// Requested records every path asked for, in order.
	Requested []string
	// PageSizeCap, when set, pages at most that many items regardless of
	// the client's limit, to exercise continue.
	PageSizeCap int
}

// New starts a fake API server serving a small cluster (see Default).
func New() *API {
	a := &API{Objects: map[string][]any{}, Singles: map[string]any{}, Fail: map[string]int{}}
	Default(a)
	a.srv = httptest.NewTLSServer(http.HandlerFunc(a.serve))
	return a
}

// Close stops the server.
func (a *API) Close() { a.srv.Close() }

// Client is a collector client for this server.
func (a *API) Client() *k8s.Client { return a.ClientWithToken(Token) }

// ClientWithToken is a client presenting tok.
func (a *API) ClientWithToken(tok string) *k8s.Client {
	return k8s.NewClient(a.srv.URL, a.srv.Client(), func() (string, error) { return tok, nil })
}

// Set replaces a LIST path's items.
func (a *API) Set(path string, items ...any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Objects[path] = items
}

// SetPageSizeCap pages at most n items per response (0: the client's limit).
func (a *API) SetPageSizeCap(n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.PageSizeCap = n
}

// SetSingle replaces what a GET of path returns.
func (a *API) SetSingle(path string, v any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Singles[path] = v
}

// SetFail makes path answer status (0: normal).
func (a *API) SetFail(path string, status int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if status == 0 {
		delete(a.Fail, path)
		return
	}
	a.Fail[path] = status
}

// Paths returns a copy of the requested paths.
func (a *API) Paths() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.Requested...)
}

func (a *API) serve(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.Requested = append(a.Requested, r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+Token {
		status(w, http.StatusUnauthorized, "Unauthorized", "")
		return
	}
	if st := a.Fail[r.URL.Path]; st != 0 {
		status(w, st, http.StatusText(st), `serviceaccount "episki-sensor" cannot list this resource`)
		return
	}
	if v, ok := a.Singles[r.URL.Path]; ok {
		_ = json.NewEncoder(w).Encode(v)
		return
	}
	items, ok := a.Objects[r.URL.Path]
	if !ok {
		status(w, http.StatusNotFound, "NotFound", "the server could not find the requested resource")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if a.PageSizeCap > 0 && (limit == 0 || limit > a.PageSizeCap) {
		limit = a.PageSizeCap
	}
	start, _ := strconv.Atoi(r.URL.Query().Get("continue"))
	if start < 0 || start > len(items) {
		status(w, http.StatusGone, "Expired", "continue token expired")
		return
	}
	end := len(items)
	if limit > 0 && start+limit < end {
		end = start + limit
	}
	cont := ""
	if end < len(items) {
		cont = strconv.Itoa(end)
	}
	page := items[start:end]
	if page == nil {
		page = []any{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"kind": "List", "apiVersion": "v1",
		"metadata": map[string]any{"continue": cont, "resourceVersion": "1"},
		"items":    page,
	})
}

func status(w http.ResponseWriter, code int, reason, msg string) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"kind": "Status", "apiVersion": "v1", "status": "Failure",
		"reason": reason, "message": msg, "code": code,
	})
}

// UID is a well-formed uid ending in n.
func UID(n int) string {
	s := "000000000000" + strconv.Itoa(n)
	return "00000000-0000-4000-8000-" + s[len(s)-12:]
}

// Meta is object metadata.
func Meta(uid, ns, name string, owners ...string) map[string]any {
	m := map[string]any{"uid": uid, "name": name}
	if ns != "" {
		m["namespace"] = ns
	}
	if len(owners) > 0 {
		var refs []any
		for _, kind := range owners {
			refs = append(refs, map[string]any{"kind": kind, "name": "owner", "uid": UID(9999)})
		}
		m["ownerReferences"] = refs
	}
	return m
}

// PodSpec builds a pod spec with one container per image; privileged marks
// the first container privileged.
func PodSpec(privileged, hostNetwork bool, images ...string) map[string]any {
	var cs []any
	for i, img := range images {
		c := map[string]any{"name": "c" + strconv.Itoa(i), "image": img, "env": []any{map[string]any{"name": "PASSWORD", "value": "must-not-matter"}}}
		if i == 0 && privileged {
			c["securityContext"] = map[string]any{"privileged": true}
		}
		cs = append(cs, c)
	}
	return map[string]any{"containers": cs, "hostNetwork": hostNetwork}
}

// Default fills a with a small cluster: two nodes, a namespace with a
// network policy and two without, one of each workload kind plus the owned
// objects that must not count, and bindings.
func Default(a *API) {
	a.Singles[k8s.PathVersion] = map[string]any{"major": "1", "minor": "30", "gitVersion": "v1.30.4-eks-a737599", "platform": "linux/amd64"}
	a.Singles[k8s.PathKubeSystem] = map[string]any{"metadata": Meta("5f0e0c1a-0000-4000-8000-0000000000aa", "", "kube-system")}
	a.Objects[k8s.PathNodes] = []any{
		map[string]any{
			"metadata": Meta(UID(2), "", "ip-10-0-1-2.ec2.internal"),
			"spec":     map[string]any{"providerID": "aws:///us-east-1a/i-0abc1234def567890"},
			"status": map[string]any{
				"nodeInfo": map[string]any{"osImage": "Amazon Linux 2023", "kernelVersion": "6.1.0", "kubeletVersion": "v1.30.4-eks-a737599", "containerRuntimeVersion": "containerd://1.7.11", "architecture": "amd64"},
				"addresses": []any{
					map[string]any{"type": "InternalIP", "address": "10.0.1.2"},
					map[string]any{"type": "InternalIP", "address": "10.0.1.2"},
					map[string]any{"type": "ExternalIP", "address": "54.1.2.3"},
					map[string]any{"type": "Hostname", "address": "ip-10-0-1-2"},
				},
				"conditions": []any{map[string]any{"type": "MemoryPressure", "status": "False"}, map[string]any{"type": "Ready", "status": "True"}},
			},
		},
		map[string]any{
			"metadata": Meta(UID(1), "", "ip-10-0-1-1.ec2.internal"),
			"status":   map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "Unknown"}}},
		},
	}
	a.Objects[k8s.PathNamespaces] = []any{
		map[string]any{"metadata": Meta(UID(10), "", "default")},
		map[string]any{"metadata": Meta(UID(11), "", "kube-system")},
		map[string]any{"metadata": Meta(UID(12), "", "payments")},
	}
	a.Objects[k8s.PathNetworkPolicies] = []any{
		map[string]any{"metadata": Meta(UID(20), "payments", "default-deny")},
	}
	tmpl := func(spec map[string]any) map[string]any { return map[string]any{"spec": spec} }
	a.Objects[k8s.PathDeployments] = []any{
		map[string]any{"metadata": Meta(UID(100), "payments", "api"), "spec": map[string]any{"replicas": 3, "template": tmpl(map[string]any{
			"serviceAccountName": "api",
			"initContainers":     []any{map[string]any{"name": "migrate", "image": "registry.example.com/api:1.2"}},
			"containers": []any{
				map[string]any{"name": "api", "image": "registry.example.com/api:1.2"},
				map[string]any{"name": "sidecar", "image": "envoyproxy/envoy:v1.31.0", "securityContext": map[string]any{"privileged": false}},
			},
		})}},
	}
	a.Objects[k8s.PathStatefulSets] = []any{
		map[string]any{"metadata": Meta(UID(101), "payments", "db"), "spec": map[string]any{"template": tmpl(PodSpec(false, false, "postgres:16"))}},
	}
	a.Objects[k8s.PathDaemonSets] = []any{
		map[string]any{"metadata": Meta(UID(102), "kube-system", "kube-proxy"), "spec": map[string]any{"template": tmpl(map[string]any{
			"hostNetwork": true, "hostPID": true,
			"containers": []any{map[string]any{"name": "kube-proxy", "image": "kube-proxy:v1.30.4", "securityContext": map[string]any{"privileged": true}}},
		})}, "status": map[string]any{"desiredNumberScheduled": 2}},
	}
	a.Objects[k8s.PathReplicaSets] = []any{
		map[string]any{"metadata": Meta(UID(103), "payments", "api-7d9f", "Deployment"), "spec": map[string]any{"replicas": 3, "template": tmpl(PodSpec(false, false, "registry.example.com/api:1.2"))}},
		map[string]any{"metadata": Meta(UID(104), "default", "orphan-rs"), "spec": map[string]any{"template": tmpl(PodSpec(false, false, "busybox:1.36"))}},
	}
	a.Objects[k8s.PathCronJobs] = []any{
		map[string]any{"metadata": Meta(UID(105), "payments", "nightly"), "spec": map[string]any{"jobTemplate": map[string]any{"spec": map[string]any{"template": tmpl(PodSpec(false, false, "registry.example.com/batch:3"))}}}},
	}
	a.Objects[k8s.PathJobs] = []any{
		map[string]any{"metadata": Meta(UID(106), "payments", "nightly-2911", "CronJob"), "spec": map[string]any{"template": tmpl(PodSpec(false, false, "registry.example.com/batch:3"))}},
		map[string]any{"metadata": Meta(UID(107), "default", "one-off"), "spec": map[string]any{"template": tmpl(PodSpec(false, false, "alpine:3.20"))}},
	}
	a.Objects[k8s.PathPods] = []any{
		map[string]any{"metadata": Meta(UID(108), "payments", "api-7d9f-x1", "ReplicaSet"), "spec": PodSpec(false, false, "registry.example.com/api:1.2")},
		map[string]any{"metadata": Meta(UID(109), "kube-system", "kube-apiserver-node1", "Node"), "spec": PodSpec(true, true, "kube-apiserver:v1.30.4")},
		map[string]any{"metadata": Meta(UID(110), "default", "debug"), "spec": map[string]any{
			"hostIPC": true, "serviceAccount": "legacy",
			"containers":          []any{map[string]any{"name": "a", "image": "nicolaka/netshoot"}},
			"ephemeralContainers": []any{map[string]any{"name": "dbg", "image": "busybox:1.36", "securityContext": map[string]any{"privileged": true}}},
		}},
	}
	a.Objects[k8s.PathClusterRoleBindings] = []any{
		map[string]any{"metadata": Meta(UID(200), "", "cluster-admin"), "roleRef": map[string]any{"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": []any{map[string]any{"kind": "Group", "name": "system:masters"}}},
		map[string]any{"metadata": Meta(UID(201), "", "ci"), "roleRef": map[string]any{"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": []any{
			map[string]any{"kind": "ServiceAccount", "name": "deployer", "namespace": "ci"},
			map[string]any{"kind": "User", "name": "alice@example.com"},
		}},
		map[string]any{"metadata": Meta(UID(202), "", "ops-admin"), "roleRef": map[string]any{"kind": "ClusterRole", "name": "admin"}, "subjects": []any{map[string]any{"kind": "Group", "name": "ops"}}},
		map[string]any{"metadata": Meta(UID(203), "", "viewers"), "roleRef": map[string]any{"kind": "ClusterRole", "name": "view"}, "subjects": []any{map[string]any{"kind": "Group", "name": "everyone"}}},
	}
	a.Objects[k8s.PathRoleBindings] = []any{
		map[string]any{"metadata": Meta(UID(210), "payments", "break-glass"), "roleRef": map[string]any{"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "breakglass"}}},
		map[string]any{"metadata": Meta(UID(211), "payments", "owners"), "roleRef": map[string]any{"kind": "ClusterRole", "name": "admin"}, "subjects": []any{map[string]any{"kind": "User", "name": "bob@example.com"}}},
	}
}
