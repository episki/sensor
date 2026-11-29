package k8s_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/episki/sensor/internal/k8s"
	"github.com/episki/sensor/internal/k8s/k8sfake"
	"github.com/episki/sensor/internal/protocol"
)

const eksARN = "arn:aws:eks:us-east-1:123456789012:cluster/prod"

func collector(api *k8sfake.API) *k8s.Collector {
	return &k8s.Collector{API: api.Client(), ClusterName: "prod", CloudResourceID: eksARN}
}

func collect(t *testing.T, api *k8sfake.API) *k8s.Snapshot {
	t.Helper()
	snap, err := collector(api).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestCollectIdentityAndHostFacts(t *testing.T) {
	api := k8sfake.New()
	defer api.Close()
	snap := collect(t, api)
	h := snap.Host
	if h.Hostname != "prod" || h.HardwareUUID != "5f0e0c1a-0000-4000-8000-0000000000aa" {
		t.Fatalf("host = %+v", h)
	}
	if *h.HardwareType != "k8s_cluster" || *h.OSFamily != "other" || *h.CloudResourceID != eksARN {
		t.Fatalf("host = %+v", h)
	}
	if h.SerialNumber != nil || h.MACAddresses != nil || h.IPAddresses != nil {
		t.Fatalf("host carries machine facts: %+v", h)
	}
}

func TestCollectSummary(t *testing.T) {
	api := k8sfake.New()
	defer api.Close()
	snap := collect(t, api)
	if len(snap.Problems) != 0 {
		t.Fatalf("problems: %v", snap.Problems)
	}
	s := snap.Summary
	if s == nil {
		t.Fatal("no summary")
	}
	want := &protocol.ClusterSummary{
		Version:              "v1.30.4-eks-a737599",
		Platform:             strPtr("eks"),
		NodeCount:            2,
		WorkloadCount:        7, // api, db, kube-proxy, orphan-rs, nightly, one-off, debug
		PrivilegedWorkloads:  2, // kube-proxy, debug (ephemeral container)
		HostNetworkWorkloads: 1, // kube-proxy
		// payments has a NetworkPolicy.
		NamespacesWithoutNetworkPolicy: []string{"default", "kube-system"},
		// cluster-admin anywhere, admin only cluster-wide: not view, not
		// the namespace admin RoleBinding.
		ClusterAdminSubjects: []string{
			"Group:ops", "Group:system:masters", "ServiceAccount:ci/deployer",
			"ServiceAccount:payments/breakglass", "User:alice@example.com",
		},
	}
	if !reflect.DeepEqual(s, want) {
		got, _ := json.MarshalIndent(s, "", " ")
		exp, _ := json.MarshalIndent(want, "", " ")
		t.Fatalf("summary\n got %s\nwant %s", got, exp)
	}
}

func TestCollectNodes(t *testing.T) {
	api := k8sfake.New()
	defer api.Close()
	snap := collect(t, api)
	nodes := snap.Report.Nodes
	if len(nodes) != 2 || nodes[0].UID != k8sfake.UID(1) {
		t.Fatalf("nodes = %+v", nodes)
	}
	bare, eks := nodes[0], nodes[1]
	if bare.Ready == nil || *bare.Ready || bare.ProviderID != nil || bare.InternalIPs != nil {
		t.Fatalf("bare node = %+v", bare)
	}
	if *eks.ProviderID != "aws:///us-east-1a/i-0abc1234def567890" || *eks.OSImage != "Amazon Linux 2023" ||
		*eks.KernelVersion != "6.1.0" || *eks.KubeletVersion != "v1.30.4-eks-a737599" ||
		*eks.ContainerRuntime != "containerd://1.7.11" || *eks.Architecture != "amd64" || !*eks.Ready {
		t.Fatalf("eks node = %+v", eks)
	}
	if strings.Join(eks.InternalIPs, ",") != "10.0.1.2" {
		t.Fatalf("internal ips = %v (external and hostname addresses must not count)", eks.InternalIPs)
	}
}

func TestCollectWorkloads(t *testing.T) {
	api := k8sfake.New()
	defer api.Close()
	snap := collect(t, api)
	byName := map[string]protocol.ClusterWorkload{}
	for _, w := range snap.Report.Workloads {
		byName[w.Kind+"/"+w.Namespace+"/"+w.Name] = w
	}
	for _, owned := range []string{"ReplicaSet/payments/api-7d9f", "Job/payments/nightly-2911", "Pod/payments/api-7d9f-x1", "Pod/kube-system/kube-apiserver-node1"} {
		if _, ok := byName[owned]; ok {
			t.Errorf("%s is owned and must not be a workload of its own", owned)
		}
	}
	if len(byName) != 7 {
		t.Fatalf("workloads = %v", keys(byName))
	}
	api1 := byName["Deployment/payments/api"]
	if strings.Join(api1.Images, ",") != "registry.example.com/api:1.2,envoyproxy/envoy:v1.31.0" || *api1.Replicas != 3 ||
		*api1.ServiceAccount != "api" || api1.Privileged || api1.HostNetwork {
		t.Fatalf("api = %+v", api1)
	}
	if db := byName["StatefulSet/payments/db"]; *db.Replicas != 1 || *db.ServiceAccount != "default" {
		t.Fatalf("db (replicas default to 1, service account to default) = %+v", db)
	}
	if kp := byName["DaemonSet/kube-system/kube-proxy"]; !kp.Privileged || !kp.HostNetwork || !kp.HostPID || kp.HostIPC || *kp.Replicas != 2 {
		t.Fatalf("kube-proxy = %+v", kp)
	}
	if cj := byName["CronJob/payments/nightly"]; cj.Replicas != nil || strings.Join(cj.Images, ",") != "registry.example.com/batch:3" {
		t.Fatalf("cronjob = %+v", cj)
	}
	if _, ok := byName["Job/default/one-off"]; !ok {
		t.Fatal("a Job no CronJob owns is a workload")
	}
	if _, ok := byName["ReplicaSet/default/orphan-rs"]; !ok {
		t.Fatal("a ReplicaSet nothing owns is a workload")
	}
	dbg := byName["Pod/default/debug"]
	if !dbg.Privileged || !dbg.HostIPC || *dbg.ServiceAccount != "legacy" || strings.Join(dbg.Images, ",") != "nicolaka/netshoot,busybox:1.36" {
		t.Fatalf("bare pod = %+v", dbg)
	}
	// Nothing from a container's env reaches the report.
	raw, _ := json.Marshal(snap.Report)
	if strings.Contains(string(raw), "must-not-matter") || strings.Contains(string(raw), "PASSWORD") {
		t.Fatal("container environment leaked into the report")
	}
}

func TestCollectPagesWithContinue(t *testing.T) {
	api := k8sfake.New()
	defer api.Close()
	whole := collect(t, api)
	api.SetPageSizeCap(1)
	paged := collect(t, api)
	if !reflect.DeepEqual(whole.Report, paged.Report) || !reflect.DeepEqual(whole.Summary, paged.Summary) {
		t.Fatal("paged collection differs from a single page")
	}
	pods := 0
	for _, p := range api.Paths() {
		if p == k8s.PathPods {
			pods++
		}
	}
	if pods < 4 { // once for the first run, three pages for the second
		t.Fatalf("pods listed %d times; continue not followed", pods)
	}
}

func TestCollectNeverAsksForSecretsOrConfigMaps(t *testing.T) {
	api := k8sfake.New()
	defer api.Close()
	collect(t, api)
	for _, p := range api.Paths() {
		if strings.Contains(p, "secret") || strings.Contains(p, "configmap") {
			t.Fatalf("collector requested %s", p)
		}
	}
	c := api.Client()
	for _, p := range []string{"/api/v1/secrets", "/api/v1/namespaces/kube-system/secrets", "/api/v1/configmaps", "/api/v1/namespaces/kube-system/configmaps/aws-auth", "/api/v1/pods/../secrets"} {
		var out map[string]any
		if err := c.Get(context.Background(), p, &out); !errors.Is(err, k8s.ErrPathNotAllowed) {
			t.Errorf("Get(%s) = %v, want ErrPathNotAllowed", p, err)
		}
	}
}

func TestFailedWorkloadListDropsSummaryAndReport(t *testing.T) {
	api := k8sfake.New()
	defer api.Close()
	api.SetFail(k8s.PathPods, http.StatusForbidden)
	snap := collect(t, api)
	if snap.Summary != nil || snap.Report != nil {
		t.Fatalf("summary=%v report=%v, want both nil", snap.Summary, snap.Report)
	}
	if len(snap.Problems) != 1 || !strings.Contains(snap.Problems[0], "workloads") || !strings.Contains(snap.Problems[0], "403") {
		t.Fatalf("problems = %v", snap.Problems)
	}
}

func TestFailedSummaryInputKeepsReport(t *testing.T) {
	for _, path := range []string{k8s.PathNetworkPolicies, k8s.PathNamespaces, k8s.PathClusterRoleBindings, k8s.PathRoleBindings, k8s.PathVersion} {
		t.Run(path, func(t *testing.T) {
			api := k8sfake.New()
			defer api.Close()
			api.SetFail(path, http.StatusForbidden)
			snap := collect(t, api)
			if snap.Summary != nil {
				t.Fatal("a summary built without all its inputs was produced")
			}
			if snap.Report == nil || len(snap.Report.Nodes) != 2 || len(snap.Report.Workloads) != 7 {
				t.Fatalf("report = %+v", snap.Report)
			}
		})
	}
}

func TestOverTheNodeCapSkipsReportButKeepsSummary(t *testing.T) {
	api := k8sfake.New()
	defer api.Close()
	nodes := make([]any, protocol.MaxNodes+1)
	for i := range nodes {
		nodes[i] = map[string]any{"metadata": k8sfake.Meta(k8sfake.UID(10000+i), "", fmt.Sprintf("n%d", i))}
	}
	api.Set(k8s.PathNodes, nodes...)
	snap := collect(t, api)
	if snap.Report != nil {
		t.Fatal("a report over the node cap was built")
	}
	if snap.Summary == nil || snap.Summary.NodeCount != protocol.MaxNodes+1 {
		t.Fatalf("summary = %+v", snap.Summary)
	}
	if snap.Nodes != protocol.MaxNodes+1 || !strings.Contains(strings.Join(snap.Problems, ";"), "cap") {
		t.Fatalf("nodes=%d problems=%v", snap.Nodes, snap.Problems)
	}
}

func TestOverTheWorkloadCapSkipsReport(t *testing.T) {
	api := k8sfake.New()
	defer api.Close()
	pods := make([]any, protocol.MaxWorkloads+1)
	for i := range pods {
		pods[i] = map[string]any{"metadata": k8sfake.Meta(k8sfake.UID(100000+i), "default", fmt.Sprintf("p%d", i)), "spec": k8sfake.PodSpec(i%2 == 0, false, "busybox")}
	}
	api.Set(k8s.PathPods, pods...)
	snap := collect(t, api)
	if snap.Report != nil {
		t.Fatal("a report over the workload cap was built")
	}
	if snap.Summary == nil || snap.Summary.WorkloadCount != protocol.MaxWorkloads+1+6 || snap.Summary.PrivilegedWorkloads != (protocol.MaxWorkloads+2)/2+1 {
		t.Fatalf("summary = %+v", snap.Summary)
	}
}

func TestSummaryListsAreSortedAndCapped(t *testing.T) {
	var ns []string
	var admins []string
	for i := 150; i > 0; i-- {
		ns = append(ns, fmt.Sprintf("ns-%03d", i))
		admins = append(admins, fmt.Sprintf("User:u%03d", i))
	}
	s := k8s.Summarize("v1.31.0", nil, nil, ns, admins)
	if len(s.NamespacesWithoutNetworkPolicy) != 100 || s.NamespacesWithoutNetworkPolicy[0] != "ns-001" || len(s.ClusterAdminSubjects) != 100 {
		t.Fatalf("summary = %+v", s)
	}
	if s.Platform != nil {
		t.Fatalf("platform = %v for an upstream version and no nodes", *s.Platform)
	}
	empty := k8s.Summarize("v1.31.0", nil, nil, nil, nil)
	raw, _ := json.Marshal(empty)
	if !strings.Contains(string(raw), `"namespaces_without_network_policy":[]`) || !strings.Contains(string(raw), `"cluster_admin_subjects":[]`) {
		t.Fatalf("empty lists must be [] not null: %s", raw)
	}
}

func TestPlatformFromVersionOrNodes(t *testing.T) {
	aks := []protocol.ClusterNode{{ProviderID: strPtr("azure:///subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/mc/providers/Microsoft.Compute/virtualMachineScaleSets/vmss/virtualMachines/0")}}
	for _, tc := range []struct {
		version string
		nodes   []protocol.ClusterNode
		want    string
	}{
		{"v1.30.5-gke.1014001", nil, "gke"},
		{"v1.30.4-eks-a737599", nil, "eks"},
		{"v1.30.3", aks, "aks"},
		{"v1.30.3", nil, ""},
	} {
		got := k8s.Summarize(tc.version, tc.nodes, nil, nil, nil).Platform
		if (got == nil) != (tc.want == "") || (got != nil && *got != tc.want) {
			t.Errorf("platform(%s) = %v, want %q", tc.version, got, tc.want)
		}
	}
}

func TestIdentityFailureFailsCollect(t *testing.T) {
	api := k8sfake.New()
	defer api.Close()
	api.SetFail(k8s.PathKubeSystem, http.StatusForbidden)
	if _, err := collector(api).Collect(context.Background()); err == nil || !k8s.IsForbidden(err) {
		t.Fatalf("err = %v, want a 403", err)
	}
	api.SetFail(k8s.PathKubeSystem, 0)
	c := collector(api)
	c.ClusterName = "  "
	if _, err := c.Collect(context.Background()); err == nil {
		t.Fatal("collected without a cluster name")
	}
	c = collector(api)
	c.CloudResourceID = "i-0abc"
	if _, err := c.Collect(context.Background()); err == nil {
		t.Fatal("accepted an invalid cloud resource id")
	}
}

func TestValidCloudResourceID(t *testing.T) {
	for id, want := range map[string]bool{
		eksARN: true,
		"arn:aws-us-gov:eks:us-gov-west-1:123456789012:cluster/x":                                                                         true,
		"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/aks1": true,
		"https://container.googleapis.com/v1/projects/p/locations/us-central1/clusters/c":                                                 true,
		"arn:aws:eks:us-east-1:12345:cluster/short-account":                                                                               false,
		"prod-cluster": false,
		"":             false,
	} {
		if got := k8s.ValidCloudResourceID(id); got != want {
			t.Errorf("ValidCloudResourceID(%q) = %v, want %v", id, got, want)
		}
	}
}

func TestInClusterNeedsThePodEnvironment(t *testing.T) {
	if _, err := k8s.InCluster(func(string) string { return "" }); err == nil {
		t.Fatal("InCluster without KUBERNETES_SERVICE_HOST succeeded")
	}
	env := map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1", "KUBERNETES_SERVICE_PORT": "not-a-port"}
	if _, err := k8s.InCluster(func(k string) string { return env[k] }); err == nil {
		t.Fatal("InCluster with a bad port succeeded")
	}
}

func TestUnauthorizedTokenIsAnError(t *testing.T) {
	api := k8sfake.New()
	defer api.Close()
	bad := &k8s.Collector{API: api.ClientWithToken("wrong"), ClusterName: "x"}
	if _, err := bad.Collect(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v", err)
	}
}

func keys(m map[string]protocol.ClusterWorkload) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func strPtr(s string) *string { return &s }
