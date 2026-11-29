package k8s

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/episki/sensor/internal/protocol"
)

// Collector reads one cluster.
type Collector struct {
	API *Client
	// ClusterName is the cluster's name in episki (the asset's hostname),
	// from the Helm value cluster.name: the API has no name for its own
	// cluster.
	ClusterName string
	// CloudResourceID is the EKS cluster ARN or AKS resource id (Helm value
	// cluster.cloudResourceId), so the cluster's asset merges with the cloud
	// sync's, and its nodes with their instances. Optional.
	CloudResourceID string
}

// Snapshot is one collection.
type Snapshot struct {
	// Host is the cluster as the check-in's host facts.
	Host protocol.HostFacts
	// Summary is the check-in's `cluster`, or nil when an input to it could
	// not be read: a count or list computed from part of the cluster would
	// read as a fact, while a check-in without one leaves the server's last
	// summary in place.
	Summary *protocol.ClusterSummary
	// Report is POST /cluster's body, or nil when the node or workload set
	// is incomplete or over the server's item caps (the body's size is the
	// client's to check, after gzip): whatever a report omits is
	// marked stale, so a partial one is never sent.
	Report *protocol.ClusterReport
	// Problems say why Summary or Report is nil.
	Problems []string
	// Nodes and Workloads are how many were listed, whether or not Report
	// carries them.
	Nodes, Workloads int
	// Dropped counts objects with no valid uid or name, which the server
	// could not take; they are left out of an otherwise whole report.
	Dropped int
}

var uidRE = regexp.MustCompile(`^[0-9a-f-]{36}$`)

// cloudResourceIDRE is core's CLOUD_RESOURCE_ID_RE (server/utils/sensorPayloads.ts):
// an AWS ARN, an Azure resource id or a GCP self link.
var cloudResourceIDRE = regexp.MustCompile(`(?i)^(?:arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{12}:\S+|/subscriptions/[0-9a-f-]{36}/\S+|https://[a-z0-9.-]+\.googleapis\.com/\S+)$`)

// ValidCloudResourceID reports whether id is a cloud resource id the server
// accepts in host.cloud_resource_id.
func ValidCloudResourceID(id string) bool {
	return len(id) <= protocol.MaxCloudResourceID && cloudResourceIDRE.MatchString(id)
}

// Identity reads the cluster's stable identity: the kube-system namespace's
// UID, which lives as long as the cluster and is what re-enrollment keys on
// (host.hardware_uuid), so a sensor that enrolls again after losing its
// credentials lands on the same asset.
func (c *Collector) Identity(ctx context.Context) (protocol.HostFacts, error) {
	var ns named
	if err := c.API.Get(ctx, PathKubeSystem, &ns); err != nil {
		return protocol.HostFacts{}, fmt.Errorf("reading the cluster's identity (the kube-system namespace): %w", err)
	}
	uid := strings.ToLower(strings.TrimSpace(ns.Metadata.UID))
	if !uidRE.MatchString(uid) {
		return protocol.HostFacts{}, errors.New("the kube-system namespace has no valid uid")
	}
	name := truncate(c.ClusterName, protocol.MaxHostname)
	if name == "" {
		return protocol.HostFacts{}, errors.New("no cluster name configured (Helm value cluster.name)")
	}
	host := protocol.HostFacts{
		Hostname:     name,
		HardwareUUID: uid,
		HardwareType: ptr(protocol.HardwareTypeK8sCluster),
		OSFamily:     ptr(protocol.OSOther),
	}
	if id := strings.TrimSpace(c.CloudResourceID); id != "" {
		if !ValidCloudResourceID(id) {
			return protocol.HostFacts{}, fmt.Errorf("cloud resource id %q is not an AWS ARN, Azure resource id or GCP self link", id)
		}
		host.CloudResourceID = &id
	}
	return host, nil
}

// Collect reads the whole cluster. It fails only when the cluster's identity
// cannot be read; any other failure leaves Summary and/or Report nil and says
// why in Problems.
func (c *Collector) Collect(ctx context.Context) (*Snapshot, error) {
	host, err := c.Identity(ctx)
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{Host: host}
	problem := func(what string, err error) {
		snap.Problems = append(snap.Problems, what+": "+err.Error())
	}

	var ver versionInfo
	verErr := c.API.Get(ctx, PathVersion, &ver)
	gitVersion := truncate(ver.GitVersion, protocol.MaxClusterVersion)
	if verErr == nil && gitVersion == "" {
		verErr = errors.New("the API server reported no gitVersion")
	}
	if verErr != nil {
		problem("version", verErr)
	}

	nodes, droppedNodes, nodesErr := c.nodes(ctx)
	if nodesErr != nil {
		problem("nodes", nodesErr)
	}
	workloads, droppedWorkloads, workloadsErr := c.workloads(ctx)
	if workloadsErr != nil {
		problem("workloads", workloadsErr)
	}
	snap.Nodes, snap.Workloads, snap.Dropped = len(nodes), len(workloads), droppedNodes+droppedWorkloads

	unprotected, nsErr := c.namespacesWithoutNetworkPolicy(ctx)
	if nsErr != nil {
		problem("network policies", nsErr)
	}
	admins, adminErr := c.clusterAdminSubjects(ctx)
	if adminErr != nil {
		problem("cluster-admin bindings", adminErr)
	}

	if verErr == nil && nodesErr == nil && workloadsErr == nil && nsErr == nil && adminErr == nil {
		snap.Summary = Summarize(gitVersion, nodes, workloads, unprotected, admins)
	}

	switch {
	case nodesErr != nil || workloadsErr != nil:
		// Already a problem; no report.
	case len(nodes) > protocol.MaxNodes:
		problem("cluster report", fmt.Errorf("%d nodes is over the server's cap of %d; not sending a partial set", len(nodes), protocol.MaxNodes))
	case len(workloads) > protocol.MaxWorkloads:
		problem("cluster report", fmt.Errorf("%d workloads is over the server's cap of %d; not sending a partial set", len(workloads), protocol.MaxWorkloads))
	default:
		snap.Report = &protocol.ClusterReport{Nodes: nodes, Workloads: workloads}
	}
	return snap, nil
}

// Summarize computes the check-in's cluster summary from complete inputs.
func Summarize(gitVersion string, nodes []protocol.ClusterNode, workloads []protocol.ClusterWorkload, unprotected, admins []string) *protocol.ClusterSummary {
	s := &protocol.ClusterSummary{
		Version:                        gitVersion,
		Platform:                       platform(gitVersion, nodes),
		NodeCount:                      len(nodes),
		WorkloadCount:                  len(workloads),
		NamespacesWithoutNetworkPolicy: capList(unprotected, protocol.MaxNamespacesWithoutPolicy),
		ClusterAdminSubjects:           capList(admins, protocol.MaxClusterAdminSubjects),
	}
	for _, w := range workloads {
		if w.Privileged {
			s.PrivilegedWorkloads++
		}
		if w.HostNetwork {
			s.HostNetworkWorkloads++
		}
	}
	return s
}

func capList(in []string, max int) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// platform names a managed Kubernetes service when the version string or
// the nodes' provider ids say which: EKS and GKE stamp their builds
// (v1.30.4-eks-a737599, v1.30.5-gke.1014001); AKS keeps upstream versions
// but its nodes' provider ids are azure:// resource ids.
func platform(gitVersion string, nodes []protocol.ClusterNode) *string {
	switch {
	case strings.Contains(gitVersion, "-eks-"):
		return ptr("eks")
	case strings.Contains(gitVersion, "-gke."):
		return ptr("gke")
	}
	for _, n := range nodes {
		if n.ProviderID != nil && strings.HasPrefix(*n.ProviderID, "azure://") {
			return ptr("aks")
		}
	}
	return nil
}

func (c *Collector) nodes(ctx context.Context) ([]protocol.ClusterNode, int, error) {
	out := []protocol.ClusterNode{}
	dropped := 0
	err := list(ctx, c.API, PathNodes, func(n node) {
		uid, name, ok := identity(n.Metadata)
		if !ok {
			dropped++
			return
		}
		cn := protocol.ClusterNode{
			UID:              uid,
			Name:             name,
			ProviderID:       opt(n.Spec.ProviderID, protocol.MaxProviderID),
			OSImage:          opt(n.Status.NodeInfo.OSImage, protocol.MaxNodeOSImage),
			KernelVersion:    opt(n.Status.NodeInfo.KernelVersion, protocol.MaxNodeKernel),
			KubeletVersion:   opt(n.Status.NodeInfo.KubeletVersion, protocol.MaxNodeKubelet),
			ContainerRuntime: opt(n.Status.NodeInfo.ContainerRuntimeVersion, protocol.MaxNodeRuntime),
			Architecture:     opt(n.Status.NodeInfo.Architecture, protocol.MaxNodeArch),
		}
		seen := map[string]bool{}
		for _, a := range n.Status.Addresses {
			if a.Type != "InternalIP" || len(cn.InternalIPs) >= protocol.MaxNodeIPs {
				continue
			}
			ip := net.ParseIP(strings.TrimSpace(a.Address))
			if ip == nil || seen[ip.String()] {
				continue
			}
			seen[ip.String()] = true
			cn.InternalIPs = append(cn.InternalIPs, ip.String())
		}
		for _, cond := range n.Status.Conditions {
			if cond.Type == "Ready" {
				ready := cond.Status == "True"
				cn.Ready = &ready
			}
		}
		out = append(out, cn)
	})
	if err != nil {
		return nil, 0, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out, dropped, nil
}

// workloads lists the cluster's top-level workloads: Deployments,
// StatefulSets, DaemonSets, CronJobs, and the Jobs, ReplicaSets and Pods
// nothing owns (a Job a CronJob made, a ReplicaSet a Deployment made, a Pod
// any controller made, are already counted through their owner; a mirror
// pod is owned by its Node). Each carries what its pod template asks for.
func (c *Collector) workloads(ctx context.Context) ([]protocol.ClusterWorkload, int, error) {
	out := []protocol.ClusterWorkload{}
	dropped := 0
	add := func(kind string, m objectMeta, spec podSpec, replicas *int) {
		uid, name, ok := identity(m)
		ns := strings.TrimSpace(m.Namespace)
		if !ok || ns == "" || len(ns) > protocol.MaxK8sName {
			dropped++
			return
		}
		out = append(out, workload(kind, uid, ns, name, spec, replicas))
	}
	var errs []error
	collect := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	collect(list(ctx, c.API, PathDeployments, func(d replicated) {
		add(protocol.KindDeployment, d.Metadata, d.Spec.Template.Spec, replicasOrOne(d.Spec.Replicas))
	}))
	collect(list(ctx, c.API, PathStatefulSets, func(d replicated) {
		add(protocol.KindStatefulSet, d.Metadata, d.Spec.Template.Spec, replicasOrOne(d.Spec.Replicas))
	}))
	collect(list(ctx, c.API, PathDaemonSets, func(d daemonSet) {
		add(protocol.KindDaemonSet, d.Metadata, d.Spec.Template.Spec, d.Status.DesiredNumberScheduled)
	}))
	collect(list(ctx, c.API, PathReplicaSets, func(d replicated) {
		if len(d.Metadata.OwnerReferences) == 0 {
			add(protocol.KindReplicaSet, d.Metadata, d.Spec.Template.Spec, replicasOrOne(d.Spec.Replicas))
		}
	}))
	collect(list(ctx, c.API, PathCronJobs, func(d cronJob) {
		add(protocol.KindCronJob, d.Metadata, d.Spec.JobTemplate.Spec.Template.Spec, nil)
	}))
	collect(list(ctx, c.API, PathJobs, func(d job) {
		for _, o := range d.Metadata.OwnerReferences {
			if o.Kind == protocol.KindCronJob {
				return
			}
		}
		add(protocol.KindJob, d.Metadata, d.Spec.Template.Spec, nil)
	}))
	collect(list(ctx, c.API, PathPods, func(p pod) {
		if len(p.Metadata.OwnerReferences) == 0 {
			add(protocol.KindPod, p.Metadata, p.Spec, nil)
		}
	}))
	if len(errs) > 0 {
		return nil, 0, errors.Join(errs...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out, dropped, nil
}

func replicasOrOne(r *int) *int {
	// The API defaults an unset replicas to 1.
	if r == nil {
		return ptr(1)
	}
	return r
}

func workload(kind, uid, ns, name string, spec podSpec, replicas *int) protocol.ClusterWorkload {
	w := protocol.ClusterWorkload{
		UID: uid, Kind: kind, Namespace: ns, Name: name,
		Images:      []string{},
		HostNetwork: spec.HostNetwork,
		HostPID:     spec.HostPID,
		HostIPC:     spec.HostIPC,
	}
	if replicas != nil && *replicas >= 0 {
		r := min(*replicas, protocol.MaxReplicas)
		w.Replicas = &r
	}
	// A pod with no service account named runs as its namespace's "default".
	sa := firstNonEmpty(spec.ServiceAccountName, spec.ServiceAccount, "default")
	w.ServiceAccount = opt(sa, protocol.MaxK8sName)
	seen := map[string]bool{}
	for _, group := range [][]container{spec.InitContainers, spec.Containers, spec.EphemeralContainers} {
		for _, ct := range group {
			if ct.SecurityContext != nil && ct.SecurityContext.Privileged != nil && *ct.SecurityContext.Privileged {
				w.Privileged = true
			}
			img := truncate(ct.Image, protocol.MaxImageRef)
			if img == "" || seen[img] || len(w.Images) >= protocol.MaxWorkloadImages {
				continue
			}
			seen[img] = true
			w.Images = append(w.Images, img)
		}
	}
	return w
}

// namespacesWithoutNetworkPolicy: every namespace in which no NetworkPolicy
// exists, sorted. Such a namespace's pods accept traffic from anywhere in
// the cluster.
func (c *Collector) namespacesWithoutNetworkPolicy(ctx context.Context) ([]string, error) {
	covered := map[string]bool{}
	if err := list(ctx, c.API, PathNetworkPolicies, func(p named) { covered[p.Metadata.Namespace] = true }); err != nil {
		return nil, err
	}
	out := []string{}
	err := list(ctx, c.API, PathNamespaces, func(n named) {
		name := strings.TrimSpace(n.Metadata.Name)
		if name != "" && len(name) <= protocol.MaxK8sName && !covered[name] {
			out = append(out, name)
		}
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

// clusterAdminSubjects: who holds cluster-admin anywhere, or admin across
// the cluster. A ClusterRoleBinding to cluster-admin or admin grants it
// cluster-wide; a RoleBinding to cluster-admin grants everything in its
// namespace (a RoleBinding to admin is the ordinary namespace owner and is
// not listed). Subjects are `Kind:name`, a service account
// `ServiceAccount:namespace/name`.
func (c *Collector) clusterAdminSubjects(ctx context.Context) ([]string, error) {
	set := map[string]bool{}
	addSubjects := func(b binding) {
		for _, s := range b.Subjects {
			name := strings.TrimSpace(s.Name)
			if name == "" || s.Kind == "" {
				continue
			}
			id := s.Kind + ":" + name
			if s.Kind == "ServiceAccount" {
				id = "ServiceAccount:" + firstNonEmpty(s.Namespace, b.Metadata.Namespace) + "/" + name
			}
			set[truncate(id, protocol.MaxAdminSubject)] = true
		}
	}
	err := list(ctx, c.API, PathClusterRoleBindings, func(b binding) {
		if b.RoleRef.Kind == "ClusterRole" && (b.RoleRef.Name == "cluster-admin" || b.RoleRef.Name == "admin") {
			addSubjects(b)
		}
	})
	if err != nil {
		return nil, err
	}
	err = list(ctx, c.API, PathRoleBindings, func(b binding) {
		if b.RoleRef.Kind == "ClusterRole" && b.RoleRef.Name == "cluster-admin" {
			addSubjects(b)
		}
	})
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

// identity is an object's uid (lowercased) and name, or false when either
// is not something the server can take.
func identity(m objectMeta) (string, string, bool) {
	uid := strings.ToLower(strings.TrimSpace(m.UID))
	name := strings.TrimSpace(m.Name)
	if !uidRE.MatchString(uid) || name == "" || len(name) > protocol.MaxK8sName {
		return "", "", false
	}
	return uid, name, true
}

func ptr[T any](v T) *T { return &v }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// truncate trims s and cuts it to at most max bytes on a rune boundary.
func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func opt(s string, max int) *string {
	s = truncate(s, max)
	if s == "" {
		return nil
	}
	return &s
}
