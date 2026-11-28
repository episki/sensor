package k8s

// The few fields of each Kubernetes object the collector reads. Everything
// else in a response is skipped by encoding/json, so an object's size on the
// wire does not become its size in memory.

type objectMeta struct {
	Name            string           `json:"name"`
	Namespace       string           `json:"namespace"`
	UID             string           `json:"uid"`
	OwnerReferences []ownerReference `json:"ownerReferences"`
}

type ownerReference struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

type securityContext struct {
	Privileged *bool `json:"privileged"`
}

type container struct {
	Image           string           `json:"image"`
	SecurityContext *securityContext `json:"securityContext"`
}

type podSpec struct {
	Containers          []container `json:"containers"`
	InitContainers      []container `json:"initContainers"`
	EphemeralContainers []container `json:"ephemeralContainers"`
	HostNetwork         bool        `json:"hostNetwork"`
	HostPID             bool        `json:"hostPID"`
	HostIPC             bool        `json:"hostIPC"`
	ServiceAccountName  string      `json:"serviceAccountName"`
	// ServiceAccount is the deprecated alias some old manifests still set.
	ServiceAccount string `json:"serviceAccount"`
}

type podTemplate struct {
	Spec podSpec `json:"spec"`
}

// replicated is a Deployment, StatefulSet or ReplicaSet.
type replicated struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Replicas *int        `json:"replicas"`
		Template podTemplate `json:"template"`
	} `json:"spec"`
}

type daemonSet struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Template podTemplate `json:"template"`
	} `json:"spec"`
	Status struct {
		DesiredNumberScheduled *int `json:"desiredNumberScheduled"`
	} `json:"status"`
}

type job struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		Template podTemplate `json:"template"`
	} `json:"spec"`
}

type cronJob struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		JobTemplate struct {
			Spec struct {
				Template podTemplate `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
}

type pod struct {
	Metadata objectMeta `json:"metadata"`
	Spec     podSpec    `json:"spec"`
}

type node struct {
	Metadata objectMeta `json:"metadata"`
	Spec     struct {
		ProviderID string `json:"providerID"`
	} `json:"spec"`
	Status struct {
		NodeInfo struct {
			OSImage                 string `json:"osImage"`
			KernelVersion           string `json:"kernelVersion"`
			KubeletVersion          string `json:"kubeletVersion"`
			ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
			Architecture            string `json:"architecture"`
		} `json:"nodeInfo"`
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

// named is a Namespace or a NetworkPolicy: only its name and namespace
// matter.
type named struct {
	Metadata objectMeta `json:"metadata"`
}

// binding is a ClusterRoleBinding or a RoleBinding.
type binding struct {
	Metadata objectMeta `json:"metadata"`
	RoleRef  struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"roleRef"`
	Subjects []struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"subjects"`
}

type versionInfo struct {
	GitVersion string `json:"gitVersion"`
}
