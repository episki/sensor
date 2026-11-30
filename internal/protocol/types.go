// Package protocol is the client for episki's sensor API (/api/sensor/v1).
// The wire format is documented in docs/protocol.md; the shapes here mirror
// the server's request schemas field for field, including their bounds, so a
// body built here is a body the server accepts.
package protocol

// Field bounds from the server's schemas. Strings longer than these are
// truncated client-side rather than turned into a 400.
const (
	MaxHostname      = 255
	MaxHardwareUUID  = 128
	MaxSerial        = 128
	MaxOSField       = 100
	MaxHardwareField = 200
	MaxVersionField  = 64
	MaxMACs          = 64
	MaxIPs           = 128
	MaxSoftware      = 20000
	MaxSoftwareName  = 500
	MaxSoftwareVer   = 200
	MaxPublisher     = 200
	// MaxCheckinBytes is the server's cap on a check-in body as sent: the
	// gzip bytes when the body is compressed (4 MiB).
	MaxCheckinBytes = 4 * 1024 * 1024
	// MaxDecodedBytes is what a gzip body may inflate to on the server
	// (SENSOR_MAX_DECODED_BYTES, 32 MiB); past it the server answers 413.
	MaxDecodedBytes = 32 * 1024 * 1024
	// MaxResults and MaxResultDetails bound a POST /results body.
	MaxResults       = 500
	MaxResultDetails = 4000
	// MaxCloudResourceID bounds host.cloud_resource_id.
	MaxCloudResourceID = 1024
)

// Docker container bounds (containerItemSchema, EAOS-320).
const (
	MaxContainers         = 2000
	MaxContainerName      = 255
	MaxContainerImage     = 500
	MaxContainerImageID   = 200
	MaxContainerState     = 32
	MaxContainerPorts     = 64
	MaxPortProtocol       = 16
	MaxPortHostIP         = 64
	MinContainerIDLen     = 12
	MaxContainerIDLen     = 64
	MaxContainerStartedAt = 64
)

// Kubernetes bounds (clusterSummarySchema and clusterReportBodySchema,
// EAOS-320).
const (
	MaxNodes          = 5000
	MaxWorkloads      = 15000
	MaxK8sName        = 253
	MaxProviderID     = 1024
	MaxNodeOSImage    = 200
	MaxNodeKernel     = 100
	MaxNodeKubelet    = 64
	MaxNodeRuntime    = 100
	MaxNodeArch       = 32
	MaxNodeIPs        = 16
	MaxWorkloadImages = 50
	MaxImageRef       = 500
	MaxReplicas       = 100000
	// MaxClusterVersion and MaxClusterPlatform bound the summary's strings.
	MaxClusterVersion  = 64
	MaxClusterPlatform = 64
	// MaxNamespacesWithoutPolicy and MaxClusterAdminSubjects cap the
	// summary's lists; MaxAdminSubject bounds one subject.
	MaxNamespacesWithoutPolicy = 100
	MaxClusterAdminSubjects    = 100
	MaxAdminSubject            = 300
	// MaxClusterBytes is POST /cluster's body cap as sent, the same 4 MiB as
	// a check-in's (and the same MaxDecodedBytes once inflated).
	MaxClusterBytes = MaxCheckinBytes
)

// HardwareTypeK8sCluster is host.hardware_type for the in-cluster collector
// (`episki-sensor k8s`): the asset is the cluster, not a machine.
const HardwareTypeK8sCluster = "k8s_cluster"

// OS families the server accepts in host.os_family.
const (
	OSMacOS   = "macos"
	OSWindows = "windows"
	OSLinux   = "linux"
	OSOther   = "other"
)

// HostFacts is `host` in enroll and check-in bodies.
type HostFacts struct {
	Hostname     string  `json:"hostname"`
	HardwareUUID string  `json:"hardware_uuid"`
	SerialNumber *string `json:"serial_number,omitempty"`
	OSFamily     *string `json:"os_family,omitempty"`
	OSName       *string `json:"os_name,omitempty"`
	OSVersion    *string `json:"os_version,omitempty"`
	OSBuild      *string `json:"os_build,omitempty"`
	// OSRevision is Windows' update build revision (UBR): the cumulative
	// update installed, so CurrentBuild.UBR is the full OS build (26100.9974).
	OSRevision *string `json:"os_revision,omitempty"`
	// OSEdition is Windows' EditionID (Professional, Enterprise, ServerStandard…).
	OSEdition *string `json:"os_edition,omitempty"`
	// OSInstallationType is Windows' InstallationType (Client, Server, Server
	// Core): Windows 11 24H2 and Server 2025 share build 26100 but not updates.
	OSInstallationType *string `json:"os_installation_type,omitempty"`
	// OSPlatform is the distribution id on Linux (os-release ID: ubuntu,
	// debian, rocky…), osquery's os_version.platform.
	OSPlatform *string `json:"os_platform,omitempty"`
	// KernelVersion is the running kernel (Linux: kernel_info.version), so the
	// server can tell a newer installed kernel waits for a reboot.
	KernelVersion  *string  `json:"kernel_version,omitempty"`
	HardwareType   *string  `json:"hardware_type,omitempty"`
	HardwareVendor *string  `json:"hardware_vendor,omitempty"`
	HardwareModel  *string  `json:"hardware_model,omitempty"`
	MACAddresses   []string `json:"mac_addresses,omitempty"`
	IPAddresses    []string `json:"ip_addresses,omitempty"`
	// CloudResourceID is set only by a cluster sensor: the EKS cluster ARN or
	// AKS resource id it was installed with, so its asset merges with what
	// the cloud sync found.
	CloudResourceID *string `json:"cloud_resource_id,omitempty"`
}

// EnrollRequest is the body of POST /enroll.
type EnrollRequest struct {
	Token          string    `json:"token"`
	Host           HostFacts `json:"host"`
	SensorVersion  *string   `json:"sensor_version"`
	OsqueryVersion *string   `json:"osquery_version"`
}

// DeviceHost is the preview of this device a person sees when approving it
// in the browser (POST /device/start). Only what identifies the machine to
// its owner: no addresses, serials or hardware ids.
type DeviceHost struct {
	Hostname      string  `json:"hostname"`
	OSFamily      string  `json:"os_family"`
	OSName        *string `json:"os_name,omitempty"`
	OSVersion     *string `json:"os_version,omitempty"`
	HardwareModel *string `json:"hardware_model,omitempty"`
}

// DeviceStartRequest is the body of POST /device/start.
type DeviceStartRequest struct {
	Host DeviceHost `json:"host"`
}

// DeviceStartResponse is what POST /device/start returns: a device code the
// sensor polls with (a credential until it expires) and a short user code a
// person confirms at the verification URI.
type DeviceStartResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// DeviceTokenRequest is the body of POST /device/token: the device code and
// the same host facts and versions as an enrollment.
type DeviceTokenRequest struct {
	DeviceCode     string    `json:"device_code"`
	Host           HostFacts `json:"host"`
	SensorVersion  *string   `json:"sensor_version"`
	OsqueryVersion *string   `json:"osquery_version"`
}

// EnrollResponse is what POST /enroll (and an approved POST /device/token)
// returns. Secret is shown once.
type EnrollResponse struct {
	SensorID  string `json:"sensor_id"`
	Secret    string `json:"secret"`
	AssetID   string `json:"asset_id"`
	ConfigURL string `json:"config_url"`
}

// ScheduledQuery is one entry of config.osquery.schedule.
type ScheduledQuery struct {
	Name        string `json:"name"`
	Query       string `json:"query"`
	Interval    int    `json:"interval"`
	Platform    string `json:"platform"`
	Description string `json:"description"`
	// RunAs is "" (the sensor's own account) or RunAsConsoleUser. Any other
	// value is refused, never run as the sensor.
	RunAs string `json:"run_as,omitempty"`
}

// RunAsConsoleUser runs the query as the user logged in at the console, in
// their login session (macOS): osquery.Runner.RunAsConsoleUser.
const RunAsConsoleUser = "console_user"

// Config is what GET /config returns.
type Config struct {
	SensorID               string `json:"sensor_id"`
	CheckinIntervalSeconds int    `json:"checkin_interval_seconds"`
	Osquery                struct {
		Pack     string           `json:"pack"`
		Schedule []ScheduledQuery `json:"schedule"`
	} `json:"osquery"`
	// CollectionProfiles are the files this sensor's workspace asks it to
	// collect (EAOS-318). Each runs under the local hard deny and host policy
	// (internal/collect); the server cannot widen either.
	CollectionProfiles []CollectionProfile `json:"collection_profiles"`
	PolicyVersion      string              `json:"policy_version"`
}

// CollectionProfile is one entry of config.collection_profiles.
type CollectionProfile struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	OSFamily        string   `json:"os_family"` // linux | macos | windows
	Allow           []string `json:"allow"`
	Deny            []string `json:"deny"`
	IntervalSeconds int      `json:"interval_seconds"`
}

// SoftwareItem is one installed package.
type SoftwareItem struct {
	Name        string  `json:"name"`
	Version     *string `json:"version,omitempty"`
	Publisher   *string `json:"publisher,omitempty"`
	InstalledAt *string `json:"installed_at,omitempty"` // RFC 3339
	// Linux packages only, for matching security advisories, which are keyed
	// by source package: Source is the source package (deb Source, or the
	// SRPM's name) when it differs from Name; SourceVersion is the source's
	// version when it differs from Version (a binNMU); Epoch is an RPM epoch
	// (a deb version already carries its epoch); Arch is the architecture.
	Source        *string `json:"source,omitempty"`
	SourceVersion *string `json:"source_version,omitempty"`
	Epoch         *string `json:"epoch,omitempty"`
	Arch          *string `json:"arch,omitempty"`
}

// ContainerPort is one port a Docker container publishes.
type ContainerPort struct {
	Port     int     `json:"port"`
	Protocol *string `json:"protocol,omitempty"`
	HostIP   *string `json:"host_ip,omitempty"`
	HostPort *int    `json:"host_port,omitempty"`
}

// ContainerItem is one Docker container on the host (osquery
// docker_containers joined with docker_container_ports by id).
type ContainerItem struct {
	ID         string          `json:"id"` // 12-64 hex
	Name       *string         `json:"name,omitempty"`
	Image      *string         `json:"image,omitempty"`
	ImageID    *string         `json:"image_id,omitempty"`
	State      *string         `json:"state,omitempty"`
	Privileged *bool           `json:"privileged,omitempty"`
	StartedAt  *string         `json:"started_at,omitempty"` // RFC 3339
	Ports      []ContainerPort `json:"ports,omitempty"`
}

// ClusterSummary is `cluster` in a cluster sensor's check-in: the cluster's
// own facts. A check-in without it leaves the last stored summary in place,
// so the sensor omits it whenever it could not read every input.
type ClusterSummary struct {
	Version                        string   `json:"version"`
	Platform                       *string  `json:"platform,omitempty"`
	NodeCount                      int      `json:"node_count"`
	WorkloadCount                  int      `json:"workload_count"`
	PrivilegedWorkloads            int      `json:"privileged_workloads"`
	HostNetworkWorkloads           int      `json:"host_network_workloads"`
	NamespacesWithoutNetworkPolicy []string `json:"namespaces_without_network_policy"`
	ClusterAdminSubjects           []string `json:"cluster_admin_subjects"`
}

// CheckinRequest is the body of POST /checkin. Software nil means a heartbeat
// (packages untouched); a non-nil slice, even empty, replaces the full set.
// Containers works the same way for the host's Docker containers.
type CheckinRequest struct {
	Host           HostFacts        `json:"host"`
	SensorVersion  *string          `json:"sensor_version"`
	OsqueryVersion *string          `json:"osquery_version"`
	Software       *[]SoftwareItem  `json:"software,omitempty"`
	Containers     *[]ContainerItem `json:"containers,omitempty"`
	Cluster        *ClusterSummary  `json:"cluster,omitempty"`
}

// CheckinResponse is what POST /checkin returns.
type CheckinResponse struct {
	OK                 bool   `json:"ok"`
	AssetID            string `json:"asset_id"`
	SoftwareCount      *int   `json:"software_count"`
	ContainerCount     *int   `json:"container_count,omitempty"`
	NextCheckinSeconds int    `json:"next_checkin_seconds"`
	PolicyVersion      string `json:"policy_version"`
}

// ClusterNode is one Kubernetes node in POST /cluster.
type ClusterNode struct {
	UID              string   `json:"uid"`
	Name             string   `json:"name"`
	ProviderID       *string  `json:"provider_id,omitempty"`
	OSImage          *string  `json:"os_image,omitempty"`
	KernelVersion    *string  `json:"kernel_version,omitempty"`
	KubeletVersion   *string  `json:"kubelet_version,omitempty"`
	ContainerRuntime *string  `json:"container_runtime,omitempty"`
	Architecture     *string  `json:"architecture,omitempty"`
	InternalIPs      []string `json:"internal_ips,omitempty"`
	Ready            *bool    `json:"ready,omitempty"`
}

// Workload kinds the server accepts.
const (
	KindDeployment  = "Deployment"
	KindStatefulSet = "StatefulSet"
	KindDaemonSet   = "DaemonSet"
	KindReplicaSet  = "ReplicaSet"
	KindJob         = "Job"
	KindCronJob     = "CronJob"
	KindPod         = "Pod"
)

// ClusterWorkload is one top-level workload in POST /cluster.
type ClusterWorkload struct {
	UID            string   `json:"uid"`
	Kind           string   `json:"kind"`
	Namespace      string   `json:"namespace"`
	Name           string   `json:"name"`
	Images         []string `json:"images"`
	Replicas       *int     `json:"replicas,omitempty"`
	ServiceAccount *string  `json:"service_account,omitempty"`
	Privileged     bool     `json:"privileged"`
	HostNetwork    bool     `json:"host_network"`
	HostPID        bool     `json:"host_pid"`
	HostIPC        bool     `json:"host_ipc"`
}

// ClusterReport is the body of POST /cluster: the cluster's full node and
// workload sets. Whatever it no longer lists is marked stale server-side, so
// it is only ever sent whole.
type ClusterReport struct {
	Nodes     []ClusterNode     `json:"nodes"`
	Workloads []ClusterWorkload `json:"workloads"`
}

// ClusterReportResponse is what POST /cluster returns.
type ClusterReportResponse struct {
	OK        bool `json:"ok"`
	Nodes     int  `json:"nodes"`
	Workloads int  `json:"workloads"`
	Stale     int  `json:"stale"`
}

// RotateRequest is the body of POST /rotate. NextSecret is the replacement the
// sensor generated and saved before calling, which makes a retry after a lost
// response safe.
type RotateRequest struct {
	NextSecret string `json:"next_secret,omitempty"`
}

// RotateResponse is what POST /rotate returns. Secret is present only when
// the server minted the replacement itself (no next_secret was sent).
type RotateResponse struct {
	Secret             string `json:"secret,omitempty"`
	RotatedAt          string `json:"rotated_at"`
	PreviousValidUntil string `json:"previous_valid_until"`
}

// Collected-file bounds from the server's schemas.
const (
	MaxFileBytes         = 1024 * 1024
	MaxFileName          = 300
	MaxCollectionPath    = 4096
	MaxReportCollected   = 256
	MaxReportSkipped     = 500
	MaxSkipDetail        = 500
	FileMimeText         = "text/plain"
	CollectionOutcomeNew = "new"
)

// FileCollection ties an uploaded file to the profile that collected it.
// Path is the normalised path as found, RealPath its normalised real path.
type FileCollection struct {
	ProfileID string `json:"profile_id"`
	Path      string `json:"path"`
	RealPath  string `json:"real_path"`
}

// FilePrepareRequest is the body of POST /files/prepare.
type FilePrepareRequest struct {
	Name       string          `json:"name"`
	MimeType   string          `json:"mime_type"`
	SizeBytes  int             `json:"size_bytes"`
	Checksum   string          `json:"checksum"` // SHA-256 hex
	Collection *FileCollection `json:"collection,omitempty"`
}

// FilePrepareResponse is what POST /files/prepare returns: either Unchanged
// (the server already holds these exact bytes for this device and path; do
// not upload) or where to upload them.
type FilePrepareResponse struct {
	Unchanged   bool   `json:"unchanged"`
	EvidenceID  string `json:"evidence_id,omitempty"`
	ArtifactID  string `json:"artifact_id,omitempty"`
	StoragePath string `json:"storage_path,omitempty"`
	UploadURL   string `json:"upload_url,omitempty"`
	UploadToken string `json:"upload_token,omitempty"`
	ContentType string `json:"content_type,omitempty"`
}

// FileCompleteRequest is the body of POST /files/complete.
type FileCompleteRequest struct {
	ArtifactID  string          `json:"artifact_id"`
	Name        string          `json:"name"`
	MimeType    string          `json:"mime_type"`
	Checksum    string          `json:"checksum"`
	Description *string         `json:"description,omitempty"`
	Collection  *FileCollection `json:"collection,omitempty"`
}

// FileCompleteResponse is what POST /files/complete returns. Outcome is
// new | changed | unchanged.
type FileCompleteResponse struct {
	OK         bool   `json:"ok"`
	ArtifactID string `json:"artifact_id"`
	EvidenceID string `json:"evidence_id"`
	Outcome    string `json:"outcome"`
	Version    *int   `json:"version"`
}

// CollectedFile is one file a run filed as evidence.
type CollectedFile struct {
	Path       string `json:"path"`
	Outcome    string `json:"outcome"`
	EvidenceID string `json:"evidence_id"`
}

// SkippedFile is one file (or a whole run, with Path "") not collected.
type SkippedFile struct {
	Path     string `json:"path"`
	Reason   string `json:"reason"`
	RealPath string `json:"real_path,omitempty"`
	Pattern  string `json:"pattern,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// CollectionReport is the body of POST /collections: one profile run.
type CollectionReport struct {
	ProfileID     string          `json:"profile_id"`
	StartedAt     string          `json:"started_at"`  // RFC 3339
	FinishedAt    string          `json:"finished_at"` // RFC 3339
	HostPolicy    string          `json:"host_policy"` // none | applied | invalid | disabled
	Collected     []CollectedFile `json:"collected"`
	Skipped       []SkippedFile   `json:"skipped"`
	SkippedTotal  int             `json:"skipped_total"`
	PolicyVersion *string         `json:"policy_version,omitempty"`
}

// CollectionReportResponse is what POST /collections returns.
type CollectionReportResponse struct {
	OK    bool   `json:"ok"`
	RunID string `json:"run_id"`
}

// CheckResult is one posture check's outcome (POST /results). Status is
// pass, fail, na or error; Observed carries the facts the server holds to the
// workspace's thresholds (timeout_seconds, admin_count, third_party_count) and
// a few it shows a reader (products, admins).
type CheckResult struct {
	CheckID    string         `json:"check_id"`
	Status     string         `json:"status"`
	Details    *string        `json:"details,omitempty"`
	Observed   map[string]any `json:"observed,omitempty"`
	ObservedAt string         `json:"observed_at,omitempty"` // RFC 3339
}

// ResultsRequest is the body of POST /results.
type ResultsRequest struct {
	Results       []CheckResult `json:"results"`
	PolicyVersion string        `json:"policy_version,omitempty"`
}

// ResultsResponse is what POST /results returns. Ignored names check ids the
// server does not know (a newer sensor against an older server); they were
// not stored.
type ResultsResponse struct {
	OK       bool     `json:"ok"`
	AssetID  string   `json:"asset_id"`
	Accepted int      `json:"accepted"`
	Skipped  int      `json:"skipped"`
	Ignored  []string `json:"ignored"`
}
