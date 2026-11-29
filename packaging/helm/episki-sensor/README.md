# episki-sensor Helm chart

Runs `episki-sensor k8s`, episki's in-cluster collector: **one sensor per
cluster**, a single-replica Deployment that reads the Kubernetes API with a
read-only ServiceAccount and reports to your episki workspace.

In episki the cluster becomes a `k8s_cluster` asset, its nodes and top-level
workloads its child assets.

## What it reports

Every check-in (15 minutes by default):

- **The cluster**: the name you give it, the kube-system namespace's UID as
  its stable identity, the Kubernetes version (`/version`), the managed
  platform when it can tell (EKS, GKE, AKS), and your cloud resource id if you
  set one. Plus a summary: node and workload counts, how many workloads run
  privileged or on the host network, the namespaces that have no
  NetworkPolicy, and who holds `cluster-admin` (anywhere) or `admin`
  (cluster-wide), as `User:…`, `Group:…`, `ServiceAccount:namespace/name`.
- **Nodes**: name, UID, provider id, OS image, kernel, kubelet and container
  runtime versions, architecture, InternalIP addresses, Ready.
- **Workloads**: Deployments, StatefulSets, DaemonSets, CronJobs, and the
  Jobs, ReplicaSets and Pods no controller owns. For each: kind, namespace,
  name, UID, images, replicas, service account, and whether its pod template
  runs privileged or in the host's network, PID or IPC namespace.

It never reports container environments, command lines, ConfigMaps or
Secrets, and it cannot read them: see *Access*.

Node and workload sets are sent whole or not at all, gzipped. If any list
call fails, or the cluster is over episki's caps (5 000 nodes, 15 000
workloads, a body of 4 MiB compressed or 32 MiB uncompressed), nothing is
sent that cycle and the reason is logged and shown in `episki-sensor status`;
a partial set would mark the missing objects stale. Likewise the cluster
summary is sent only when every input to it was read: otherwise the check-in
goes out without it and episki keeps showing the last complete summary.

## Access

The chart's ClusterRole is the sensor's whole access:

| API group | Resources | Verbs |
|---|---|---|
| core | `namespaces`, `nodes`, `pods` | get, list, watch |
| `apps` | `deployments`, `statefulsets`, `daemonsets`, `replicasets` | get, list, watch |
| `batch` | `jobs`, `cronjobs` | get, list, watch |
| `networking.k8s.io` | `networkpolicies` | get, list, watch |
| `rbac.authorization.k8s.io` | `clusterrolebindings`, `rolebindings` | get, list, watch |
| non-resource | `/version` | get |

No Secrets, no ConfigMaps, no subresources (`pods/exec`, `pods/log`,
`nodes/proxy`), no wildcards, no write verb. `packaging/helm/rbac_test.go`
fails the build if the ClusterRole ever grants more, or if the collector
starts reading something it does not grant. The sensor's API client also
refuses, in code, every path except the dozen it uses
(`internal/k8s/client.go`).

The pod runs as UID 65532 with a read-only root filesystem, no capabilities,
no privilege escalation and the `RuntimeDefault` seccomp profile. It opens no
port. Its only outbound connections are to the API server and to your episki
origin.

## Install

1. In episki, **Assets > Sensors**, create an enrollment token. Give it
   enough uses for the re-enrollments you expect (see *Credentials*).
2. Store it in a Secret in the namespace you install into:

   ```sh
   kubectl create namespace episki
   kubectl -n episki create secret generic episki-enrollment --from-file=token=./token
   ```

3. Install:

   ```sh
   helm install episki-sensor ./packaging/helm/episki-sensor -n episki \
     --set episki.url=https://<your episki origin> \
     --set cluster.name=prod-us-east-1 \
     --set cluster.cloudResourceId=arn:aws:eks:us-east-1:123456789012:cluster/prod \
     --set enrollment.existingSecret=episki-enrollment
   ```

4. Check it:

   ```sh
   kubectl -n episki logs deploy/episki-sensor
   kubectl -n episki exec deploy/episki-sensor -- episki-sensor status
   ```

## Values

| Value | Default | |
|---|---|---|
| `episki.url` | – | **Required.** Your episki origin, https only. |
| `cluster.name` | – | **Required.** The cluster's name in episki. |
| `cluster.cloudResourceId` | `""` | EKS cluster ARN or AKS resource id. The cluster then merges with the asset episki's cloud sync found, and EKS / AKS nodes with their instances. |
| `enrollment.existingSecret` | `""` | Secret holding the enrollment token (preferred). |
| `enrollment.existingSecretKey` | `token` | Key of the token in that Secret. |
| `enrollment.token` | `""` | The token itself; the chart creates the Secret. Ends up in the release's stored values, so prefer `existingSecret`. |
| `persistence.enabled` | `true` | Keep the sensor's credentials on a PersistentVolumeClaim. |
| `persistence.existingClaim` | `""` | Use this claim instead of creating one. |
| `persistence.storageClass` | `""` | Empty: the cluster's default StorageClass. |
| `persistence.size` | `1Gi` | The sensor writes a few KB. |
| `image.repository` | `ghcr.io/episki/sensor` | |
| `image.tag` | chart `appVersion` | |
| `resources` | 50m / 64Mi requests, 512Mi limit | Memory scales with the largest list page (500 objects); raise it for very large clusters. |
| `logLevel` | `info` | `debug`, `info`, `warn`, `error`. |
| `nodeSelector`, `tolerations`, `affinity`, `priorityClassName`, `podAnnotations`, `podLabels`, `imagePullSecrets`, `serviceAccount.annotations` | empty | |

## Credentials

The sensor enrolls itself with the token the first time it starts, then
authenticates with its own secret, which it rotates every 24 hours. That
secret lives in `/var/lib/episki-sensor/state` (mode 0600, owned by the
sensor's user).

**With persistence (the default)** the secret is on a PersistentVolumeClaim:
restarts, upgrades and rescheduling keep the same sensor, and the token is
needed only once. The Deployment uses the `Recreate` strategy, because the
volume is ReadWriteOnce and a cluster has one sensor.

**Without persistence** (`persistence.enabled=false`, an emptyDir) every new
pod enrolls again with the token. That is safe: episki keys re-enrollment on
the cluster's identity (the kube-system namespace's UID), so the new sensor
takes over the same cluster asset and retires the old sensor. But:

- the token must still be usable when the pod is rescheduled. episki
  enrollment tokens **expire within 30 days**, so after that a node drain or
  upgrade leaves the sensor unable to enroll until you put a new token in the
  Secret (the sensor re-reads it, no restart needed);
- every re-enrollment spends one of the token's uses: give the token a
  `max_uses` that covers the restarts you expect, or create a fresh token
  when it runs out.

Use persistence unless your cluster has no storage class.

**Revoking.** A sensor whose credentials episki rejects (revoked under
**Assets > Sensors**) stops and waits; it does not re-enroll itself, because
that would undo the revocation. To remove a cluster sensor for good, uninstall
the release *and* revoke the enrollment token, or a pod started later from a
leftover manifest could enroll again while the token is valid.

## Uninstall

```sh
helm uninstall episki-sensor -n episki
```

This deletes the PVC the chart created, and with it the sensor's secret (an
`existingClaim` is yours to delete). Then revoke the sensor and its
enrollment token in episki.

## Rendering locally

The repository's Go tests parse and render these templates without Helm
(`go test ./packaging/helm/`). Before publishing a chart change also run
`helm lint packaging/helm/episki-sensor` and
`helm template x packaging/helm/episki-sensor --set episki.url=https://example.com --set cluster.name=x --set enrollment.existingSecret=s`.
