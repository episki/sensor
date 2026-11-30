package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/episki/sensor/internal/config"
	"github.com/episki/sensor/internal/k8s"
	"github.com/episki/sensor/internal/protocol"
	"github.com/episki/sensor/internal/sensor"
)

// Environment variables `k8s` reads besides config's.
const (
	EnvClusterName       = "EPISKI_SENSOR_CLUSTER_NAME"
	EnvClusterCloudID    = "EPISKI_SENSOR_CLUSTER_CLOUD_RESOURCE_ID"
	EnvEnrollTokenFile   = "EPISKI_SENSOR_ENROLL_TOKEN_FILE"
	maxEnrollTokenFileSz = 4096
)

// K8sOptions are the parsed k8s flags.
type K8sOptions struct {
	ConfigPath      string
	Server          string
	ClusterName     string
	CloudResourceID string
	TokenFile       string
	Insecure        bool
}

// ParseK8s parses and validates the k8s command's flags and environment.
func ParseK8s(args []string, env Env) (*K8sOptions, *config.Config, error) {
	env.fill()
	fs := newFlagSet("k8s", env)
	o := &K8sOptions{}
	fs.StringVar(&o.ConfigPath, "config", "", "config file")
	fs.StringVar(&o.Server, "server", "", "episki origin")
	fs.StringVar(&o.ClusterName, "cluster-name", "", "the cluster's name in episki")
	fs.StringVar(&o.CloudResourceID, "cloud-resource-id", "", "EKS cluster ARN or AKS resource id")
	fs.StringVar(&o.TokenFile, "token-file", "", "file holding the enrollment token")
	fs.BoolVar(&o.Insecure, "insecure-localhost", false, "allow http://localhost")
	if err := parse(fs, args); err != nil {
		return nil, nil, err
	}
	cfg, err := config.Load(o.ConfigPath, env.Getenv)
	if err != nil {
		return nil, nil, err
	}
	if o.Server == "" {
		o.Server = cfg.Server
	}
	if o.Server == "" {
		return nil, nil, usagef("--server (or %s) is required", config.EnvServer)
	}
	if _, err := protocol.ValidateServer(o.Server, o.Insecure); err != nil {
		return nil, nil, usageError{err}
	}
	fill := func(v *string, key string) {
		if *v == "" {
			*v = strings.TrimSpace(env.Getenv(key))
		}
	}
	fill(&o.ClusterName, EnvClusterName)
	fill(&o.CloudResourceID, EnvClusterCloudID)
	fill(&o.TokenFile, EnvEnrollTokenFile)
	o.ClusterName = strings.TrimSpace(o.ClusterName)
	if o.ClusterName == "" {
		return nil, nil, usagef("--cluster-name (or %s) is required", EnvClusterName)
	}
	if len(o.ClusterName) > protocol.MaxHostname {
		return nil, nil, usagef("--cluster-name is longer than %d characters", protocol.MaxHostname)
	}
	if o.CloudResourceID != "" && !k8s.ValidCloudResourceID(o.CloudResourceID) {
		return nil, nil, usagef("--cloud-resource-id %q is not an EKS cluster ARN, AKS resource id or GKE self link", o.CloudResourceID)
	}
	return o, cfg, nil
}

// enrollToken reads the enrollment token for a cluster sensor without
// credentials: the token file when one is configured (re-read every time, so
// a token replaced in its Secret is used), else EPISKI_SENSOR_ENROLL_TOKEN.
func enrollToken(o *K8sOptions, env Env) func() (string, error) {
	return func() (string, error) {
		tok := ""
		if o.TokenFile != "" {
			f, err := os.Open(o.TokenFile)
			if err != nil {
				return "", fmt.Errorf("reading the enrollment token file: %w", err)
			}
			b, err := io.ReadAll(io.LimitReader(f, maxEnrollTokenFileSz+1))
			f.Close()
			if err != nil {
				return "", fmt.Errorf("reading the enrollment token file: %w", err)
			}
			if len(b) > maxEnrollTokenFileSz {
				return "", errors.New("the enrollment token file is too large to hold a token")
			}
			tok = strings.TrimSpace(string(b))
		} else {
			tok = strings.TrimSpace(env.Getenv(config.EnvEnrollToken))
		}
		if tok == "" {
			return "", errors.New("no enrollment token configured (Helm value enrollment.existingSecret or enrollment.token)")
		}
		if !protocol.IsEnrollmentToken(tok) {
			return "", errors.New("the enrollment token has the wrong shape (expected epe_ or epd_ followed by 43 characters)")
		}
		return tok, nil
	}
}

// clusterEnrollment self-enrolls a cluster sensor with the token the chart
// mounted (re-read every attempt), at --server.
func clusterEnrollment(o *K8sOptions, env Env) *sensor.SelfEnrollment {
	token := enrollToken(o, env)
	return &sensor.SelfEnrollment{Resolve: func() (sensor.EnrollTarget, error) {
		tok, err := token()
		if err != nil {
			return sensor.EnrollTarget{}, err
		}
		return sensor.EnrollTarget{Server: o.Server, AllowInsecureLocalhost: o.Insecure, Token: tok, Source: "the Helm chart's enrollment token"}, nil
	}}
}

func cmdK8s(args []string, env Env) error {
	o, cfg, err := ParseK8s(args, env)
	if err != nil {
		return err
	}
	log := logger(cfg, env.Stderr, true)
	api, err := k8s.InCluster(env.Getenv)
	if err != nil {
		return err
	}
	d := sensor.Deps{
		Store:      env.NewStore(cfg.StateDir),
		Config:     cfg,
		Log:        log,
		StateDir:   cfg.StateDir,
		Cluster:    &k8s.Collector{API: api, ClusterName: o.ClusterName, CloudResourceID: o.CloudResourceID},
		SelfEnroll: clusterEnrollment(o, env),
	}
	log.Info("in-cluster mode", "cluster", o.ClusterName, "cloud_resource_id", o.CloudResourceID != "", "state_dir", cfg.StateDir)
	return env.RunService(sensor.New(d).Run)
}
