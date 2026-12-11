// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

package option

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/viper"

	"github.com/cilium/tetragon/api/v1/tetragon"

	"github.com/cilium/tetragon/pkg/constants"
	"github.com/cilium/tetragon/pkg/defaults"
	"github.com/cilium/tetragon/pkg/logger"
	"github.com/cilium/tetragon/pkg/logger/logfields"
	"github.com/cilium/tetragon/pkg/metrics"
)

type config struct {
	Debug           bool
	ProcFS          string
	KernelVersion   string
	HubbleLib       string
	BTF             string
	ForceSmallProgs bool
	ForceLargeProgs bool
	ClusterName     string

	VerifierLogLevel int

	EnablePodAnnotations bool

	EnableProcessAncestors            bool
	EnableProcessKprobeAncestors      bool
	EnableProcessTracepointAncestors  bool
	EnableProcessLoaderAncestors      bool
	EnableProcessUprobeAncestors      bool
	EnableProcessLsmAncestors         bool
	EnableProcessUsdtAncestors        bool
	EnableProcessJavaAncestors        bool
	EnableProcessEnvironmentVariables bool

	FilterEnvironmentVariables map[string]struct{}

	EnableProcessNs      bool
	EnableProcessCred    bool
	EnableK8s            bool
	K8sKubeConfigPath    string
	K8sControlPlaneRetry int

	DisableKprobeMulti bool

	GopsAddr string

	JavaAgentPath       string
	JavaAgentSocketPath string
	// Data size of the ring that each JVM reports the events through,
	// power of two and at least JavaRingSizeMin.
	JavaRingSize int

	// On start used to store bpf prefix for --bpf-dir option,
	// then it's updated to cary the whole path
	BpfDir string

	LogOpts map[string]string

	UsePerfRingBuffer bool
	RBSize            int
	RBSizeTotal       int
	RBQueueSize       int

	ProcessCacheSize       int
	DisableProcessCache    bool
	DataCacheSize          int
	DeletedPodCacheSize    int
	ProcessCacheGCInterval time.Duration

	MetricsServer      string
	EnableEventMetrics bool
	MetricsLabelFilter metrics.LabelFilter
	ServerAddress      string
	TracingPolicy      string
	TracingPolicyDir   string

	ExportFilename             string
	ExportFileMaxSizeMB        int
	ExportFileRotationInterval time.Duration
	ExportFileMaxBackups       int
	ExportFileCompress         bool
	ExportRateLimit            int
	ExportFilePerm             string

	CpuProfile string
	MemProfile string
	PprofAddr  string

	EventQueueSize uint

	ReleasePinned bool

	EnablePolicyFilter          bool
	EnablePolicyFilterCgroupMap bool
	EnablePolicyFilterDebug     bool

	EnablePidSetFilter bool

	EnableMsgHandlingLatency bool

	EnablePodInfo          bool
	EnableTracingPolicyCRD bool

	ExposeStackAddresses bool

	CgroupRate CgroupRate

	UsernameMetadata int

	HealthServerAddress  string
	HealthServerInterval int

	KeepSensorsOnExit      bool
	PersistGRPCPolicies    bool
	PersistGRPCPoliciesDir string

	EnableCRI   bool
	CRIEndpoint string

	EnableCgIDmap      bool
	EnableCgIDmapDebug bool
	EnableCgTrackerID  bool

	EventCacheNumRetries int
	EventCacheRetryDelay int

	ExecveMapEntries    int
	ExecveMapSize       string
	ExecveMapNoPrealloc bool

	ParentsMapEnabled bool
	ParentsMapEntries int
	ParentsMapSize    string

	StateScopedMapSize int

	RetprobesCacheSize int

	SleepablePreloadSize int
	SleepableOffloadSize int

	UprobeHeapSize int

	FentryHeapSize int

	LsmHeapSize int

	EnableGRPCDeprecatedTP bool

	KeepCollection bool

	// ServerTLSCertFile is the path to the PEM-encoded server leaf certificate
	// served on the TCP gRPC listener. Empty disables TLS.
	ServerTLSCertFile string
	// ServerTLSKeyFile is the path to the PEM-encoded private key corresponding
	// to ServerTLSCertFile. Required when ServerTLSCertFile is set.
	ServerTLSKeyFile string
	// ServerTLSClientCAFiles is a list of PEM-encoded CA bundle files used to
	// verify presented client certificates. Required when
	// ServerTLSRequireClientCert is true.
	ServerTLSClientCAFiles []string
	// ServerTLSRequireClientCert toggles mTLS. When true, the server promotes
	// its ClientAuth policy to RequireAndVerifyClientCert; ServerTLSClientCAFiles
	// must be non-empty.
	ServerTLSRequireClientCert bool

	BPFDebugAreas *BPFDbgEnum
	BPFDebugLog   bool

	DisableBpfProcScan bool
}

// ValidateMapSize checks that a map's maximum entry count is positive and fits
// in the uint32 map capacity field.
func ValidateMapSize(name string, size int) error {
	if size <= 0 {
		return fmt.Errorf("%s must be positive, got %d", name, size)
	}
	if uint64(size) > uint64(^uint32(0)) {
		return fmt.Errorf("%s must not exceed %d, got %d", name, ^uint32(0), size)
	}
	return nil
}

var (
	log = logger.GetLogger()

	// Config contains all the configuration used by Tetragon.
	Config = config{
		// Initialize global defaults below.

		// ProcFS defaults to /proc.
		ProcFS: "/proc",

		// LogOpts contains logger parameters
		LogOpts: make(map[string]string),

		// Enable all metrics labels by default
		MetricsLabelFilter: DefaultLabelFilter(),

		// set default values for the event cache
		// mainly used in the case of testing
		EventCacheNumRetries: defaults.DefaultEventCacheNumRetries,
		EventCacheRetryDelay: defaults.DefaultEventCacheRetryDelay,

		// Set default value for {k,u}retprobes lru events cache
		RetprobesCacheSize: defaults.DefaultRetprobesCacheSize,

		// Set default capacity for each policy's process/thread-scoped state map.
		StateScopedMapSize: defaults.DefaultStateScopedMapSize,

		// Set default value for sleepable preload maps.
		SleepablePreloadSize: defaults.DefaultSleepablePreloadSize,

		// Set default value for sleepable offload maps.
		SleepableOffloadSize: defaults.DefaultSleepableOffloadSize,

		// Set default value for the uprobe/usdt process call heap map.
		UprobeHeapSize: defaults.DefaultUprobeHeapSize,

		// Set default value for the fentry/fexit process call heap map.
		FentryHeapSize: defaults.DefaultFentryHeapSize,

		// Set default value for the lsm process call heap map.
		LsmHeapSize: defaults.DefaultLsmHeapSize,

		// Set default value for deleted pod lru cache
		DeletedPodCacheSize: constants.WatcherDeletedPodCacheSize,

		// Set default value for bpf debug areas
		// to be kept in sync with bpf/libs/debug.h
		BPFDebugAreas: NewBPFDbgEnum(map[string]uint8{
			"generic":   1 << 0,
			"process":   1 << 1,
			"uprobe_so": 1 << 2,
		}),
	}
)

func CgroupRateEnabled() bool {
	return Config.CgroupRate.Events != 0 && Config.CgroupRate.Interval != 0
}

// AncestorsEnabled returns the value of the configuration option responsible for
// enabling process ancestors for events with the specified eventType.
// If events with the specified eventType don't support ancestors, false is returned.
func AncestorsEnabled(eventType tetragon.EventType) bool {
	switch eventType {
	case tetragon.EventType_PROCESS_EXEC, tetragon.EventType_PROCESS_EXIT:
		return Config.EnableProcessAncestors
	case tetragon.EventType_PROCESS_KPROBE:
		return Config.EnableProcessKprobeAncestors
	case tetragon.EventType_PROCESS_TRACEPOINT:
		return Config.EnableProcessTracepointAncestors
	case tetragon.EventType_PROCESS_LOADER:
		return Config.EnableProcessLoaderAncestors
	case tetragon.EventType_PROCESS_UPROBE:
		return Config.EnableProcessUprobeAncestors
	case tetragon.EventType_PROCESS_LSM:
		return Config.EnableProcessLsmAncestors
	case tetragon.EventType_PROCESS_USDT:
		return Config.EnableProcessUsdtAncestors
	case tetragon.EventType_PROCESS_JAVA:
		return Config.EnableProcessJavaAncestors
	default:
		return false
	}
}

// ReadDirConfig reads the given directory and returns a map that maps the
// filename to the contents of that file.
func ReadDirConfig(dirName string) (map[string]any, error) {
	m := map[string]any{}
	files, err := os.ReadDir(dirName)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("unable to read configuration directory: %w", err)
	}
	for _, f := range files {
		if f.IsDir() {
			continue
		}
		fName := filepath.Join(dirName, f.Name())

		// the file can still be a symlink to a directory
		if f.Type()&os.ModeSymlink == 0 {
			absFileName, err := filepath.EvalSymlinks(fName)
			if err != nil {
				log.Warn(fmt.Sprintf("Unable to read configuration file %q", absFileName), logfields.Error, err)
				continue
			}
			fName = absFileName
		}

		fi, err := os.Stat(fName)
		if err != nil {
			log.Warn(fmt.Sprintf("Unable to read configuration file %q", fName), logfields.Error, err)
			continue
		}
		if fi.Mode().IsDir() {
			continue
		}

		b, err := os.ReadFile(fName)
		if err != nil {
			log.Warn(fmt.Sprintf("Unable to read configuration file %q", fName), logfields.Error, err)
			continue
		}
		m[f.Name()] = string(bytes.TrimSpace(b))
	}
	return m, nil
}

func ReadConfigFile(path string, file string) error {
	filePath := filepath.Join(path, file)
	st, err := os.Stat(filePath)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("failed to read config file '%s' not a regular file", file)
	}

	viper.AddConfigPath(path)
	err = viper.MergeInConfig()
	if err != nil {
		return err
	}

	return nil
}

func ReadConfigDir(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("'%s' is not a directory", path)
	}

	cm, err := ReadDirConfig(path)
	if err != nil {
		return err
	}
	if err := viper.MergeConfigMap(cm); err != nil {
		return fmt.Errorf("merge config failed %w", err)
	}

	return nil
}

func K8SControlPlaneEnabled() bool {
	// If K8s is enabled, we assume that the control plane is enabled.
	// This is because the control plane is required to get the kubeconfig
	// and other K8s related information.
	return Config.EnableK8s || len(Config.K8sKubeConfigPath) > 0
}

func InClusterControlPlaneEnabled() bool {
	// If K8s is enabled and no kubeconfig path is provided, we assume that the control plane is in-cluster.
	return Config.EnableK8s && len(Config.K8sKubeConfigPath) == 0
}
