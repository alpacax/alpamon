package config

type Settings struct {
	configFiles        []string // Reapply the startup search order before an upgrade.
	ConfigPath         string   `json:"-"`
	ServerURL          string
	WSPath             string
	ControlWSPath      string
	UseSSL             bool
	CaCert             string // CA certificate file path
	SSLVerify          bool
	SSLOpt             map[string]any
	HTTPThreads        int
	ID                 string
	Key                string
	PoolMaxWorkers     int   // Maximum number of workers in the global worker pool
	PoolQueueSize      int   // Size of the job queue for the global worker pool
	PoolDefaultTimeout int   // Default timeout in seconds for pool tasks (0 = no timeout)
	EditorIdleTimeout  int   // Editor idle timeout in minutes (0 = no timeout)
	MaxDownloadBytes   int64 // Cap for URL download payloads in bytes (0 = unlimited)

	// Virtual interfaces to report anyway, as exact names or globs (empty =
	// report only what the filters below report)
	IncludeVirtualInterfaces []string
	// Leave the kinds that carry no traffic report out of the interface
	// inventory as well (false = the inventory reports what it always has)
	ExcludeVirtualFromInventory bool

	// Command signature verification (hardcoded, not configurable via INI)
	AIServerURL    string // AI server URL for public key fetch
	SigningMode    string // "monitor" (warn only) or "enforce" (reject unsigned)
	KeyRefreshSecs int    // Public key cache TTL in seconds
}

type Config struct {
	Server ServerConfig `ini:"server"`
	SSL    struct {
		Verify bool   `ini:"verify"`
		CaCert string `ini:"ca_cert"`
	} `ini:"ssl"`
	Logging struct {
		Debug bool `ini:"debug"`
	} `ini:"logging"`
	Pool struct {
		MaxWorkers     int  `ini:"max_workers"`
		QueueSize      int  `ini:"queue_size"`
		DefaultTimeout *int `ini:"default_timeout"`
	} `ini:"pool"`
	Editor struct {
		IdleTimeout *int `ini:"idle_timeout"`
	} `ini:"editor"`
	File struct {
		MaxDownloadBytes int64 `ini:"max_download_bytes"`
	} `ini:"file"`
	Interface struct {
		IncludeVirtual              []string `ini:"include_virtual" delim:","`
		ExcludeVirtualFromInventory bool     `ini:"exclude_virtual_from_inventory"`
	} `ini:"interface"`
}
