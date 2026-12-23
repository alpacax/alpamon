package config

import (
	"crypto/tls"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/xtaci/smux"
	"gopkg.in/ini.v1"
)

var (
	GlobalSettings Settings
)

const (
	MinConnectInterval = 5 * time.Second
	MaxConnectInterval = 300 * time.Second

	// Smux configuration for tunnel connections
	SmuxKeepAliveInterval = 10 * time.Second
	SmuxKeepAliveTimeout  = 30 * time.Second
	SmuxMaxFrameSize      = 32768   // 32KB
	SmuxMaxReceiveBuffer  = 4194304 // 4MB
	SmuxMaxStreamBuffer   = 65536   // 64KB per stream

	// Pool configuration defaults
	DefaultPoolMaxWorkers     = 20
	DefaultPoolQueueSize      = 200
	DefaultPoolDefaultTimeout = 3600 // 1 hour; safety net for handler-level timeouts

	// Command signature verification defaults.
	// Hardcoded intentionally: mode transitions (monitor → enforce) should be
	// deployed fleet-wide via code release, not per-server config changes.
	DefaultAIServerURL    = "https://alpacon.ai"
	DefaultSigningMode    = "monitor" // change to "enforce" when ready
	DefaultKeyRefreshSecs = 3600      // 1 hour

	// Pool configuration limits for warnings
	MaxReasonableWorkers        = 1000
	MaxReasonableQueueSize      = 10000
	MaxReasonableTimeoutSeconds = 3600

	// Editor configuration defaults
	DefaultEditorIdleTimeout = 60 // minutes
)

// GetSmuxConfig returns optimized smux configuration for tunnel connections.
func GetSmuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()

	cfg.KeepAliveInterval = SmuxKeepAliveInterval
	cfg.KeepAliveTimeout = SmuxKeepAliveTimeout
	cfg.MaxFrameSize = SmuxMaxFrameSize
	cfg.MaxReceiveBuffer = SmuxMaxReceiveBuffer
	cfg.MaxStreamBuffer = SmuxMaxStreamBuffer

	return cfg
}

func InitSettings(settings Settings) {
	GlobalSettings = settings
}

// RegisterCommand returns the command that registers this host as a new server.
func RegisterCommand(serverURL, caCert string) string {
	if caCert != "" {
		caCert = " --ca-cert " + caCert
	}
	return "alpamon register --force --url " + serverURL + caCert + " --token <token>"
}

func firstConfigFile(configFiles []string) string {
	for _, configFile := range configFiles {
		fileInfo, statErr := os.Stat(configFile)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				continue
			} else {
				log.Error().Err(statErr).Msgf("Error accessing config file %s.", configFile)
				continue
			}
		}

		if fileInfo.Size() == 0 {
			log.Debug().Msgf("Config file %s is empty, skipping...", configFile)
			continue
		}

		log.Debug().Msgf("Using config file %s.", configFile)
		return configFile
	}
	return ""
}

func LoadConfig(configFiles []string, wsPath string, controlWsPath string) Settings {
	validConfigFile := firstConfigFile(configFiles)
	if validConfigFile == "" {
		log.Fatal().Msg("No valid config file found.")
	}

	iniData, err := ini.Load(validConfigFile)
	if err != nil {
		log.Fatal().Err(err).Msgf("failed to load config file %s.", validConfigFile)
	}

	verify, explicit, _ := readSSL(iniData)
	if !explicit {
		log.Warn().Msg("TLS verification is off because [ssl] verify is not set or is not valid; set verify = true and ca_cert, or verify = false explicitly")
	}

	var config Config
	err = iniData.MapTo(&config)
	if err != nil {
		log.Fatal().Err(err).Msgf("failed to parse config file %s.", validConfigFile)
	}
	// Only an explicit true enables verification at startup.
	config.SSL.Verify = explicit && verify

	if config.Logging.Debug {
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	} else {
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	}

	isValid, settings := validateConfig(config, wsPath, controlWsPath)

	if !isValid {
		log.Fatal().Msg("Aborting...")
	}

	settings.ConfigPath = validConfigFile
	settings.configFiles = slices.Clone(configFiles)
	return settings
}

func validateConfig(config Config, wsPath string, controlWsPath string) (bool, Settings) {
	log.Debug().Msg("Validating configuration fields...")

	settings := Settings{
		WSPath:             wsPath,
		ControlWSPath:      controlWsPath,
		UseSSL:             false,
		SSLVerify:          true,
		SSLOpt:             make(map[string]any),
		HTTPThreads:        4,
		PoolMaxWorkers:     DefaultPoolMaxWorkers,
		PoolQueueSize:      DefaultPoolQueueSize,
		PoolDefaultTimeout: DefaultPoolDefaultTimeout,
		EditorIdleTimeout:  DefaultEditorIdleTimeout,
		AIServerURL:        DefaultAIServerURL,
		SigningMode:        DefaultSigningMode,
		KeyRefreshSecs:     DefaultKeyRefreshSecs,
	}

	valid := true
	val := config.Server.URL
	if strings.HasPrefix(val, "http://") || strings.HasPrefix(val, "https://") {
		val = NormalizeServerURL(val)
		settings.ServerURL = val
		wsBase := WebSocketBase(val)
		settings.WSPath = wsBase + settings.WSPath
		settings.ControlWSPath = wsBase + settings.ControlWSPath
		settings.UseSSL = strings.HasPrefix(val, "https://")
	} else {
		log.Error().Msg("Server url is invalid.")
		valid = false
	}

	if config.Server.ID != "" && config.Server.Key != "" {
		settings.ID = config.Server.ID
		settings.Key = config.Server.Key
	} else {
		log.Error().Msg("Server ID, KEY is empty.")
		valid = false
	}

	settings.SSLVerify = config.SSL.Verify
	if settings.UseSSL {
		caCert := config.SSL.CaCert
		if !settings.SSLVerify {
			log.Warn().Msg(
				"SSL verification is turned off. " +
					"Please be aware that this setting is not appropriate for production use.",
			)
			settings.SSLOpt["cert_reqs"] = &tls.Config{InsecureSkipVerify: true}
		} else if caCert != "" {
			if _, err := os.Stat(caCert); os.IsNotExist(err) {
				log.Error().Msg("Given path for CA certificate does not exist.")
				valid = false
			} else {
				settings.CaCert = caCert
				settings.SSLOpt["ca_certs"] = caCert
			}
		}
	}

	// Validate and set worker pool configuration
	if config.Pool.MaxWorkers > 0 {
		settings.PoolMaxWorkers = config.Pool.MaxWorkers
		log.Debug().Msgf("Using configured pool max workers: %d", settings.PoolMaxWorkers)
	} else {
		log.Debug().Msgf("Using default pool max workers: %d", settings.PoolMaxWorkers)
	}

	if config.Pool.QueueSize > 0 {
		settings.PoolQueueSize = config.Pool.QueueSize
		log.Debug().Msgf("Using configured pool queue size: %d", settings.PoolQueueSize)
	} else {
		log.Debug().Msgf("Using default pool queue size: %d", settings.PoolQueueSize)
	}

	// Validate and set default timeout for pool tasks
	// Use pointer type to distinguish "not configured" (nil) from "explicitly set to 0"
	if config.Pool.DefaultTimeout != nil {
		settings.PoolDefaultTimeout = *config.Pool.DefaultTimeout
		if settings.PoolDefaultTimeout == 0 {
			log.Debug().Msg("Using configured pool default timeout: 0 (no timeout)")
		} else {
			log.Debug().Msgf("Using configured pool default timeout: %d seconds", settings.PoolDefaultTimeout)
		}
	} else {
		// Keep the default value that was set during Settings initialization
		log.Debug().Msgf("Using default pool timeout: %d seconds", settings.PoolDefaultTimeout)
	}

	// Validate and set editor configuration
	if config.Editor.IdleTimeout != nil {
		settings.EditorIdleTimeout = *config.Editor.IdleTimeout
		if settings.EditorIdleTimeout == 0 {
			log.Debug().Msg("Using configured editor idle timeout: 0 (no timeout).")
		} else {
			log.Debug().Msgf("Using configured editor idle timeout: %d minutes.", settings.EditorIdleTimeout)
		}
	} else {
		log.Debug().Msgf("Using default editor idle timeout: %d minutes.", settings.EditorIdleTimeout)
	}

	// File download size cap. 0 (or unset) means unlimited.
	if config.File.MaxDownloadBytes > 0 {
		settings.MaxDownloadBytes = config.File.MaxDownloadBytes
		log.Debug().Msgf("Using configured max download bytes: %d", settings.MaxDownloadBytes)
	} else {
		log.Debug().Msg("No download size limit configured (unlimited).")
	}

	// Interfaces of the kinds a system creates one of per container or per
	// connection carry no traffic report; the include list names the ones to
	// report anyway.
	settings.IncludeVirtualInterfaces = validInterfacePatterns(config.Interface.IncludeVirtual)
	if len(settings.IncludeVirtualInterfaces) > 0 {
		log.Debug().Msgf("Reporting virtual interfaces matching: %s",
			strings.Join(settings.IncludeVirtualInterfaces, ", "))
	}

	// Off by default: the interface inventory reports what it always has, which
	// is what keeps this agent safe to run against an older server.
	settings.ExcludeVirtualFromInventory = config.Interface.ExcludeVirtualFromInventory
	if settings.ExcludeVirtualFromInventory {
		log.Warn().Msg(
			"Virtual interfaces are excluded from the interface inventory. " +
				"A server that deletes an interface it stops being told about " +
				"deletes its history with it, so use this only against a server " +
				"that keeps removed interfaces.",
		)
	}

	// Validate pool settings are reasonable
	if settings.PoolMaxWorkers > MaxReasonableWorkers {
		log.Warn().Msgf("Pool max workers (%d) seems very high, consider reducing it", settings.PoolMaxWorkers)
	}
	if settings.PoolQueueSize > MaxReasonableQueueSize {
		log.Warn().Msgf("Pool queue size (%d) seems very high, consider reducing it", settings.PoolQueueSize)
	}
	if settings.PoolDefaultTimeout > MaxReasonableTimeoutSeconds {
		log.Warn().Msgf("Pool default timeout (%d seconds) seems very high, consider reducing it", settings.PoolDefaultTimeout)
	}

	return valid, settings
}

// validInterfacePatterns returns the usable interface include patterns,
// dropping the ones that are empty or malformed. An unusable pattern is
// reported and skipped rather than refused: it would otherwise stop the agent
// from starting over a setting that can only widen what it reports.
func validInterfacePatterns(patterns []string) []string {
	valid := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}

		if _, err := path.Match(pattern, "interface"); err != nil {
			log.Warn().Err(err).Msgf("Ignoring malformed interface include pattern %q.", pattern)
			continue
		}

		valid = append(valid, pattern)
	}

	return valid
}

func Files(name string) []string {
	return []string{
		filepath.Join(configDir(), fmt.Sprintf("%s.conf", name)),
		filepath.Join(os.Getenv("HOME"), fmt.Sprintf(".%s.conf", name)),
	}
}

// WebSocketBase includes the local development port mapping.
func WebSocketBase(serverURL string) string {
	return strings.Replace(strings.Replace(serverURL, "http", "ws", 1), "8000", "8081", 1)
}
