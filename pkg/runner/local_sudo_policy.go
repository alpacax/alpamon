package runner

import (
	"github.com/alpacax/alpamon/v2/internal/sudopolicy"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/rs/zerolog/log"
)

func (am *AuthManager) loadLocalSudoPolicy(path, credential, retryPath string, registration config.ServerConfig) {
	write, blocked, err := sudopolicy.OpenWriter(path, credential, retryPath, registration)
	am.policyWrite = write
	am.blockLocalSudo = blocked
	am.policyDirty = err != nil
	if err != nil {
		log.Error().Err(err).Msg("Failed to load local sudo policy")
	}
}

func (am *AuthManager) UpdateBlockLocalSudo(value bool) {
	am.policyMu.Lock()
	defer am.policyMu.Unlock()
	am.mu.Lock()
	changed := am.blockLocalSudo != value
	am.blockLocalSudo = value
	am.mu.Unlock()
	if !changed && !am.policyDirty {
		return
	}
	if am.policyWrite == nil && am.policyDirty {
		return
	}
	if am.policyWrite != nil {
		err := am.policyWrite(value, am.policyUID)
		if err != nil {
			log.Error().Err(err).Msg("Failed to persist local sudo policy")
			am.policyDirty = true
			return
		}
	}
	am.policyDirty = false
	if changed {
		log.Info().Bool("block_local_sudo", value).Msg("Updated block_local_sudo setting")
	}
}
