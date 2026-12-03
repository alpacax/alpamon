package runner

import (
	"github.com/alpacax/alpamon/v2/internal/sudopolicy"
	"github.com/rs/zerolog/log"
)

func (am *AuthManager) loadLocalSudoPolicy(path, workspace string) {
	am.policyPath, am.policyWorkspace = path, workspace
	blocked, err := sudopolicy.Load(path, workspace)
	am.blockLocalSudo = blocked
	if err != nil {
		log.Error().Err(err).Msg("Failed to load local sudo policy")
	}
}

func (am *AuthManager) UpdateBlockLocalSudo(value bool) {
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.policyPath != "" {
		var err error
		if value {
			err = sudopolicy.Store(am.policyPath, am.policyWorkspace, am.policyUID)
		} else {
			err = sudopolicy.Clear(am.policyPath)
		}
		if err != nil {
			log.Error().Err(err).Msg("Failed to persist local sudo policy")
			am.blockLocalSudo = true
			return
		}
	}
	if am.blockLocalSudo != value {
		am.blockLocalSudo = value
		log.Info().Bool("block_local_sudo", value).Msg("Updated block_local_sudo setting")
	}
}
