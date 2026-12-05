package runner

import (
	"context"
	"os"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/signing"
)

// capabilityFileExec names the verified file lane: commands with shell "file".
const capabilityFileExec = "file_exec"

var planStepCanSetIdentity = func() bool { return os.Getuid() == 0 && os.Geteuid() == 0 && platformPlanStepPrivileges() }

func planStepConfigured() bool {
	return planStepCanSetIdentity() &&
		config.GlobalSettings.ID != "" && config.GlobalSettings.AIServerURL != ""
}

// agentCapabilities lists the execution lanes compiled into this build, then
// the control protocols every build speaks. Build constraints decide it,
// never the version string, and it is never nil, so the key always marshals
// as a list.
func agentCapabilities() []string {
	capabilities := []string{}
	if fileExecCompiled {
		capabilities = append(capabilities, capabilityFileExec)
	}
	capabilities = append(capabilities, capabilityWorkSessionControl)
	if planStepConfigured() {
		if store := localPlanStepStore(); store != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if store.CanAdmit(ctx) {
				capabilities = append(capabilities, signing.PlanStepSignatureV1)
			}
		}
	}
	return capabilities
}
