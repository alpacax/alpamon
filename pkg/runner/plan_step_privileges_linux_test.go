package runner

import (
	"testing"

	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/signing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

func TestEffectivePlanStepPrivileges(t *testing.T) {
	const uid = 1 << unix.CAP_SETUID
	const gid = 1 << unix.CAP_SETGID
	assert.True(t, effectivePlanStepPrivileges(uid|gid, true))
	assert.False(t, effectivePlanStepPrivileges(uid, true))
	assert.False(t, effectivePlanStepPrivileges(gid, true))
	assert.False(t, effectivePlanStepPrivileges(uid|gid, false))
}

func TestPlanStepCapabilityRequiresEffectiveIdentityPrivileges(t *testing.T) {
	oldCheck := planStepCanSetIdentity
	oldID, oldURL := config.GlobalSettings.ID, config.GlobalSettings.AIServerURL
	t.Cleanup(func() {
		planStepCanSetIdentity = oldCheck
		config.GlobalSettings.ID, config.GlobalSettings.AIServerURL = oldID, oldURL
	})
	config.GlobalSettings.ID, config.GlobalSettings.AIServerURL = "test-server", "https://example.invalid"
	planStepCanSetIdentity = func() bool { return effectivePlanStepPrivileges(1<<unix.CAP_SETUID, true) }
	assert.NotContains(t, agentCapabilities(), signing.PlanStepSignatureV1)
}
