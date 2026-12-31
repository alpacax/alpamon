package executor

import (
	"runtime"
	"testing"
	"time"

	"github.com/alpacax/alpamon/v2/internal/pool"
	"github.com/alpacax/alpamon/v2/pkg/agent"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlatformHandlers(t *testing.T) {
	// platformHandlers requires non-nil deps to construct handlers,
	// but we only need to verify the count and names. Use zero-value deps
	// which is safe because we don't call Execute on the handlers.
	deps := platformHandlerDeps{}
	handlers := platformHandlers(deps)

	// Collect handler names for assertion messages
	var names []string
	for _, h := range handlers {
		names = append(names, h.Name())
	}

	switch runtime.GOOS {
	case "linux":
		// Linux: system, group, user, firewall, tunnel
		assertHandlerCount(t, handlers, 5, names)
		assertHasHandler(t, names, string(common.System))
		assertHasHandler(t, names, string(common.Group))
		assertHasHandler(t, names, string(common.User))
		assertHasHandler(t, names, string(common.Firewall))
		assertHasHandler(t, names, string(common.Tunnel))
	case "darwin":
		// macOS: system, tunnel, and account-lock refusals.
		assertHandlerCount(t, handlers, 3, names)
		assertHasHandler(t, names, string(common.System))
		assertHasHandler(t, names, string(common.Tunnel))
		assertHasHandler(t, names, string(common.User))
		assertNoHandler(t, names, string(common.Group))
		assertNoHandler(t, names, string(common.Firewall))
	case "windows":
		// Windows: system, tunnel, and account-lock refusals.
		assertHandlerCount(t, handlers, 3, names)
		assertHasHandler(t, names, string(common.System))
		assertHasHandler(t, names, string(common.Tunnel))
		assertHasHandler(t, names, string(common.User))
		assertNoHandler(t, names, string(common.Group))
		assertNoHandler(t, names, string(common.Firewall))
	default:
		t.Skipf("no handler expectations defined for %s", runtime.GOOS)
	}
}

func assertHandlerCount(t *testing.T, handlers []common.Handler, expected int, names []string) {
	t.Helper()
	assert.Len(t, handlers, expected, "platformHandlers() returned handlers %v", names)
}

func assertHasHandler(t *testing.T, names []string, name string) {
	t.Helper()
	assert.Contains(t, names, name, "platformHandlers() missing handler")
}

func assertNoHandler(t *testing.T, names []string, name string) {
	t.Helper()
	assert.NotContains(t, names, name, "platformHandlers() should not include handler on %s", runtime.GOOS)
}

// Each of these packages has a test that ends the connection after every process a
// command launches and fails for a command it does not know. Give a new handler one too.
func TestEveryHandlerEndsTheConnectionOfItsCommands(t *testing.T) {
	tested := []common.HandlerType{
		common.System, common.Group, common.Info, common.Shell, common.User,
		common.Firewall, common.FileTransfer, common.Terminal, common.Tunnel,
	}
	workers := pool.NewPool(1, 1)
	t.Cleanup(func() { _ = workers.Shutdown(time.Second) })
	contexts := agent.NewContextManager()
	t.Cleanup(contexts.Shutdown)
	dispatcher := NewCommandDispatcher(workers, contexts)
	require.NoError(t, NewHandlerFactory(dispatcher, NewExecutor()).RegisterAll(workers, contexts, nil, nil, SystemInfoCallbacks{}, nil))
	for name := range dispatcher.registry.handlers {
		assert.Contains(t, tested, common.HandlerType(name))
	}
}
