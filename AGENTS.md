---
alpacax:
  stack: golang
---

# AGENTS.md

This file is the canonical agent guide for Claude and Codex when working with code in this repository.

## Project overview

Alpamon is a lightweight Go-based server agent for Alpacon—the infrastructure access platform that provides secure, unified server access for humans, AI agents, and CI/CD pipelines. Installed on each server, it establishes an outbound-only WebSocket connection to the Alpacon console, enabling browser-based terminals (Websh), file transfers, system monitoring, and remote command execution without VPNs or SSH keys. Every action is supervised and audited for compliance. It stores metrics locally in SQLite using Ent ORM.

## Writing conventions

- **Product names**: Use "Websh" (not "WebSH", "websh", or "WEBSH"). Proper nouns like Alpamon, Alpacon, and Websh should always be capitalized as shown.
- **Sentence case**: Use sentence case for all headings, labels, and documentation (e.g., "Architecture overview" not "Architecture Overview"). Only capitalize the first word and proper nouns.
- **Em-dashes**: No spaces around em-dashes (e.g., "word—word" not "word — word"). Use colons instead of em-dashes for itemized descriptions (e.g., "`shell/`: description").

## Code conventions

- **Platform-specific files**: Use `_darwin.go`, `_linux.go`, or `_windows.go` suffixes, plus build-tagged `_unix.go` (`!windows`) and `_other.go` fallbacks (e.g., `pkg/runner/pty_unix.go`, `pkg/executor/handlers/common/verified_file_other.go`). Reuse these instead of duplicating per OS.

## Development commands

### Code generation
```bash
# Generate Ent schema code (required before building). `go generate` runs
# `go tool entc` with pkg/db/ent as the working directory, which is what makes
# the generator's relative schema and target paths resolve—always invoke it as
# shown. The generator drops the unused Atlas SQL dialects; do not invoke the
# ent CLI directly, which regenerates the migrate package and pulls them back in.
go generate ./pkg/db/ent
```

Building the codegen tool links `ariga.io/atlas`, so it stays in `go.mod` as an indirect dependency—do not remove it. It never reaches the binary: `cmd/alpamon` does not import it.

### Database schema changes (development only)
```bash
# Install Atlas CLI (only needed for generating new migration files)
curl -sSf https://atlasgo.sh | sh

# After modifying schemas in pkg/db/schema/, generate migration file
atlas migrate diff <migration_name> \
  --dir "file://pkg/db/migration" \
  --to "ent://pkg/db/schema" \
  --dev-url "sqlite://alpamon.db?mode=memory"

# Note: Atlas CLI is NOT required for production - migrations are executed
# directly from embedded SQL files in pkg/db/migration/
```

### Building
```bash
# Build the main binary
go build -v ./cmd/alpamon

# Install dependencies. Drop stale generated ent output first: it's gitignored,
# so `go generate` never deletes leftovers (e.g. a `migrate/` directory from
# before the codegen tool disabled gen.Migrate).
git clean -fdx pkg/db/ent && go generate ./pkg/db/ent
go mod tidy
```

### Testing
```bash
# Run all tests with sequential execution
go test -v ./... -p 1

# Run specific package tests
go test -v ./pkg/collector/check/realtime/cpu
```

<!-- This testing-conventions guidance is mirrored in AGENTS.md and README.md. Edit both together. They must agree on the rules, not on the wording. -->
Assert with [testify](https://github.com/stretchr/testify): `require` when a failed check makes the rest of the test meaningless, `assert` for the checks themselves. Prefer the specific helper over a hand-rolled comparison: `require.NoError`, `assert.ErrorContains`, `assert.DirExists`. Read what a helper accepts before reaching for it, because the shorter spelling is sometimes the weaker check. `assert.NoFileExists` is the example: it treats a directory at the path, and any other `Lstat` error, as absence, so a test that must prove a path was removed asserts `os.ErrNotExist` from `os.Stat` instead. Write every new test this way. Many older tests still call `t.Errorf` and `t.Fatalf` directly; convert one while you are already editing it rather than as a separate sweep. A bare `t.Fatal` stays correct where there is no error value to assert on, such as the timeout branch of a `select`. A test that waits on a timer belongs in a `testing/synctest` bubble: inside `synctest.Test` the clock is fake and advances only once every goroutine in the bubble is blocked, so a timeout guard fires on a real block instead of on a slow runner, and a `wg.Wait` the code under test can no longer satisfy surfaces as a deadlock rather than as a package timeout. Reach for a fixed `time.Sleep` only to hold a worker so jobs overlap. A bubble does not count network, file, or process waits as blocked, so tests backed by `httptest`, a PTY, or a real socket stay on the real clock.

### Linting
```bash
# Run the static checks used by CI
go vet ./...

# Run the additional lint CI checks for the Linux target
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 golangci-lint run --timeout=5m
```

### Running locally
```bash
# Run from source
go run ./cmd/alpamon

# Configuration file locations (the first non-empty file wins; files are not merged):
# - /etc/alpamon/alpamon.conf (Linux and macOS production, see pkg/config/paths_*.go)
# - %ProgramData%\alpamon\alpamon.conf (Windows production)
# - ~/.alpamon.conf (development)
```

### Docker testing
```bash
# Build all distribution images
./Dockerfiles/build.sh

# Run specific distribution
docker run alpamon:ubuntu-22.04

# Check that apt, dnf, yum and zypper accept a repository signed with our key and
# refuse one that is not. Builds a test repository, then installs from it.
python3 .github/scripts/client_matrix.py fixture --out /tmp/signed-repo
python3 .github/scripts/client_matrix.py run --dir /tmp/signed-repo/repo --key-file /tmp/signed-repo/keys.asc
```

Point `run` at a published repository with `--url` and `--prefix` instead of `--dir`. The `Client install matrix` workflow does the same by manual dispatch.

## Architecture overview

### Command execution (executor pattern)

Commands from the Alpacon console flow through:

1. `pkg/runner/` receives WebSocket commands and dispatches them
2. `pkg/executor/dispatcher.go` routes commands to registered handlers via the registry
3. `pkg/executor/handlers/` contains modular handlers for each command domain:
   - `shell/`: Shell command execution (supports `/bin/sh -c` via `allow_sh` flag)
   - `system/`: System operations (upgrade, restart, reboot, shutdown)
   - `file/`: File upload/download
   - `firewall/`: Firewall rule management (iptables/nftables)
   - `terminal/`: PTY session management
   - `tunnel/`: Tunnel operations
   - `user/`: User management
   - `group/`: Group management
   - `info/`: System info queries (ping, help, commit, sync)
   - `common/`: Shared interfaces, types, base handler, and test utilities
4. `pkg/executor/executor.go` runs system commands with privilege demotion, environment setup, and timeout handling (exit code 124 on timeout)

### Core packages

**Runner (`pkg/runner/`)**
- `WebsocketClient`: WebSocket connection to Alpacon console
- `command.go`: Command dispatch to executor handlers
- `ftp.go`: WebFTP client for file operations over WebSocket
- `ftp_session_unix.go`: For a protected agent, opens the WebFTP connection in the agent and passes its messages to the worker over an inherited socket, because the worker runs as the session's user
- `terminal_manager.go`: PTY session lifecycle
- `tunnel_client.go`, `tunnel_daemon.go`: Tunnel operations
- `auth_manager.go`: PAM authentication and sudo approval
- `work_session.go`: Indexes commands and terminals by `work_session_id`, applies Work Session pause and resume from the control socket (highest revision wins), fences new commands and terminal input of a paused session without signalling its processes, and reads `control-state` before starting work for a session whose state is unknown. For ended snapshots, true or absent `end_processes` ends processes. False continues only Stop-suspended groups when the host was active or a higher revision proves a missed Resume; a paused expiry at the same revision leaves them stopped. It posts control results over HTTP, retains uncertain process identities, and prunes ended ownership once processes finish while keeping the terminal fence and bounded receipt retention.
- `work_session_process_unix.go`: Carries out a person's Stop (SIGSTOP to every owned process), Resume (SIGCONT only to the members Stop suspended) and End (SIGCONT, then the command cancel's TERM and KILL after 5 seconds, each sent only while a pinned member still proves the session, reporting survivors and retaining verified tracking until process exit) to the process sessions it can prove are still the ones it tracked, and lists owned processes for the inventory posted while a session is paused; without pidfd, Stop and Resume report `unsupported`; Windows reports `unsupported` and End cancels each owned command's job object. Duplicate End messages replay the original receipt without acting again, including a failed receipt or an End older than the terminal fence.
- `auth_session_event.go`: Non-Alpacon access detection (PAM session events via auth.sock, gated by `detect_local_access` policy)
- `access_event_outbox.go`: Holds detected access events in the local database (`access_event_outbox` table) and delivers due events oldest first, subject to capacity and retention limits; it reaches the database only through `pkg/accessoutbox.Store`, which `pkg/db` implements

**Collector (`pkg/collector/`)**
- `check/realtime/`: CPU, memory, disk I/O, network traffic (via gopsutil)
- `check/batch/hourly/`, `check/batch/daily/`: Aggregated metrics
- `scheduler/`: Collection scheduling
- `transporter/`: Metric transmission to Alpacon console

**Database (`pkg/db/`)**
- Ent ORM with code-generated models (`pkg/db/ent/`)
- Schema definitions in `pkg/db/schema/`
- Versioned SQL migrations in `pkg/db/migration/`
- `pkg/db/ent` is generated and gitignored, so the packages other modules import must not reach it, and neither may their tests: `go mod tidy` in an importing module loads them. The `importable-guard` job builds those packages and tidies a module that imports them, both without it; their tests use `pkg/accessoutbox/accessoutboxtest.MemStore`, and `RunContract` holds the SQLite store to the same behavior
- SQLite backend with automatic migration

**Agent (`pkg/agent/`)**
- `ContextManager`: Centralized lifecycle and graceful shutdown

**Installation identity (`pkg/identity/`)**
- `Store` holds the installation keys next to the database, under a lock that one process owns. `Binding` names the keys of a protected server: try them in order, and make a key active (`AcceptKey`) only after Alpacon admitted it. Save a key before you send it
- `primary/` implements `runner.PrimaryLink`: it proves the key for each backhaul connection, renews its grant, answers probes on the exact socket that received them, and waits on a claim. Retire a connection before opening the next one
- A server without a binding is unprotected. It sends no identity header, waits for no grant and starts as before

**Internal packages (`internal/`)**
- `agentlease/`: The grant of the current backhaul connection. Every request or socket that carries the server credentials takes its headers from `agentlease.Agent` and ends with that grant. Never hand the lease to a process that runs as another user, by argument, environment, stdin or file. Deadlines are `agentlease.Instant`, which also runs while the machine is suspended. Unprotected agents get an empty one
- `protocol/`: Command and message protocol definitions
- `fileinstall/`: The `alpamon install-file` subcommand, which replaces one file with the content of another after checking its SHA-256. `cmd/alpamon/main.go` runs it before any agent setup, so keep it free of configuration, logging and network
- `pkgsign/`: OpenPGP public keys and signatures built around a `crypto.Signer`, for package repository metadata and release checksums. It must not import the AWS SDK, because the tests of `pkg/updater` import it. `pkgsigntest/` holds the local RSA signer, which only tests may use
- `pool/`: Worker pool for concurrent task execution
- `safego/`: `Go` and `Recover` log a goroutine's panic and run a cleanup instead of ending the agent, and `Describe` names a panic value without printing data it may carry. A `pkg/runner` goroutine that runs agent code starts with `safego.Go`, or defers `safego.Recover` as its function's first defer; one that only waits on the standard library (`cmd.Wait`, `wg.Wait`, a channel `select`) needs neither. Elsewhere, long-lived workers (pool, reporters, metric checks and sends, plugin config updates) guard each unit of work with `safego.Recover`, so one failure costs that unit and not the worker

**Package signer (`tools/pkgsign/`)**
- Release tool, never part of the agent binary. `export-key`, `clearsign` and `detach-sign` sign through AWS KMS (`kmssigner/`); `bundle` joins the current and next public keys without KMS
- The KMS key comes from `PACKAGE_SIGNING_KEY_ID`, the role and region from the AWS SDK's own variables. Errors print the operation and the AWS error code only, because AWS messages carry ARNs and account IDs
- An exported key's bytes depend on the RSA key, `--created`, `--user-id` and `--hash`. Never change `--created` for a published key: it changes the fingerprint. Record the value next to the definition of the key
- There is no revocation certificate, and key files that hold one are refused. Publishing a key file without a key stops new clients from trusting it. Existing clients keep the keys they have, so withdraw it from each of them:
  - Updater: the keys are compiled in, so install an Alpamon release built with the new key bundle
  - apt: replace the file that `signed-by` names
  - dnf and yum: replace the `gpgkey` file and delete the repository's own keyring, `/var/cache/dnf/<repo>-*/pubring` (dnf 4), `/var/cache/libdnf5/<repo>-*/pubring` (dnf 5) or `/var/lib/yum/repos/<arch>/<release>/<repo>/gpgdir*` (yum 3). `clean metadata` keeps it
  - zypper, and any host where the key was added with `rpm --import`: replace the `gpgkey` file and remove the key from the rpm database with `rpm -e gpg-pubkey-<version>-<release>`
- Tests use a stub client and a local HTTP server; none calls AWS. The `gpgv`, `rpm` and yum 3 tests skip when the tool is missing, unless `PKGSIGN_REQUIRE_GPGV`, `PKGSIGN_REQUIRE_RPM` or `PKGSIGN_REQUIRE_YUM` is `1`. The `package-key-import` job runs the last two on the oldest supported rpm distros, which refuse keys that `gpgv` accepts

**WebSocket transport (`pkg/wsclient/`)**
- Leaf package for modules outside this repo: dial with the `Authorization: id="...", key="..."` header, jittered reconnect backoff, read timeout, reconnect
- May import only the standard library, gorilla/websocket, `pkg/tunnel` and `pkg/version`; the `leaf-guard` job in `.github/workflows/build-and-test.yml` enforces this
- Nothing in alpamon calls it yet; `pkg/runner` keeps its own client

**Configuration (`pkg/config/`)**
- INI-based configuration parsing
- `HOME` and, on Windows, `ProgramData` determine configuration file locations; settings come from the INI file

### Data flow

1. **Startup**: Agent initializes database, establishes WebSocket connection
2. **Metric collection**: Scheduled collectors gather system metrics → local database
3. **Command execution**: WebSocket receives commands → dispatcher routes to handler → results sent back
4. **Firewall management**: Backup/restore operations for iptables/nftables rules
5. **File transfers**: WebFTP worker over an outbound WebSocket connection

### Security architecture

- Root execution for system-level operations
- User privilege demotion for safer command execution
- Firewall state backup attempts before rule changes; automatic rollback attempts on reorder failure and explicit `firewall-rollback` for other operations
- Command argument validation in executor handlers
- JSON message parsing and envelope checks via protocol package
- PID file management and signal handling

## Key patterns

### Handler-based command execution
```go
// Handlers implement the common.Handler interface
type Handler interface {
    Name() string
    Commands() []string
    Execute(ctx context.Context, cmd string, args *CommandArgs) (int, string, error)
    Validate(cmd string, args *CommandArgs) error
}

// Handlers are registered in the factory and dispatched via registry
dispatcher := executor.NewCommandDispatcher(pool, ctxManager)
```

### Database operations
```go
// Ent client usage
client, err := db.Open(ctx, dbPath)
if err != nil {
    return err
}
cpu := client.CPU.Create().SetUsage(usage).SetTimestamp(time.Now()).SaveX(ctx)
```

### Metric collection
- Collectors implement the `Check` interface with an `Execute(ctx)` method
- Realtime: Direct system calls using gopsutil
- Batch: Database aggregation queries for hourly/daily summaries

### WebSocket communication
- JSON message protocol with command/response pattern
- Automatic reconnection with exponential backoff
- Context-based cancellation for graceful shutdown

## Important implementation notes

**Ent code generation**: Always run Ent code generation after schema changes. The generated code in `pkg/db/ent/` should not be manually edited.

**Testing constraints**: Tests run with `-p 1` (sequential execution) due to SQLite database file locking and system resource measurement conflicts. Work Session Stop/End regression fixtures wait for their process groups and TERM handlers to be ready before sending controls.

**Platform compatibility**: Codebase includes platform-specific implementations (darwin, linux, and windows) for PTY and PID file operations.

**Firewall restore**: Backups are written to a temporary file and restored with the executor's `RunAsUser` as `nft -f <file>` and `iptables-restore <file>`.

**Database migrations**: Migration system uses direct SQL execution via Go's `database/sql` package. Migration files in `pkg/db/migration/` are pure SQLite SQL. The `RunMigration()` function tracks applied migrations in the `atlas_schema_revisions` table and executes unapplied migrations in transactions. No external tools required.

**Process termination**: Terminate only through a handle, a job object or a process group you created; never by PID or image name. Open a PID only while something you hold pins it. Any change to a kill path gets a security review. Work Session control (`pkg/runner/work_session_process_unix.go`) signals only through `commandcancel.SignalPinnedSessionMembers`, `SignalPinnedSessionGroups` and `TerminatePinnedSession`, which carry each member's PID, start time and PGID through the signal check. On Linux each member is signalled through a pidfd, never by PGID. Without pidfd, Stop and Resume are unsupported, and End signals by PGID only a session leader's group while the leader is held unreaped (`commandcancel.HoldLeader`; every reap of a held leader goes through `ReapLeader`). `TerminateSession` and `HangupSession` follow the same rule through `SignalSessionGroups`. A job-control group gets a signal only through its members' pidfds. `TerminateSession` reports survivors after cancellation. `HangupSession` sends SIGHUP on ordinary terminal close and returns any signalling error. On Linux, recording and revalidation share cached boot metadata and [kernel start ticks](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html) to keep process timestamps stable in containers. The reader checks each stat record's PID against the requested PID. A Stop keeps the members of each suspended group; Resume continues only those groups. End rechecks identity before TERM and KILL. The observer follows verified membership every 50 ms while the leader runs and about once a second after it exits; refreshes of one session's pin are serialized. Only current observations may update the recorded membership. Retry the observation if a member used for verification changes during the read. Lookup failures and membership that cannot be verified retain tracking and leave the process action unconfirmed. Stop and End also report an unconfirmed result when a recorded process leaves its session or an observed child outside the session has a verified parent. Stop and End still act on verified members when a known departure or a failed read makes coverage incomplete, and report each live departed process as a survivor. Read failures while checking an attributed child, or a live process whose parent cannot be read, leave coverage unconfirmed. A partial scan retains earlier process identities until they can be checked again. A failed follow-up read retains an observed child when its recorded identity has not been ruled out. Confirmed exits and replaced identities are retired even during a partial scan. On macOS the process table lookup reports `EIO` for a process that has exited: `commandcancel.LookupError` reads it as an exit only when `getsid` confirms with `ESRCH`, so a live process that cannot be read stays unconfirmed. The result keeps the `EIO`, and registration does not record such a leader as missing, so End still checks its session for children. A process that is reparented before it can be observed remains outside this check. The executor kills each command's tree on every exit path (`pkg/executor/process_tree_*.go`), and `TestKillPrimitivesStayInTheirHomes` confines the Windows primitives that find or kill processes by PID; work that must outlive its command goes through `StartDetached`.

**Work Session synchronization**: Validate caller-supplied command environments before Work Session admission, opening executable files or starting processes. Only the internal lane is exempt; every other lane, including new lanes, is checked by default. Recheck the admitted revision and its current deadline before Start. Hold the admitted context's process-start guard from Start through ownership registration, releasing it before Wait; handler PID hooks still serve PAM lookup. State application and release/adoption acquire the action lock before the registry mutex. An End applies its state under the action lock, then ends processes after releasing it, so other sessions keep starting work; another End of the same session waits for it and replays its receipt. Control-state HTTP reads share a bounded context, run without the action lock and apply only to the captured state generation. Each caller can cancel its own wait. Connection changes fence tracked sessions synchronously. Terminal input carries an internal generation token checked at enqueue and consumption, so queued data cannot cross a fence. The final check and the PTY write share a per-session input fence that Pause and End take, outside the action lock, before reporting. Input is written in chunks of `terminalInputChunk`, each off the fence holder's goroutine, and the fence is given back after `terminalInputWriteTimeout` even when the terminal has no write deadline (Darwin PTY, Windows ConPTY), so a terminal that stops reading delays a Pause by at most that long. A write that has not returned may still reach the terminal, so a Pause or End that finds one reports `failed` with `input_in_flight` (End still ends the processes, and `survivors` takes precedence as the code); a terminal that never drains keeps every later Pause or End of its session failed until that write returns. A host whose End is `unsupported` (Windows) keeps reporting `unsupported`. Process control covers command execution and Websh shells; FTP workers, tunnel daemons and code-server services have separate lifetimes outside that scope.

**File transfers in parts**: A command with `multipart: true` may move a file in parts (`common.Multipart`); without it every request, limit and `stat/` body stays that of a single transfer. `pkg/executor/handlers/file/parts_api.go` holds all the server calls. An upload at or above the threshold holds one part in memory, asks for a new URL on every try, and aborts on any failure. A download resumes with `Range` and `If-Match`, and its reader returns `io.EOF` only after `parts_sha256` matched, so an error anywhere before that keeps the file from being installed or unpacked. `writeSizedFileAs` checks the free space first and replaces an existing file only after the content is complete, except when the requester cannot create a file beside it, which is then written in place. Once a replacement starts, cancellation no longer stops it, and a failure from then on carries `transferio.DamageWarning`. The blocks an existing file has count as free only where new content is known to go into them (`rewritesInPlace` and, on Windows, `replaceGrowth`); elsewhere a replacement needs room for the new content twice. On Windows the agent is SYSTEM, so a sized write creates, deletes and publishes through handles and never by name. The limit is the larger of one hour and the size at 5 MiB/s, plus one hour to unpack, and the runner's safety timeout leaves these commands to the handler. The 60-second idle limit stays on until the last part is stored; a storage request that stalls for 30 seconds is retried before that. Run a container test as root after changing any of this, because unit tests never drop privileges.

**Command results**: Post a command's final result (`/fin/`) with `scheduler.Rqueue.PostResult`, never `Post`. While the server does not answer, or answers 429 or 5xx, the result stays queued and is sent again with a backoff of up to 64 seconds. Its first `RetryLimit` retries keep the schedule of every other report: 1, 2, 4, 8 and 16 seconds, or the server's `Retry-After` (at most 5 minutes) on 429 and 503 when that is longer. After those, where any other report is dropped, a result follows `Retry-After` on every 5xx, and it keeps only the start and end of an output longer than 2 KiB if the queued results would otherwise hold more than `resultMaxBytes` of output. A new result may use `resultReserve` slots past `MaxQueueSize` and is dropped only when those are full too. Every other report is dropped after `RetryLimit` retries or when the queue is full. Results are held in memory, so a restart still loses the ones that are waiting.

**Timeout handling**: Commands that exceed their timeout return exit code 124 with an elapsed time message, matching the GNU `timeout` convention. Default shell command timeout is 30 minutes.
