package file

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/alpacax/alpamon/v2/internal/agentlease"
	"github.com/alpacax/alpamon/v2/internal/retry"
	"github.com/alpacax/alpamon/v2/internal/transferio"
	"github.com/alpacax/alpamon/v2/pkg/config"
	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
	"github.com/alpacax/alpamon/v2/pkg/scheduler"
	"github.com/alpacax/alpamon/v2/pkg/utils"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

var fileHTTPClient = utils.NewHTTPClient

// FileHandler handles file transfer commands
type FileHandler struct {
	*common.BaseHandler
	apiSession common.APISession
	demote     func(string, string, utils.DemoteOptions) (*utils.DemoteResult, error)
}

// base64Reader wraps a base64 decoder and re-tags decode errors for clearer diagnostics.
type base64Reader struct {
	r io.Reader
}

func (b *base64Reader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil && err != io.EOF {
		return n, fmt.Errorf("failed to decode base64 content: %w", err)
	}
	return n, err
}

// limitedReadCloser wraps an io.ReadCloser and returns an error when the byte
// limit is exceeded, avoiding the nil-ResponseWriter panic of http.MaxBytesReader.
// r is wrapped with io.LimitReader(rc, limit+1) so the overshoot is at most 1 byte.
type limitedReadCloser struct {
	r     io.Reader
	rc    io.ReadCloser
	limit int64
	read  int64
}

// NewFileHandler creates a new file handler
func NewFileHandler(cmdExecutor common.CommandExecutor, apiSession common.APISession) *FileHandler {
	h := &FileHandler{
		BaseHandler: common.NewBaseHandler(
			common.FileTransfer,
			[]common.CommandType{
				common.Upload,
				common.Download,
				common.Rm,
			},
			cmdExecutor,
		),
		apiSession: apiSession,
		demote:     utils.Demote,
	}
	return h
}

// Execute runs the file transfer command. A result quotes neither the path
// nor the error it carries, so one escape here covers every return.
func (h *FileHandler) Execute(ctx context.Context, cmd string, args *common.CommandArgs) (int, string, error) {
	code, message, err := h.execute(ctx, cmd, args)
	return code, utils.EscapeControlBytes(message), err
}

func (h *FileHandler) execute(ctx context.Context, cmd string, args *common.CommandArgs) (int, string, error) {
	var cancel context.CancelFunc
	if args.MayUseParts(cmd) {
		ctx, cancel = withTransferLimit(ctx, commandLimit(cmd, args))
	} else {
		ctx, cancel = common.WithHandlerTimeout(ctx, common.FileTimeout)
	}
	defer cancel()

	if cmd == common.Upload.String() || cmd == common.Download.String() {
		watchdog, stop := newIdleWatchdog(ctx, fileIdleTimeout)
		defer stop()
		ctx = watchdog
	}

	var code int
	var message string
	var err error
	var report *partsReport

	switch cmd {
	case common.Upload.String():
		code, message, report = h.handleUpload(ctx, args)
		h.statFileTransfer(ctx, code, download, message, args, report)
	case common.Download.String():
		code, message, err = h.handleDownload(ctx, args)
	case common.Rm.String():
		code, message = h.handleRm(args)
	default:
		return 1, "", fmt.Errorf("unknown file command: %s", cmd)
	}

	return commandOutcome(ctx, code, message, err)
}

// commandOutcome replaces the result of a command that ran out of time.
func commandOutcome(ctx context.Context, code int, message string, err error) (int, string, error) {
	if err == nil && finished(ctx, code) {
		return code, message, nil
	}
	var limit time.Duration
	if cause := context.Cause(ctx); cause == errFileIdle {
		limit = fileIdleTimeout
	} else if ran, ok := errors.AsType[transferLimitError](cause); ok {
		limit = ran.elapsed
	} else if common.IsTimeout(ctx) {
		limit = common.FileTimeout
	} else {
		return code, message, err
	}
	code, banner, err := common.TimeoutError(limit)
	return code, timeoutMessage(banner, message), err
}

// Validate checks if the arguments are valid for the command
func (h *FileHandler) Validate(cmd string, args *common.CommandArgs) error {
	switch cmd {
	case common.Upload.String():
		if args.Username == "" {
			return fmt.Errorf("upload: username is required")
		}
		if len(args.Paths) == 0 {
			return fmt.Errorf("upload: at least one path is required")
		}
		return nil

	case common.Download.String():
		if args.Username == "" {
			return fmt.Errorf("download: username is required")
		}
		// Either Files array or single Path/Content should be provided
		if len(args.Files) == 0 && args.Path == "" && args.Content == "" {
			return fmt.Errorf("download: either Files array or Path/Content is required")
		}
		return nil

	case common.Rm.String():
		if args.Path == "" {
			return fmt.Errorf("rm: path is required")
		}
		return nil

	default:
		return fmt.Errorf("unknown file command: %s", cmd)
	}
}

// handleUpload handles the upload command
func (h *FileHandler) handleUpload(ctx context.Context, args *common.CommandArgs) (int, string, *partsReport) {
	log.Debug().
		Str("username", args.Username).
		Str("groupname", args.Groupname).
		Int("pathCount", len(args.Paths)).
		Msg("Uploading files")

	if len(args.Paths) == 0 {
		return 1, "No paths provided", nil
	}

	sysProcAttr, homeDirectory, err := h.demoteWithHomeDir(args.Username, args.Groupname, true, args.HomeDirectory)
	if err != nil {
		log.Error().Err(err).Msg("Failed to demote user.")
		return 1, err.Error(), nil
	}

	paths, bulk, recursive, err := h.parsePaths(ctx, homeDirectory, args.Paths, sysProcAttr)
	if err != nil {
		log.Error().Err(err).Msg("Failed to parse paths")
		return 1, err.Error(), nil
	}

	name, cleanupPath, skipped, err := h.makeArchive(ctx, paths, bulk, recursive, sysProcAttr, archiveSpaceCheck(args))
	if err != nil {
		log.Error().Err(err).Msg("Failed to create archive")
		return 1, err.Error(), nil
	}

	if cleanupPath != "" {
		defer func() { _ = os.Remove(cleanupPath) }()
	}

	// A temp archive is alpamon's own 0600 file and the requesting user's
	// permissions were already applied to every path that went into it, so
	// there is nothing left for a demoted read to decide. Going through the
	// demoted cat would only fail on the mode. A single file is still read as
	// the user, because that read is the permission check.
	readAttr := sysProcAttr
	if cleanupPath != "" {
		readAttr = nil
	}

	src, size, err := readFileAs(ctx, name, readAttr)
	if err != nil {
		log.Error().Err(err).Msg("Failed to read file for upload.")
		return 1, err.Error(), nil
	}

	if args.InParts && size >= partsThreshold(args) {
		report, err := h.uploadInParts(ctx, args, src, size, func() (int64, error) {
			return fileSizeAs(ctx, name, readAttr)
		})
		if err != nil {
			log.Error().Err(err).Msg("Failed to upload file in parts")
			return 1, err.Error(), nil
		}
		return 0, uploadSummary(len(paths), skipped), report
	}

	// fileUpload owns src.Close() so a non-zero exit from the demoted-cat
	// reader (cmdReadCloser) can be propagated through the upload pipeline.
	statusCode, err := h.fileUpload(ctx, args, src, size, filepath.Base(name), recursive)
	if err != nil {
		log.Error().Err(err).Msg("Failed to upload file")
		return 1, err.Error(), nil
	}

	if statusCode == http.StatusOK {
		return 0, uploadSummary(len(paths), skipped), nil
	}

	return 1, "You do not have permission to read on the directory. or directory does not exist", nil
}

// handleDownload handles the download command
func (h *FileHandler) handleDownload(ctx context.Context, args *common.CommandArgs) (int, string, error) {
	log.Debug().
		Str("username", args.Username).
		Str("groupname", args.Groupname).
		Str("path", args.Path).
		Msg("Downloading file")

	var code int
	var message string

	if len(args.Files) == 0 {
		// Download enforces supplementary-group membership so a requested
		// GID cannot widen filesystem access beyond what the user has.
		sysProcAttr, _, err := h.demoteWithHomeDir(args.Username, args.Groupname, true, args.HomeDirectory)
		if err != nil {
			log.Error().Err(err).Msg("Failed to demote user.")
			h.statFileTransfer(ctx, 1, upload, err.Error(), args, nil)
			return 1, err.Error(), nil
		}
		var report *partsReport
		code, message, report = h.fileDownload(ctx, args, sysProcAttr)
		h.statFileTransfer(ctx, code, upload, message, args, report)
	} else {
		// Each file entry may target a different user/group, so demote
		// per file to get the correct sysProcAttr and home directory
		// for that entry. Reusing the outer args.Username's demotion
		// would mix up ownership and containment roots on Unix.
		for _, file := range args.Files {
			if ctx.Err() != nil {
				return 1, "", ctx.Err()
			}
			cmdArgs := &common.CommandArgs{
				Username:       file.Username,
				Groupname:      file.Groupname,
				Type:           file.Type,
				Content:        file.Content,
				Path:           file.Path,
				AllowOverwrite: file.AllowOverwrite,
				AllowUnzip:     file.AllowUnzip,
				URL:            file.URL,
				HomeDirectory:  args.HomeDirectory,
				CommandID:      args.CommandID,
				Multipart:      file.Multipart,
			}
			sysProcAttr, _, err := h.demoteWithHomeDir(cmdArgs.Username, cmdArgs.Groupname, true, cmdArgs.HomeDirectory)
			if err != nil {
				log.Error().Err(err).Str("username", cmdArgs.Username).Msg("Failed to demote user.")
				code = 1
				message = err.Error()
				h.statFileTransfer(ctx, code, upload, message, cmdArgs, nil)
				continue
			}
			var report *partsReport
			code, message, report = h.fileDownload(ctx, cmdArgs, sysProcAttr)
			h.statFileTransfer(ctx, code, upload, message, cmdArgs, report)
		}
	}

	if code != 0 {
		return code, message, nil
	}

	return 0, "Successfully downloaded files.", nil
}

// fileDownload handles single file download
func (h *FileHandler) fileDownload(ctx context.Context, args *common.CommandArgs, sysProcAttr *syscall.SysProcAttr) (int, string, *partsReport) {
	if err := ctx.Err(); err != nil {
		return 1, err.Error(), nil
	}
	native, err := utils.TransferPath(args.Path, false)
	if err != nil {
		return 1, err.Error(), nil
	}
	var src io.ReadCloser
	var parts *partsDownload
	var size int64 // known only for a file stored in parts
	if args.InParts {
		if err := checkStoredParts(args); err != nil {
			return 1, err.Error(), nil
		}
		parts = h.newPartsDownload(ctx, args)
		src, size = parts, args.DeclaredSize
	} else if src, err = h.getFileData(ctx, args); err != nil {
		return 1, err.Error(), nil
	}
	defer func() { _ = src.Close() }()

	// Paths arrive in wire format from the web client.
	downloadPath, err := utils.SanitizePath(native)
	if err != nil {
		return 1, err.Error(), nil
	}
	args.Path = downloadPath

	if err := validateTransferDestination(args.Path, sysProcAttr); err != nil {
		return 1, err.Error(), nil
	}
	if !args.AllowOverwrite {
		exists, err := fileExistsAs(ctx, args.Path, sysProcAttr)
		if err != nil {
			return 1, err.Error(), nil
		}
		if exists {
			return 1, fmt.Sprintf("%s already exists.", args.Path), nil
		}
	}

	// Write file, preserving privilege demotion on Unix when available.
	if err := writeSizedFileAs(ctx, args.Path, src, sysProcAttr, args.AllowOverwrite, size); err != nil {
		if !args.AllowOverwrite && errors.Is(err, os.ErrExist) {
			return 1, fmt.Sprintf("%s already exists.", args.Path), nil
		}
		log.Error().Err(err).Msg("Failed to write file.")
		damaged := strings.Contains(err.Error(), transferio.DamageWarning)
		if !damaged && (os.IsPermission(err) || errors.Is(err, syscall.EACCES)) {
			return 1, "You do not have permission to write to the directory, or directory does not exist", nil
		}
		return 1, err.Error(), nil
	}

	if args.AllowUnzip {
		// The worker opens the source, extracts and removes it, all as the
		// requesting user. Deciding here whether the file is an archive would
		// mean opening it as the agent, and the directories above it are the
		// user's to swap, so that decision belongs to the worker too.
		if err := extractZipAs(ctx, args.Path, filepath.Dir(args.Path), sysProcAttr, args.AllowOverwrite); err != nil {
			log.Error().Err(err).Msg("Failed to unzip file.")
			return 1, err.Error(), nil
		}
	}

	var report *partsReport
	if parts != nil {
		report = parts.digest.report()
	}
	return 0, fmt.Sprintf("Successfully downloaded %s.", args.Path), report
}

// stagePrefix is the fixed, non-user-controlled directory-plus-name prefix of
// the alpacon-server exec staging path; only the trailing hex and ".sh" vary.
const stagePrefix = "/tmp/.alpacon-exec-"

// stagedExecScriptPattern matches the alpacon-server exec staging path,
// derived from stagePrefix so the two never drift. The "rm" that cleans up
// this script is an internal command, which bypasses command signing, so this
// pattern is the only barrier between it and an unsigned arbitrary-file-
// deletion primitive—do not loosen it.
var stagedExecScriptPattern = regexp.MustCompile(
	"^" + regexp.QuoteMeta(stagePrefix) + `[0-9a-f]+\.sh$`,
)

// isStagePath guards handleRm; split out so the pattern match (after
// path.Clean folds any traversal) has standalone test coverage. Uses
// path.Clean, not filepath.Clean: the staged path is always a POSIX path
// from the server, so cleaning must stay slash-based regardless of agent OS.
func isStagePath(p string) bool {
	return stagedExecScriptPattern.MatchString(path.Clean(p))
}

// removeStaged deletes filePath with `rm -f` semantics (already absent counts
// as success). Callers must verify filePath via isStagePath first.
func removeStaged(filePath string) (int, string) {
	if err := os.Remove(filePath); err != nil {
		if os.IsNotExist(err) {
			return 0, fmt.Sprintf("%s does not exist; nothing to remove.", filePath)
		}
		return 1, err.Error()
	}
	return 0, fmt.Sprintf("Successfully removed %s.", filePath)
}

// handleRm removes a staged exec wrapper script left behind when the command
// it wraps never ran (rejected or expired). See stagedExecScriptPattern.
func (h *FileHandler) handleRm(args *common.CommandArgs) (int, string) {
	// Caller contract: oversized-exec staging is POSIX-only and the server
	// rejects Windows/unknown targets up front, so it never dispatches rm to a
	// Windows agent. Enforce it here—the guard below is slash-based and would
	// otherwise accept a "/tmp/.alpacon-exec-<hex>.sh"-shaped path that
	// os.Remove could resolve against the current drive on Windows.
	if runtime.GOOS == "windows" {
		log.Warn().Str("path", args.Path).Msg("Rejected rm: staging cleanup unsupported on Windows")
		return 1, "rm: staging cleanup is not supported on this platform"
	}
	log.Debug().Str("path", args.Path).Msg("Removing staged exec script")
	cleaned := path.Clean(args.Path)
	// HasPrefix pins cleaned to the fixed staging prefix (the barrier the
	// path-injection scanner recognizes on the value that reaches os.Remove);
	// isStagePath then enforces the exact <hex>.sh format.
	if !strings.HasPrefix(cleaned, stagePrefix) || !isStagePath(cleaned) {
		log.Warn().Str("path", args.Path).Msg("Rejected rm outside exec staging namespace")
		return 1, fmt.Sprintf("rm: refusing to remove path outside staging namespace: %s", args.Path)
	}

	return removeStaged(cleaned)
}

// Keep a home-directory fallback for platforms without demotion so relative
// paths and tilde expansion still resolve against the account home.
func (h *FileHandler) demoteWithHomeDir(username, groupname string, validateGroup bool, fallbackHome string) (*syscall.SysProcAttr, string, error) {
	result, err := h.demote(username, groupname, utils.DemoteOptions{ValidateGroup: validateGroup})
	if err != nil {
		return nil, "", err
	}
	if result != nil {
		return result.SysProcAttr, result.User.HomeDir, nil
	}
	if username != "" {
		if u, err := user.Lookup(username); err == nil && u.HomeDir != "" {
			return nil, u.HomeDir, nil
		}
	}
	if fallbackHome != "" {
		home, err := utils.TransferPath(fallbackHome, false)
		return nil, home, err
	}
	return nil, "", nil
}

// parsePaths converts wire-format paths to native OS paths and
// sanitizes them. homeDirectory is used as the anchor for tilde
// expansion (`~/foo`) and as the base for joining relative paths;
// it is not a containment root. Windows spelling checks run before
// expansion. Unix permissions and Alpacon RBAC still govern access.
func (h *FileHandler) parsePaths(ctx context.Context, homeDirectory string, pathList []string, attr *syscall.SysProcAttr) ([]string, bool, bool, error) {
	paths := make([]string, len(pathList))
	for i, path := range pathList {
		// Paths from the web client arrive in wire format (POSIX-like
		// with a leading "/"). Convert to a native OS path before any
		// filepath.IsAbs / Join work, otherwise Windows drive-letter
		// paths like "/C:/Users/foo" get joined to homeDirectory and
		// produce "C:\C:\Users\foo".
		path, err := utils.TransferPath(path, true)
		if err != nil {
			return nil, false, false, err
		}

		if strings.HasPrefix(path, "~") {
			path = strings.Replace(path, "~", homeDirectory, 1)
		}

		if !filepath.IsAbs(path) {
			path = filepath.Join(homeDirectory, path)
		}

		sanitized, err := utils.SanitizePath(path)
		if err != nil {
			return nil, false, false, err
		}
		paths[i] = sanitized
	}

	isBulk := len(pathList) > 1
	isRecursive := false

	if !isBulk {
		dir, err := fileIsDirAs(ctx, paths[0], attr)
		if err != nil {
			return nil, false, false, err
		}
		isRecursive = dir
	}

	return paths, isBulk, isRecursive, nil
}

// skippedSummaryNamed caps how many skipped paths the upload summary spells out
// before the rest collapse into a count, so one unreadable directory cannot fill
// the console with a wall of paths.
const skippedSummaryNamed = 3

// uploadSummary reports the archive that was uploaded along with whatever it
// could not hold, so a partial archive never looks like a complete one.
func uploadSummary(count int, skipped utils.SkippedReport) string {
	if skipped.Total == 0 {
		return fmt.Sprintf("Successfully uploaded %d file(s).", count)
	}

	named := skipped.Entries
	if len(named) > skippedSummaryNamed {
		named = named[:skippedSummaryNamed]
	}
	reasons := make([]string, 0, len(named)+1)
	for _, entry := range named {
		reasons = append(reasons, fmt.Sprintf("%s: %v", entry.Path, entry.Reason))
	}
	if rest := skipped.Total - len(named); rest > 0 {
		reasons = append(reasons, fmt.Sprintf("and %d more", rest))
	}

	// count is what the user asked for, and a skipped path is still in it, so
	// naming a success count here would contradict the list that follows.
	return fmt.Sprintf("Uploaded the archive, skipping %d path(s): %s",
		skipped.Total, strings.Join(reasons, "; "))
}

// archiveNamePrefix marks the temp archives alpamon builds for a WebFTP
// folder download, so a leftover in os.TempDir() is identifiable.
const archiveNamePrefix = "alpamon-webftp-"

// makeArchive creates a zip archive from the specified paths.
// It returns the archive file path, a cleanup path (non-empty only for temp archives),
// the paths left out of the archive, and any error.
// cleanupPath is always derived from os.TempDir() and never from user input,
// ensuring os.Remove(cleanupPath) is safe from path-injection.
//
// sysProcAttr is the requesting user's demotion descriptor. createArchiveAs
// applies it, so the walk and every open below run as that user rather than
// as the agent's root.
//
// With checkSpaceFrom above zero, sources that add up to that many bytes or
// more must fit in the temp directory before the archive is started.
func (h *FileHandler) makeArchive(ctx context.Context, paths []string, bulk, recursive bool, sysProcAttr *syscall.SysProcAttr, checkSpaceFrom int64) (string, string, utils.SkippedReport, error) {
	path := paths[0]

	if !bulk && !recursive {
		return path, "", utils.SkippedReport{}, nil
	}

	// An agent killed between here and the deferred cleanup leaves this file
	// behind, and a bare UUID gives an operator nothing to go on. The prefix
	// names the owner and makes a future sweep of stale archives possible.
	archiveName := filepath.Join(os.TempDir(), archiveNamePrefix+uuid.New().String()+".zip")

	skipped, err := createArchiveAs(ctx, archiveName, paths, recursive || bulk, sysProcAttr, checkSpaceFrom)
	if err != nil {
		_ = os.Remove(archiveName)
		return "", "", utils.SkippedReport{}, err
	}

	return archiveName, archiveName, skipped, nil
}

// fileUpload uploads the file to the server. Owns src.Close():
//   - UseBlob path: closes src after the synchronous PUT.
//   - Multipart path: hands ownership to buildMultipartStream's producer goroutine
//     (it Close()s src and propagates non-nil errors via pw.CloseWithError).
//   - Pre-handoff failures: closes src directly so it never leaks.
func (h *FileHandler) fileUpload(ctx context.Context, args *common.CommandArgs, src io.ReadCloser, size int64, fileName string, recursive bool) (int, error) {
	if w, ok := ctx.Value(idleWatchdogKey{}).(*idleWatchdog); ok {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			// Body reads can finish before the transport reports writing the request.
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				if info.Err == nil {
					w.stop()
				}
			},
		})
	}
	progress := transferProgress(ctx)
	source := transferio.ReadCloser(ctx, src, progress)
	if args.UseBlob {
		// Strip Closer so http.Client.Do can't close src before us—we own
		// the close so the demoted-cat reader's non-zero exit (EACCES/ENOENT)
		// surfaces via Close(), and *os.File on Windows is not double-closed
		// (returns os.ErrClosed on the second Close, which would otherwise be
		// reported as a failed upload even though the PUT succeeded).
		_, code, err := utils.Put(ctx, args.Content, io.NopCloser(source), size)
		if cerr := src.Close(); err == nil && cerr != nil {
			return code, cerr
		}
		return code, err
	}

	if h.apiSession == nil {
		_ = src.Close()
		return 0, errors.New("API session not available")
	}

	body, contentType, contentLength, err := buildMultipartStream(source, fileName, recursive, size)
	if err != nil {
		_ = src.Close()
		return 0, err
	}
	defer func() { _ = body.Close() }()

	_, code, err := h.apiSession.MultipartRequest(ctx, args.Content, trackMultipartBody(ctx, body, progress), contentType, contentLength)
	return code, err
}

// getFileData returns a streaming reader for the file content. Caller owns Close.
func (h *FileHandler) getFileData(ctx context.Context, args *common.CommandArgs) (io.ReadCloser, error) {
	switch args.Type {
	case "url":
		return h.fetchFromURL(ctx, args.Content)
	case "text":
		return io.NopCloser(strings.NewReader(args.Content)), nil
	case "base64":
		return io.NopCloser(&base64Reader{r: base64.NewDecoder(base64.StdEncoding, strings.NewReader(args.Content))}), nil
	default:
		return nil, fmt.Errorf("unknown file type: %s", args.Type)
	}
}

// fetchFromURL returns the response body. Caller must Close to release the connection.
func (h *FileHandler) fetchFromURL(ctx context.Context, contentURL string) (io.ReadCloser, error) {
	resp, err := h.requestContent(ctx, contentURL, nil)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode/100 != 2 {
		_ = resp.Body.Close()
		return nil, errors.New("downloading content failed")
	}

	// Apply size cap only when configured (0 = unlimited).
	if limit := config.GlobalSettings.MaxDownloadBytes; limit > 0 {
		if resp.ContentLength > limit {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("download too large: %d bytes (max %d)", resp.ContentLength, limit)
		}
		// limitedReadCloser catches servers that lie in Content-Length or use chunked encoding.
		return &limitedReadCloser{r: io.LimitReader(resp.Body, limit+1), rc: resp.Body, limit: limit}, nil
	}

	return resp.Body, nil
}

// requestContent gets contentURL with the given extra headers and returns the
// response whatever its status. Caller must close its body.
// A path-only contentURL resolves to the configured server. The agent's key is
// attached only when the URL points at the configured server; any other host,
// such as object storage, is fetched without it.
func (h *FileHandler) requestContent(ctx context.Context, contentURL string, header http.Header) (*http.Response, error) {
	parsedServerURL, err := url.Parse(config.GlobalSettings.ServerURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse url: %w", err)
	}

	parsedRequestURL, err := utils.ResolveServerURL(contentURL, parsedServerURL, parsedServerURL.Scheme)
	if err != nil {
		return nil, retry.Permanent(fmt.Errorf("invalid file URL: %w", err))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedRequestURL.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	if utils.IsServerURL(parsedRequestURL, parsedServerURL) {
		waitCtx, cancel := context.WithTimeout(ctx, scheduler.DefaultRequestTimeout)
		grant, err := agentlease.Agent.Wait(waitCtx)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("failed to create request: %w", err)
		}
		req.Header = grant.Apply(req.Header)
		req.Header.Set("Authorization", fmt.Sprintf(`id="%s", key="%s"`,
			config.GlobalSettings.ID, config.GlobalSettings.Key))
	}
	maps.Copy(req.Header, header)

	// lgtm[go/request-forgery]: Intentional - Admin-specified URL for file content
	client := fileHTTPClient()
	client.CheckRedirect = utils.ServerOnlyAuthorization(parsedServerURL)
	resp, err := client.Do(req) // lgtm[go/request-forgery]
	if err != nil {
		// The path and query may carry a token or a signature; name only the host.
		if urlErr, ok := errors.AsType[*url.Error](err); ok {
			err = fmt.Errorf("%s %s: %w", urlErr.Op, parsedRequestURL.Host, urlErr.Err)
		}
		return nil, fmt.Errorf("failed to download content from URL: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		log.Error().Msgf("Failed to download content from %s: %d", parsedRequestURL.Host, resp.StatusCode)
	}
	return resp, nil
}

// statFileTransfer reports the file transfer status
func (h *FileHandler) statFileTransfer(ctx context.Context, code int, transferType transferType, message string, args *common.CommandArgs, report *partsReport) {
	if scheduler.Rqueue == nil {
		log.Warn().Msg("Request queue not initialized, skipping stat")
		return
	}

	if cause := context.Cause(ctx); finished(ctx, code) {
		// Keep what the transfer said.
	} else if cause == errFileIdle {
		code, message = common.TimeoutExitCode, timeoutMessage(cause.Error(), message)
	} else if limit, ok := errors.AsType[transferLimitError](cause); ok {
		message = timeoutMessage(limit.Error(), message)
	}
	statURL := fmt.Sprint(args.URL + "stat/")
	isSuccess := code == 0

	payload := &commandStat{
		Success: isSuccess,
		// Execute escapes on its way out, but this reads the raw result.
		Message: utils.EscapeControlBytes(message),
		Type:    transferType,
	}
	if isSuccess && report != nil {
		payload.addParts(args.CommandID, report)
	}
	scheduler.Rqueue.Post(statURL, payload, 10, time.Time{})
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		_ = l.rc.Close()
		return n, fmt.Errorf("download too large: exceeds max %d bytes", l.limit)
	}
	return n, err
}

func (l *limitedReadCloser) Close() error {
	return l.rc.Close()
}
