// Package fileinstall replaces one file with the content of another. The
// arguments name the content by its SHA-256, so approving the command line
// approves the content.
package fileinstall

import (
	"errors"
	"fmt"
	"io"
	"os/user"
	"path"
	"regexp"
	"strconv"
	"strings"
)

const (
	// Subcommand is the alpamon subcommand that runs Main.
	Subcommand = "install-file"
	// ProgramPath is where the Linux packages install alpamon.
	ProgramPath = "/usr/bin/alpamon"
	// MaxSize bounds the content.
	MaxSize = 64 << 10

	usage = "--sha256 HEX --mode MODE --owner OWNER --group GROUP SOURCE TARGET"

	// maxPathLength stays below PATH_MAX, which counts the terminating NUL.
	maxPathLength = 4095
	// maxAccountID leaves out 4294967295, which means "no change" to chown.
	maxAccountID = 1<<32 - 2
)

// errSource is the only answer to a problem with SOURCE. The caller may not be
// allowed to see that file, so it does not say what is wrong.
var errSource = errors.New("SOURCE must be a regular file of at most 64 KB that root can read, on a path without symlinks, " +
	"with the SHA-256 in --sha256. Nothing was written")

var (
	errUsage = errors.New("the arguments must be " + usage + ", in this order")

	digestPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	modePattern    = regexp.MustCompile(`^0?[0-7]{3}$`)
	accountPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$`)
	numberPattern  = regexp.MustCompile(`^[0-9]+$`)
	// pathPattern has only characters that a shell leaves alone.
	pathPattern = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]+$`)
)

// Request is a parsed argument list.
type Request struct {
	SHA256 string
	Mode   uint32
	Owner  string
	Group  string
	Source string
	Target string
}

func parse(args []string) (*Request, error) {
	fields := strings.Fields(usage)
	if len(args) != len(fields) {
		return nil, errUsage
	}
	for i, field := range fields {
		if strings.HasPrefix(field, "--") && args[i] != field {
			return nil, errUsage
		}
	}
	r := &Request{SHA256: args[1], Owner: args[5], Group: args[7], Source: args[8], Target: args[9]}
	if !digestPattern.MatchString(r.SHA256) {
		return nil, errors.New("HEX is a SHA-256 digest in lower case")
	}
	if !modePattern.MatchString(args[3]) {
		return nil, errors.New("MODE is three octal digits with an optional leading 0")
	}
	mode, err := strconv.ParseUint(args[3], 8, 32)
	if err != nil {
		return nil, fmt.Errorf("MODE: %w", err)
	}
	r.Mode = uint32(mode)
	if !validAccount(r.Owner) || !validAccount(r.Group) {
		return nil, errors.New("OWNER and GROUP are plain names or numbers")
	}
	if err := errors.Join(checkPath("SOURCE", r.Source), checkPath("TARGET", r.Target)); err != nil {
		return nil, err
	}
	return r, nil
}

func validAccount(name string) bool {
	if numberPattern.MatchString(name) {
		id, err := strconv.ParseUint(name, 10, 64)
		return err == nil && id <= maxAccountID
	}
	return accountPattern.MatchString(name)
}

func checkPath(field, name string) error {
	if !pathPattern.MatchString(name) || path.Clean(name) != name || len(name) > maxPathLength {
		return fmt.Errorf("%s is an absolute path of letters, digits and . _ / @ + - without empty, . or .. parts", field)
	}
	for _, reserved := range []string{"/dev", "/proc", "/sys"} {
		if name == reserved || strings.HasPrefix(name, reserved+"/") {
			return fmt.Errorf("%s is not under %s", field, reserved)
		}
	}
	return nil
}

// ids looks up the owner and group. A number is taken as it is.
func (r *Request) ids() (uid, gid int, err error) {
	owner, group := r.Owner, r.Group
	if !numberPattern.MatchString(owner) {
		account, err := user.Lookup(owner)
		if err != nil {
			return 0, 0, fmt.Errorf("OWNER: %w", err)
		}
		owner = account.Uid
	}
	if !numberPattern.MatchString(group) {
		found, err := user.LookupGroup(group)
		if err != nil {
			return 0, 0, fmt.Errorf("GROUP: %w", err)
		}
		group = found.Gid
	}
	uid, uidErr := strconv.Atoi(owner)
	gid, gidErr := strconv.Atoi(group)
	return uid, gid, errors.Join(uidErr, gidErr)
}

// Main runs the subcommand with the arguments after its name and returns the
// exit code. It exits 0 only after the target was replaced.
func Main(args []string, output io.Writer) int {
	request, err := parse(args)
	if err == nil {
		err = system.install(request, output)
	}
	if err != nil {
		_, _ = fmt.Fprintf(output, "%v.\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(output, "Wrote %s, owner %s:%s, mode %03o.\n", request.Target, request.Owner, request.Group, request.Mode)
	return 0
}
