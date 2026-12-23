package fileinstall

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testDigest = strings.Repeat("0a", 32)

func validArguments() []string {
	return []string{"--sha256", testDigest, "--mode", "0640", "--owner", "root", "--group", "adm", "/home/me/config", "/etc/app/config"}
}

func TestParse(t *testing.T) {
	request, err := parse(validArguments())
	require.NoError(t, err)
	assert.Equal(t, &Request{SHA256: testDigest, Mode: 0o640, Owner: "root", Group: "adm", Source: "/home/me/config", Target: "/etc/app/config"}, request)
}

func TestParseAcceptsOneShapeOnly(t *testing.T) {
	const digest, mode, owner, group, source, target = 1, 3, 5, 7, 8, 9
	set := func(i int, value string) func([]string) []string {
		return func(argv []string) []string { argv[i] = value; return argv }
	}
	for name, change := range map[string]func([]string) []string{
		"nothing":                    func([]string) []string { return nil },
		"missing argument":           func(argv []string) []string { return argv[:len(argv)-1] },
		"extra argument":             func(argv []string) []string { return append(argv, "/etc/other") },
		"other order":                func(argv []string) []string { return append(argv[2:4:4], append(argv[:2:2], argv[4:]...)...) },
		"joined option":              set(2, "--mode=0640"),
		"upper-case digest":          set(digest, strings.ToUpper(testDigest)),
		"short digest":               set(digest, testDigest[1:]),
		"digest with prefix":         set(digest, "sha256:"+testDigest),
		"digest with newline":        set(digest, testDigest+"\n"),
		"setuid mode":                set(mode, "4755"),
		"symbolic mode":              set(mode, "u=rw"),
		"short mode":                 set(mode, "64"),
		"not octal":                  set(mode, "648"),
		"empty owner":                set(owner, ""),
		"owner and group":            set(owner, "root:root"),
		"owner like an option":       set(owner, "-1"),
		"owner with too many digits": set(owner, "99999999999"),
		"no-change owner":            set(owner, "4294967295"),
		"no-change group":            set(group, "4294967295"),
		"relative source":            set(source, "config"),
		"standard input":             set(source, "-"),
		"space in source":            set(source, "/home/me/a b"),
		"newline in source":          set(source, "/home/me/a\n"),
		"relative target":            set(target, "etc/app"),
		"root as target":             set(target, "/"),
		"unclean target":             set(target, "/etc/../etc/app"),
		"trailing slash":             set(target, "/etc/app/"),
		"space in target":            set(target, "/etc/a b"),
		"newline in target":          set(target, "/etc/a\n"),
		"backslash in target":        set(target, `/etc/a\b`),
		"non-ASCII target":           set(target, "/etc/\u00e9"),
		"unclean source":             set(source, "/home//me"),
		"proc source":                set(source, "/proc/kmsg"),
		"dollar in target":           set(target, "/etc/$x"),
		"star in source":             set(source, "/home/me/*"),
		"colon in target":            set(target, "/etc/a:b"),
		"device":                     set(target, "/dev/sda"),
		"proc":                       set(target, "/proc/sys/x"),
		"sys":                        set(target, "/sys"),
		"long target":                set(target, "/"+strings.Repeat("a", maxPathLength)),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(change(validArguments()))
			assert.Error(t, err)
		})
	}
}

func TestParseAcceptsNumbersAndSimilarPaths(t *testing.T) {
	argv := validArguments()
	argv[5], argv[7], argv[9] = "0", "4294967294", "/devices/app@1.a-b_c+d"
	_, err := parse(argv)
	assert.NoError(t, err)
}
