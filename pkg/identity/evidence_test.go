package identity

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/alpacax/alpamon/v2/internal/filemark"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testBoot, testNextBoot = "6b1f0c1e-3f0a-4b59-9a53-0f3a2f0e7c11", "d2a9a1c4-7d53-4a0e-8f0f-52b1c8f3e922"

// Without a firmware or cloud ID, a copied disk looks like its source.
func TestTheSameOSInstallationNeedsEvidence(t *testing.T) {
	addresses := func(boot string, global, local []string) Evidence {
		return Evidence{BootID: boot, Global: global, Local: local}
	}
	list := func(values ...string) []string { return values }
	for name, tc := range map[string]struct {
		a, b Evidence
		same bool
	}{
		"one boot, no address":                {addresses(testBoot, nil, nil), addresses(testBoot, nil, nil), true},
		"one boot, no address on one side":    {addresses(testBoot, list("g1"), nil), addresses(testBoot, nil, nil), true},
		"one boot, a common global address":   {addresses(testBoot, list("g1", "g2"), nil), addresses(testBoot, list("g2", "g3"), nil), true},
		"one boot, a common local address":    {addresses(testBoot, list("g1"), list("l1")), addresses(testBoot, nil, list("l1", "l2")), true},
		"one boot, other local addresses":     {addresses(testBoot, nil, list("l1")), addresses(testBoot, nil, list("l2")), false},
		"one boot, other global addresses":    {addresses(testBoot, list("g1"), nil), addresses(testBoot, list("g2"), list("l1")), false},
		"another boot, a common global one":   {addresses(testBoot, list("g1"), nil), addresses(testNextBoot, list("g1"), list("l1")), true},
		"another boot, one side has more":     {addresses(testBoot, list("g1"), nil), addresses(testNextBoot, list("g1", "g2"), nil), true},
		"another boot, each side has another": {addresses(testBoot, list("g1", "g2"), nil), addresses(testNextBoot, list("g1", "g3"), nil), false},
		"boot unreadable, each has another":   {addresses("", list("g1", "g2"), nil), addresses("", list("g1", "g3"), nil), false},
		"another boot, a common local one":    {addresses(testBoot, nil, list("l1")), addresses(testNextBoot, nil, list("l1")), false},
		"another boot, other addresses":       {addresses(testBoot, list("g1"), nil), addresses(testNextBoot, list("g2"), nil), false},
		"another boot, no address":            {addresses(testBoot, nil, nil), addresses(testNextBoot, nil, nil), false},
		"boot unreadable, a common global":    {addresses("", list("g1"), nil), addresses(testBoot, list("g1"), nil), true},
		"no boot on either side, local":       {addresses("", nil, list("l1")), addresses("", nil, list("l1")), false},
		"nothing readable":                    {Evidence{}, Evidence{}, false},
		"nothing saved":                       {Evidence{}, addresses(testBoot, list("g1"), list("l1")), false},
	} {
		t.Run(name, func(t *testing.T) {
			for _, pair := range [][2]Evidence{{tc.a, tc.b}, {tc.b, tc.a}} {
				a, b := Fingerprint{OSInstall: "x", Evidence: pair[0]}, Fingerprint{OSInstall: "x", Evidence: pair[1]}
				same, known := SameInstallation(a, b)
				assert.Equal(t, tc.same, same)
				assert.Equal(t, tc.same, known, "it can be unknown, and never another host")

				b.OSInstall = "y"
				same, known = SameInstallation(a, b)
				assert.False(t, same || known, "another OS installation")
				a.Firmware, b.Firmware, b.OSInstall = "f", "f", "x"
				same, known = SameInstallation(a, b)
				assert.True(t, same && known, "the firmware ID decides")
				b.Firmware = "g"
				same, known = SameInstallation(a, b)
				assert.True(t, !same && known, "the firmware ID decides")
				b.Firmware = ""
				same, known = SameInstallation(a, b)
				assert.False(t, same || known, "the firmware ID was not readable once")
			}
		})
	}
}

func TestAddressesAreSortedByWhoAdministersThem(t *testing.T) {
	var evidence Evidence
	for _, text := range []string{
		"dc:a6:32:01:02:03", "02:42:ac:11:00:02", "dc:a6:32:01:02:03", "52:54:00:01:02:03",
		"00:00:5e:00:01:0a", "01:00:5e:00:00:01", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "00:11:22:33:44:55:66:77",
	} {
		address, err := net.ParseMAC(text)
		require.NoError(t, err)
		evidence.add(address)
	}
	evidence.add(nil)
	assert.Equal(t, Evidence{Global: []string{"dc:a6:32:01:02:03"}, Local: []string{"02:42:ac:11:00:02", "52:54:00:01:02:03"}}, evidence)
}

func TestTheEvidenceOfARunningHostStays(t *testing.T) {
	first, err := CollectFingerprint(t.Context(), make([]byte, 32), true)
	require.NoError(t, err)
	second, err := CollectFingerprint(t.Context(), make([]byte, 32), true)
	require.NoError(t, err)
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/proc/sys/kernel/random/boot_id"); err == nil {
			assert.NotEmpty(t, first.Evidence.BootID)
		}
		assert.True(t, first.Evidence.sameHost(second.Evidence))
	}
}

// copyFiles copies a directory as a container image does: with its modes, into new files.
func copyFiles(t *testing.T, from string) string {
	t.Helper()
	to := filepath.Join(t.TempDir(), "copy")
	require.NoError(t, os.CopyFS(to, os.DirFS(from)))
	require.NoError(t, filepath.WalkDir(from, func(name string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(from, name)
		if err != nil {
			return err
		}
		return os.Chmod(filepath.Join(to, relative), info.Mode().Perm())
	}))
	return to
}

// Two containers on one machine can have the same identifiers, kernel and network. The
// files of a copy are new ones.
func TestACopyOfTheFilesIsAnotherInstallation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the copy would not keep the owner; the tests of the agent cover it")
	}
	digest := func(value string) string { return fingerprintDigest(nil, "test", []byte(value)) }
	bare := Fingerprint{Version: 1, Platform: "linux", OSInstall: digest("x"), Evidence: Evidence{BootID: testBoot, Global: []string{"g1"}}}
	machine, rebooted, elsewhere := bare, bare, bare
	machine.Firmware, elsewhere.Firmware = digest("a"), digest("b")
	rebooted.Evidence.BootID = testNextBoot
	for name, tc := range map[string]struct {
		registered, current Fingerprint
		others              bool // whether the copy is known to be on another machine
	}{
		"machine ID only":              {bare, bare, false},
		"machine ID only, next boot":   {bare, rebooted, false},
		"firmware ID":                  {machine, machine, false},
		"firmware ID, another machine": {machine, elsewhere, true},
	} {
		t.Run(name, func(t *testing.T) {
			store, path := emptyStore(t)
			attempt, err := store.NewRegistration(t.Context())
			require.NoError(t, err)
			registration := testRegistration
			registration.WorkspaceID, registration.Fingerprint = testWorkspace, tc.registered
			_, err = store.SealRegistration(t.Context(), attempt.ID, registration)
			require.NoError(t, err)
			check := func(store *Store, same, known bool) {
				t.Helper()
				hosts := map[string]Fingerprint{}
				if pending, found, err := store.PendingRegistration(t.Context(), testWorkspace); assert.NoError(t, err) && assert.True(t, found) {
					hosts["pending"] = pending.Fingerprint
				}
				if binding, err := store.Binding(t.Context(), testServer); err == nil {
					hosts["registered on"], hosts["recovery"] = *binding.RegisteredOn, binding.Recovery.Host
				}
				for name, host := range hosts {
					gotSame, gotKnown := SameInstallation(host, tc.current)
					assert.Equal(t, [2]bool{same, known}, [2]bool{gotSame, gotKnown}, name)
				}
			}
			copied := func() *Store {
				require.NoError(t, store.Close())
				other, err := OpenAt(t.Context(), filepath.Join(copyFiles(t, filepath.Dir(path)), filepath.Base(path)))
				require.NoError(t, err)
				t.Cleanup(func() { assert.NoError(t, other.Close()) })
				store, err = OpenAt(t.Context(), path)
				require.NoError(t, err)
				return other
			}
			check(store, !tc.others, true)
			check(copied(), false, tc.others)
			check(store, !tc.others, true)

			require.NoError(t, store.BindRegistration(t.Context(), attempt.ID, testWorkspace, testServer, true))
			require.NoError(t, store.NewRecoveryKey(t.Context(), testServer, tc.registered))
			check(store, !tc.others, true)
			check(copied(), false, tc.others)
			check(store, !tc.others, true)
			require.NoError(t, store.Close())
		})
	}
}

func marksAs(t *testing.T, mark string, err error) {
	t.Helper()
	previous := filemark.Read
	t.Cleanup(func() { filemark.Read = previous })
	filemark.Read = func(*os.File) (string, error) { return mark, err }
}

// An update between the registration and the first connection can add the time.
func TestAMarkThatGetsATimeStaysTheSame(t *testing.T) {
	store, _ := emptyStore(t)
	marksAs(t, "7", nil)
	attempt, err := store.NewRegistration(t.Context())
	require.NoError(t, err)
	registration := testRegistration
	registration.WorkspaceID = testWorkspace
	registration.Fingerprint.Firmware = fingerprintDigest(nil, "test", []byte("a"))
	_, err = store.SealRegistration(t.Context(), attempt.ID, registration)
	require.NoError(t, err)
	for mark, same := range map[string]bool{"7": true, "7 5.000000001": true, "8": false, "8 5.000000001": false} {
		marksAs(t, mark, nil)
		pending, found, err := store.PendingRegistration(t.Context(), testWorkspace)
		require.NoError(t, err)
		require.True(t, found)
		got, _ := SameInstallation(pending.Fingerprint, registration.Fingerprint)
		assert.Equal(t, same, got, mark)
	}
}

// Without a mark this host could not connect later, so it gets no key to register or
// recover with.
func TestNoKeyIsSavedWithoutAMark(t *testing.T) {
	store, path := boundStore(t)
	attempt, err := store.NewRegistration(t.Context())
	require.NoError(t, err)
	registration := testRegistration
	registration.WorkspaceID = testWorkspace
	readable := filemark.Read
	marksAs(t, "", os.ErrPermission)
	_, err = store.SealRegistration(t.Context(), attempt.ID, registration)
	require.ErrorIs(t, err, os.ErrPermission)
	files := func() int {
		entries, err := os.ReadDir(filepath.Join(filepath.Dir(path), materialDirName))
		require.NoError(t, err)
		return len(entries)
	}
	before := files()
	require.ErrorIs(t, store.NewRecoveryKey(t.Context(), testServer, registration.Fingerprint), os.ErrPermission)
	assert.Equal(t, before, files(), "the unused key stayed")
	binding, err := store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	assert.Nil(t, binding.Recovery)

	store = reopen(t, store, path)
	_, err = store.RegistrationBody(t.Context(), attempt.ID)
	require.Error(t, err, "the attempt could be sent")
	filemark.Read = readable
	attempt, err = store.NewRegistration(t.Context())
	require.NoError(t, err)
	_, err = store.SealRegistration(t.Context(), attempt.ID, registration)
	require.NoError(t, err, "a later run can register")
}

// The server does not know this evidence, so it stays out of every request.
func TestEvidenceIsSavedAndNeverSent(t *testing.T) {
	store, path := emptyStore(t)
	evidence := Evidence{BootID: testBoot, Global: []string{"dc:a6:32:01:02:03"}, Local: []string{"02:42:ac:11:00:02"}}
	host := Fingerprint{Version: 1, Platform: "linux", Evidence: evidence}
	plain := host
	plain.Evidence = Evidence{}
	attempt, err := store.NewRegistration(t.Context())
	require.NoError(t, err)
	registration := testRegistration
	registration.WorkspaceID, registration.Fingerprint = testWorkspace, host
	attempt, err = store.SealRegistration(t.Context(), attempt.ID, registration)
	require.NoError(t, err)

	body, err := store.RegistrationBody(t.Context(), attempt.ID)
	require.NoError(t, err)
	for _, value := range []string{testBoot, "dc:a6", "02:42", "vidence", "boot"} {
		assert.False(t, bytes.Contains(body, []byte(value)), value)
	}
	header, err := host.Header()
	require.NoError(t, err)
	want, err := plain.Header()
	require.NoError(t, err)
	assert.Equal(t, want, header)

	store = reopen(t, store, path)
	pending, found, err := store.PendingRegistration(t.Context(), testWorkspace)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, host, pending.Fingerprint)
	require.NoError(t, store.BindRegistration(t.Context(), attempt.ID, testWorkspace, testServer, true))
	require.NoError(t, store.NewRecoveryKey(t.Context(), testServer, host))
	store = reopen(t, store, path)
	binding, err := store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	assert.Equal(t, host, *binding.RegisteredOn)
	assert.Equal(t, host, binding.Recovery.Host)

	// What cannot be read counts as missing, and never as this installation.
	plain.Evidence.copied = true
	require.NoError(t, store.client.IdentityRecord.Update().SetHostEvidence("{").Exec(t.Context()))
	binding, err = store.Binding(t.Context(), testServer)
	require.NoError(t, err)
	assert.Equal(t, plain, *binding.RegisteredOn)
	assert.Equal(t, plain, binding.Recovery.Host)
}
