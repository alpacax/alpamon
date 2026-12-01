//go:build linux

package exposure

import (
	"context"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
)

// collectorOptions are the collector's inputs. Production uses
// defaultOptions; tests point root and procRoot at a fixture tree, replace
// the sshd runner, and map their own uid onto the owners a host would have.
type collectorOptions struct {
	root     string
	procRoot string
	hostname func() string
	runSSHD  func(ctx context.Context) sshdRun
	mapOwner func(path string, uid uint32) uint32
	budget   time.Duration
	now      func() time.Time
}

func defaultOptions() collectorOptions {
	identity := func(_ string, uid uint32) uint32 { return uid }
	return collectorOptions{
		root:     "/",
		procRoot: "/proc",
		hostname: func() string { h, _ := os.Hostname(); return h },
		runSSHD: func(ctx context.Context) sshdRun {
			return runSSHDT(ctx, "/", identity)
		},
		mapOwner: identity,
		budget:   categoryBudget,
	}
}

// collector reads the report. It is long-lived so that a worker abandoned
// on a hung mount is remembered across reads: while one is outstanding for a
// category, the next read records that category as a timeout instead of
// starting a second worker behind it.
type collector struct {
	opts            collectorOptions
	cache           *sourceCache
	started         time.Time
	busy            map[string]*atomic.Bool
	accountMu       sync.Mutex
	accountBusy     map[accountSlot]bool
	accountCount    int // abandoned workers only
	accountInFlight map[string]int
}

func newCollector(opts collectorOptions) *collector {
	if opts.now == nil {
		opts.now = time.Now
	}
	c := &collector{opts: opts, cache: newSourceCache(), started: opts.now(), busy: map[string]*atomic.Bool{}, accountBusy: map[accountSlot]bool{}, accountInFlight: map[string]int{}}
	for _, n := range categoryNames {
		c.busy[n] = &atomic.Bool{}
	}
	return c
}

// runBudget runs fn as the category's worker with the category budget. ok is
// false on a timeout, including when an earlier worker is still outstanding.
func runBudget[T any](ctx context.Context, c *collector, cat string, fn func(context.Context) T) (T, bool) {
	var zero T
	slot := c.busy[cat]
	if !slot.CompareAndSwap(false, true) {
		return zero, false
	}
	ctx, cancel := context.WithTimeout(ctx, c.opts.budget)
	defer cancel()
	done := make(chan T, 1)
	releaseFS := retainCollectionFS(ctx)
	go func() {
		var result T
		defer func() {
			if recover() != nil {
				logParserPanic(cat)
				result = categoryFailure[T](reasonParseError)
			}
			releaseFS()
			slot.Store(false)
			done <- result
		}()
		result = fn(ctx)
	}()
	select {
	case v := <-done:
		return v, true
	case <-ctx.Done():
		log.Debug().Str("category", cat).Msg("Exposure category read timed out.")
		return zero, false
	}
}

// accountsData is what the accounts category read.
type accountsData struct {
	entries         []passwdEntry
	groups          []groupEntry
	shells          map[string]bool
	nss             map[string][]string
	systemdAccounts bool
	systemdGroups   bool
	reasons         reasonSet
	usable          bool
	pwInPassw       bool
}

type shadowData struct {
	usable  bool
	infos   map[string]shadowInfo
	reasons reasonSet
}

type sshdData struct {
	installed  bool
	t          *sshdT // usable probe output or complete config-derived settings
	cfg        sshdConfig
	daemon     daemon
	reasons    reasonSet
	usable     bool
	configRead bool
}

// collect pins one root for the read. Abandoned workers retain that root
// until they exit, so no later collection can close or reuse their descriptor.
func (c *collector) collect(ctx context.Context) *exposureReport {
	epoch := int64(c.opts.now().Sub(c.started) / fullReadInterval)
	collection := c.cache.beginCollection()
	defer c.cache.finishCollection(collection, epoch)
	fs, _ := newFSReader(c.opts.root, c.opts.mapOwner)
	if fs != nil {
		fs.cache = c.cache
		fs.epoch = epoch
		fs.collection = collection
		fs.now = c.opts.now
	}
	shared := &collectionFS{reader: fs}
	shared.refs.Store(1)
	ctx = context.WithValue(ctx, collectionFSKey{}, shared)
	defer shared.release()
	host := c.opts.hostname()
	var b assembly
	var wg, phaseOne sync.WaitGroup
	start := func(cat string, fn func()) {
		wg.Add(1)
		dependency := cat == catAccounts || cat == catSSHD
		if dependency {
			phaseOne.Add(1)
		}
		go func() {
			defer wg.Done()
			if dependency {
				defer phaseOne.Done()
			}
			defer func() {
				if recover() != nil {
					logExposurePanic(cat, "Exposure category starter panicked.")
				}
			}()
			readHook("starter:" + cat)
			fn()
		}()
	}
	start(catAccounts, func() {
		b.acc, b.accOK = runBudget(ctx, c, catAccounts, func(context.Context) accountsData {
			return withFS(ctx, c, accountsData{reasons: unreadable()}, func(_ *fsReader, sys systemFiles) accountsData { return readAccounts(sys) })
		})
	})
	start(catPasswords, func() {
		b.sh, b.shOK = runBudget(ctx, c, catPasswords, func(context.Context) shadowData {
			return withFS(ctx, c, shadowData{reasons: unreadable()}, func(_ *fsReader, sys systemFiles) shadowData { return readShadow(sys) })
		})
	})
	start(catSSHD, func() {
		b.sshd, b.sshdOK = runBudget(ctx, c, catSSHD, func(ctx context.Context) sshdData {
			return withFS(ctx, c, sshdData{reasons: unreadable(), daemon: daemon{Correspondence: "unresolved"}}, func(fs *fsReader, sys systemFiles) sshdData { return c.readSSHD(ctx, fs, sys) })
		})
	})
	start(catSudo, func() {
		b.sudo, b.sudoOK = runBudget(ctx, c, catSudo, func(context.Context) sudoPolicy {
			return withFS(ctx, c, sudoPolicy{global: unreadable()}, func(_ *fsReader, sys systemFiles) sudoPolicy { return readCachedSudo(sys, host) })
		})
	})
	phaseOne.Wait()

	if b.accOK && b.acc.usable {
		accounts := b.acc.entries
		var t *sshdT
		var cfg sshdConfig
		if b.sshdOK {
			t, cfg = b.sshd.t, b.sshd.cfg
		}
		start(catKeys, func() {
			b.keys, b.keysOK = runBudget(ctx, c, catKeys, func(ctx context.Context) keysData {
				return c.readKeysBudget(ctx, accounts, t, cfg)
			})
		})
		start(catCertificates, func() {
			b.certs, b.certsOK = runBudget(ctx, c, catCertificates, func(ctx context.Context) certsData {
				return c.readCertsBudget(ctx, accounts, t, cfg)
			})
		})
		start(catTrust, func() {
			b.trust, b.trustOK = runBudget(ctx, c, catTrust, func(ctx context.Context) trustData {
				return c.readTrustBudget(ctx, accounts, t, cfg)
			})
		})
		start(catPTY, func() {
			b.pty, b.ptyOK = runBudget(ctx, c, catPTY, func(context.Context) ptyData {
				return withFS(ctx, c, ptyData{reasons: unreadable()}, func(fs *fsReader, _ systemFiles) ptyData { return readPTY(fs, accounts) })
			})
		})
	}
	wg.Wait()
	r := b.report()
	if b.sshd.t != nil && b.sshd.reasons.has(reasonSSHDPrivsepMissing) {
		// Without usable settings these three readers return file_unreadable
		// before inspecting any sources. Keep the other workers' observations.
		b.sshd.t = nil
		b.keys = keysData{reasons: unreadable()}
		b.certs = certsData{reasons: unreadable()}
		b.trust = trustData{reasons: unreadable()}
		r.unavailableSSHD = b.report
	}
	return r
}

func unreadable() reasonSet { return reasonSet{reasonFileUnreadable: {}} }

// withFS uses the collection root, or a private root for standalone readers.
func withFS[T any](ctx context.Context, c *collector, fail T, fn func(*fsReader, systemFiles) T) T {
	if shared, ok := ctx.Value(collectionFSKey{}).(*collectionFS); ok {
		if shared.reader == nil {
			return fail
		}
		return fn(shared.reader, systemFiles{f: shared.reader})
	}
	fs, err := newFSReader(c.opts.root, c.opts.mapOwner)
	if err != nil {
		return fail
	}
	defer fs.close()
	fs.cache = c.cache
	fs.now = c.opts.now
	fs.epoch = int64(c.opts.now().Sub(c.started) / fullReadInterval)
	return fn(fs, systemFiles{f: fs})
}

func readAccountsUncached(sys systemFiles) accountsData {
	d := accountsData{reasons: reasonSet{}}
	pw := sys.load(context.Background(), "/etc/passwd")
	if !pw.usable() {
		d.reasons.merge(pw.reasons)
		if pw.status == statusAbsent {
			d.reasons.add(reasonFileUnreadable)
		}
		return d
	}
	d.usable = true
	res := parsePasswd(pw.data)
	// A password field other than "x" holds a hash; drop the bytes.
	clear(pw.data)
	d.entries = res.entries
	if res.unparsed > 0 {
		d.reasons.add(reasonParseError)
	}
	if res.overLimit {
		d.reasons.add(reasonLimitExceeded)
	}
	for _, e := range res.entries {
		d.pwInPassw = d.pwInPassw || e.passwordInPasswd
	}
	if gr := sys.load(context.Background(), "/etc/group"); gr.usable() {
		g := parseGroup(gr.data)
		d.groups = g.groups
		if g.unparsed > 0 {
			d.reasons.add(reasonParseError)
		}
	} else if gr.status != statusAbsent {
		d.reasons.merge(gr.reasons)
	}
	if sh := sys.load(context.Background(), "/etc/shells"); sh.usable() {
		d.shells = parseShells(sh.data)
	} else {
		d.shells = map[string]bool{}
		if sh.status != statusAbsent {
			d.reasons.merge(sh.reasons)
		}
	}
	if ns := sys.load(context.Background(), "/etc/nsswitch.conf"); ns.usable() {
		var unparsed int
		d.nss, unparsed = parseNSSwitch(ns.data)
		if unparsed > 0 {
			d.reasons.add(reasonParseError)
		}
	} else if ns.status != statusAbsent {
		d.reasons.merge(ns.reasons)
	}
	if slices.Contains(d.nss["passwd"], "systemd") || slices.Contains(d.nss["group"], "systemd") {
		for _, path := range []string{"/var/lib/systemd/home", "/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb"} {
			names, l := sys.f.list(path, ownerRule{system: true}, true)
			if l.status == statusAbsent {
				continue
			}
			if !l.complete() {
				d.reasons.merge(l.reasons)
				d.reasons.add(reasonFileUnreadable)
				d.systemdAccounts, d.systemdGroups = true, true
				continue
			}
			for _, name := range names {
				if path == "/var/lib/systemd/home" {
					if strings.HasSuffix(name, ".identity") {
						d.systemdAccounts, d.systemdGroups = true, true
					}
				} else {
					d.systemdAccounts = d.systemdAccounts || strings.HasSuffix(name, ".user")
					d.systemdGroups = d.systemdGroups || strings.HasSuffix(name, ".group")
				}
			}
		}
	}
	return d
}

func readShadowUncached(sys systemFiles) shadowData {
	d := shadowData{reasons: reasonSet{}}
	l := sys.load(context.Background(), "/etc/shadow")
	if !l.usable() {
		d.reasons.merge(l.reasons)
		if l.status == statusAbsent {
			d.reasons.add(reasonFileUnreadable)
		}
		return d
	}
	d.usable = true
	var unparsed int
	d.infos, unparsed = parseShadow(l.data)
	clear(l.data)
	if unparsed > 0 {
		d.reasons.add(reasonParseError)
	}
	for _, info := range d.infos {
		if info.parseErr {
			d.reasons.add(reasonParseError)
			break
		}
	}
	return d
}

func (c *collector) readSSHD(ctx context.Context, fs *fsReader, sys systemFiles) sshdData {
	d := sshdData{reasons: reasonSet{}, daemon: daemon{Correspondence: "unresolved"}}
	run := c.opts.runSSHD(ctx)
	d.installed = !run.notInstalled
	switch {
	case run.notInstalled:
		d.reasons.add(reasonSSHDNotInstalled)
	case run.reason != "":
		d.reasons.add(run.reason)
	case !run.ok:
		d.reasons.add(reasonSSHDUnavailable)
	default:
		t := parseSSHDT(run.out)
		clear(run.out)
		d.t = &t
		d.usable = true
		if t.parseErr {
			d.reasons.add(reasonParseError)
		}
	}
	if run.notInstalled {
		return d
	}
	cfg, configUnchanged := readCachedSSHDConfig(ctx, sys)
	d.cfg = cfg
	if d.cfg.unreportableMatch {
		d.t = nil
	}
	if run.reason == reasonSSHDPrivsepMissing && d.cfg.canDerive() && modernSSHD(ctx, sys) &&
		safeSSHDService(ctx, sys, run.binary, c.opts.procRoot) && configUnchanged() {
		if values := d.cfg.effective(); values != nil {
			d.t = &sshdT{effective: values, keysCommand: d.cfg.providers.keysCommand, principalsCommand: d.cfg.providers.principalsCommand}
		}
	}
	d.reasons.merge(d.cfg.reasons)
	d.configRead = d.cfg.readAll
	if d.cfg.readAll {
		d.usable = true
	}
	for _, mb := range d.cfg.blocks {
		if mb.unsupported {
			d.reasons.add(reasonSSHDMatchUnsupported)
		}
		if mb.parseErr {
			d.reasons.add(reasonParseError)
		}
		if len(mb.block.Sets) > 0 {
			d.reasons.add(reasonSSHDMatchConditional)
		}
	}
	d.daemon = c.correspondence(fs, d.cfg)
	if d.daemon.Correspondence != "established" {
		d.reasons.add(reasonSSHDConfigUnresolved)
	}
	return d
}

var socketUnits = []string{
	"/etc/systemd/system/sockets.target.wants/ssh.socket",
	"/etc/systemd/system/sockets.target.wants/sshd.socket",
}

func (c *collector) correspondence(fs *fsReader, cfg sshdConfig) daemon {
	d := daemon{Correspondence: "unresolved"}
	masters, ok := findSSHDMasters(c.opts.procRoot)
	if !ok {
		return d
	}
	switch len(masters) {
	case 0:
		socket := false
		for _, u := range socketUnits {
			if present, _ := fs.exists(u); present {
				socket = true
			}
		}
		if socket && cfg.readAll && !cfg.configIncomplete {
			// Socket activation reads the configuration per connection.
			d.Correspondence = "established"
		}
	case 1:
		m := masters[0]
		matches := m.args.configPath == "" || m.args.configPath == sshdConfigPath
		d.ConfigPathMatches = &matches
		if !matches || m.args.hasOverride || !cfg.readAll || cfg.configIncomplete {
			return d
		}
		for _, f := range cfg.files {
			if !f.mtime.IsZero() && !f.mtime.Before(m.start) {
				return d
			}
		}
		d.Correspondence = "established"
	}
	return d
}

// sshdValue returns an effective value, or "" when sshd -T was not usable or
// did not print it.
func sshdValue(t *sshdT, kw string) string {
	if t == nil || t.effective[kw] == nil {
		return ""
	}
	return *t.effective[kw]
}

// enabledAnywhere reports whether kw is set to want in effective or in any
// Match block.
func enabledAnywhere(t *sshdT, cfg sshdConfig, kw, want string) bool {
	if sshdValue(t, kw) == want {
		return true
	}
	for _, mb := range cfg.blocks {
		if mb.block.Sets[kw] == want {
			return true
		}
	}
	return false
}

func setInAnyBlock(cfg sshdConfig, kw string) bool {
	for _, mb := range cfg.blocks {
		if _, ok := mb.block.Sets[kw]; ok {
			return true
		}
	}
	return false
}

// expandPath expands %h, %u and %% in an sshd file setting for one account.
// A relative result is taken from the home directory. ok is false for any
// other token or a result outside the path grammar.
func expandPath(tmpl, home, user string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] != '%' {
			b.WriteByte(tmpl[i])
			continue
		}
		if i+1 >= len(tmpl) {
			return "", false
		}
		i++
		switch tmpl[i] {
		case 'h':
			if home == "" {
				return "", false
			}
			b.WriteString(home)
		case 'u':
			b.WriteString(user)
		case '%':
			b.WriteByte('%')
		default:
			return "", false
		}
	}
	p := b.String()
	if !strings.HasPrefix(p, "/") {
		if home == "" {
			return "", false
		}
		p = home + "/" + p
	}
	p = collapseSlashes(p)
	return p, validPath(p)
}

func underHome(p, home string) bool {
	return home != "" && (home == "/" || strings.HasPrefix(p, home+"/"))
}

type accountKeys struct {
	home  home
	files []keyFile
}

type keysData struct {
	failure string
	byUser  map[string]accountKeys
	reasons reasonSet
	usable  bool
}

func strictOK(ps pathStat, uid uint32) bool {
	return (ps.uid == 0 || ps.uid == uid) && ps.mode&0o022 == 0
}

// strictChain applies sshd's StrictModes rule to a file and its parent
// directories. The walk records resolved paths, so a match against the
// canonical home ends the check there. Without a match it reaches "/".
func strictChain(file pathStat, dirs []pathStat, canonicalHome string, uid uint32) bool {
	if !strictOK(file, uid) {
		return false
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if !strictOK(dirs[i], uid) {
			return false
		}
		if dirs[i].path == canonicalHome {
			break
		}
	}
	return true
}

func readKeys(fs *fsReader, accounts []passwdEntry, t *sshdT, cfg sshdConfig) keysData {
	d := keysData{byUser: map[string]accountKeys{}, reasons: reasonSet{}}
	if t == nil {
		d.reasons.add(reasonFileUnreadable)
		return d
	}
	d.usable = true
	if v := sshdValue(t, "revokedkeys"); (v != "" && v != "none") || setInAnyBlock(cfg, "revokedkeys") {
		d.reasons.add(reasonRevocationUnresolved)
	}
	if setInAnyBlock(cfg, "authorizedkeysfile") {
		d.reasons.add(reasonPathTokenUnresolved)
	}
	tmpls := strings.Fields(sshdValue(t, "authorizedkeysfile"))
	if len(tmpls) == 1 && tmpls[0] == "none" {
		tmpls = nil
	}
	if sshdValue(t, "authorizedkeysfile") == "" {
		d.reasons.add(reasonFileUnreadable)
	}
	for _, acct := range accounts {
		homePath := homeDirectory(acct.home)
		ak := accountKeys{home: home{Status: statusUnresolved}, files: []keyFile{}}
		rule := ownerRule{uid: acct.uid}
		strict, strictKnown, noHome, anyRead := true, true, false, false
		var dirs []pathStat
		var canonicalHome string
		hl := loaded{status: statusUnresolved}
		if homePath != "" {
			dirs, hl = fs.statDir(homePath, rule)
		}
		ak.home.Status = hl.status
		switch hl.status {
		case statusRead:
			homeDir := dirs[len(dirs)-1]
			canonicalHome = homeDir.path
			strict = strict && strictOK(homeDir, acct.uid)
			sshDirs, sl := fs.statDir(strings.TrimSuffix(homePath, "/")+"/.ssh", rule)
			switch sl.status {
			case statusRead:
				strict = strict && strictOK(sshDirs[len(sshDirs)-1], acct.uid)
			case statusAbsent:
			default:
				strictKnown = false
			}
		case statusAbsent:
			// No home: nothing under it can be read, and every key file in
			// it is verified absent. There is no component to judge.
			noHome = true
		default:
			d.reasons.add(reasonHomeUnreadable)
			strictKnown = false
		}
		budget := maxKeysPerAccount
		seen := map[string]bool{}
		for _, tmpl := range tmpls {
			p, ok := expandPath(tmpl, acct.home, acct.name)
			if !ok {
				if homePath == "" {
					continue
				}
				if !validValue(tmpl) || seen[tmpl] {
					continue
				}
				seen[tmpl] = true
				ak.files = append(ak.files, keyFile{envelope: envelope{Path: tmpl, Status: statusUnresolved, Reasons: []string{reasonPathTokenUnresolved}}})
				d.reasons.add(reasonPathTokenUnresolved)
				strictKnown = false
				continue
			}
			if seen[p] {
				continue
			}
			seen[p] = true
			kf, file, fdirs := readKeyFile(fs, p, rule, &budget)
			if underHome(p, homePath) && hl.status != statusRead && hl.status != statusAbsent {
				kf.Reasons = appendReason(kf.Reasons, reasonHomeUnreadable)
			}
			d.reasons.add(kf.Reasons...)
			switch {
			case kf.Status == statusAbsent:
			case file != nil:
				fileStrict := strictChain(*file, fdirs, canonicalHome, acct.uid)
				if canonicalHome != "" || noHome {
					kf.StrictModesOK = ptr(fileStrict)
				}
				strict = strict && fileStrict
				anyRead = true
			default:
				strictKnown = false
			}
			ak.files = append(ak.files, kf)
		}
		slices.SortFunc(ak.files, func(a, b keyFile) int { return strings.Compare(a.Path, b.Path) })
		switch {
		case noHome && strictKnown && !anyRead:
		case strictKnown:
			ak.home.StrictModesOK = ptr(strict)
		default:
			d.reasons.add(reasonStrictModesUnresolved)
		}
		d.byUser[acct.name] = ak
	}
	return d
}

// readKeyFileUncached returns metadata only for a verified read.
func readKeyFileUncached(fs *fsReader, p string, rule ownerRule, budget *int) (keyFile, *pathStat, []pathStat) {
	l, dirs := fs.read(p, rule)
	kf := keyFile{envelope: l.envelope(p), Keys: []key{}}
	if !l.usable() {
		return kf, nil, dirs
	}
	file := &pathStat{path: p, uid: l.uid, mode: l.mode}
	kf.OwnerUID = ptr(l.uid)
	kf.Mode = ptr(formatMode(l.mode))
	res := parseAuthorizedKeys(l.data, budget)
	clear(l.data)
	kf.Keys = res.keys
	kf.UnparsedLines = res.unparsed + res.tooLong
	rs := reasonSet{}
	if res.unparsed > 0 {
		rs.add(reasonParseError)
	}
	if res.tooLong > 0 || res.overLimit {
		rs.add(reasonLimitExceeded)
	}
	if len(rs) > 0 {
		kf.Complete = false
		for r := range rs {
			kf.Reasons = appendReason(kf.Reasons, r)
		}
	}
	if kf.Keys == nil {
		kf.Keys = []key{}
	}
	return kf, file, dirs
}

func formatMode(mode uint32) string {
	const digits = "01234567"
	m := mode & 0o7777
	return string([]byte{digits[m>>9&7], digits[m>>6&7], digits[m>>3&7], digits[m&7]})
}

type certsData struct {
	failure    string
	userCA     *userCA
	principals map[string][]principalsFile
	reasons    reasonSet
	usable     bool
}

func readCerts(fs *fsReader, sys systemFiles, accounts []passwdEntry, t *sshdT, cfg sshdConfig, accountOnly bool) certsData {
	d := certsData{principals: map[string][]principalsFile{}, reasons: reasonSet{}}
	if t == nil {
		d.reasons.add(reasonFileUnreadable)
		return d
	}
	d.usable = true
	if v := sshdValue(t, "revokedkeys"); (v != "" && v != "none") || setInAnyBlock(cfg, "revokedkeys") {
		d.reasons.add(reasonRevocationUnresolved)
	}
	if setInAnyBlock(cfg, "trustedusercakeys") || setInAnyBlock(cfg, "authorizedprincipalsfile") {
		d.reasons.add(reasonPathTokenUnresolved)
	}
	if !accountOnly {
		switch ca := sshdValue(t, "trustedusercakeys"); {
		case ca == "":
			d.reasons.add(reasonFileUnreadable)
		case ca == "none":
		case strings.Contains(ca, "%") || !validPath(ca):
			d.userCA = &userCA{envelope: envelope{Path: ca, Status: statusUnresolved, Reasons: []string{reasonPathTokenUnresolved}}, CAs: []caKey{}}
			d.reasons.add(reasonPathTokenUnresolved)
		default:
			u := readCAFile(fs, ca)
			d.reasons.add(u.Reasons...)
			d.userCA = u
		}
	}
	tmpl := sshdValue(t, "authorizedprincipalsfile")
	if tmpl == "" {
		d.reasons.add(reasonFileUnreadable)
	}
	if tmpl == "" || tmpl == "none" {
		return d
	}
	for _, acct := range accounts {
		files := []principalsFile{}
		p, ok := expandPath(tmpl, acct.home, acct.name)
		if acct.home == "" {
			d.reasons.add(reasonHomeUnreadable)
			if !ok {
				d.principals[acct.name] = files
				continue
			}
		}
		switch {
		case !ok:
			files = append(files, principalsFile{envelope: envelope{Path: tmpl, Status: statusUnresolved, Reasons: []string{reasonPathTokenUnresolved}}, Entries: []principalEntry{}})
			d.reasons.add(reasonPathTokenUnresolved)
		default:
			pf := readPrincipalsSource(fs, p, ownerRule{uid: acct.uid})
			d.reasons.add(pf.Reasons...)
			files = append(files, pf)
		}
		d.principals[acct.name] = files
	}
	return d
}

type trustData struct {
	failure string
	files   map[string][]trustFile
	system  []systemTrustFile
	reasons reasonSet
	usable  bool
}

func readTrust(fs *fsReader, sys systemFiles, accounts []passwdEntry, t *sshdT, cfg sshdConfig, accountOnly bool) trustData {
	d := trustData{files: map[string][]trustFile{}, system: []systemTrustFile{}, reasons: reasonSet{}}
	if t == nil {
		d.reasons.add(reasonFileUnreadable)
		return d
	}
	d.usable = true
	kerberos := enabledAnywhere(t, cfg, "gssapiauthentication", "yes") || enabledAnywhere(t, cfg, "kerberosauthentication", "yes")
	hostbased := enabledAnywhere(t, cfg, "hostbasedauthentication", "yes")
	rhosts := hostbased || enabledAnywhere(t, cfg, "ignorerhosts", "no")
	if !kerberos && !rhosts {
		// With these authentications off the files are not access paths and
		// are not opened.
		return d
	}
	if !accountOnly {
		if kerberos {
			krb := readKerberosSource(fs)
			if krb.mapping || (!krb.usable && krb.status != statusAbsent) {
				d.reasons.add(reasonKerberosMappingUnresolved)
			}
			d.reasons.merge(krb.reasons)
		}
		if hostbased {
			d.reasons.add(reasonHostbasedConditional, reasonHostbasedUnassessed)
		}
		if rhosts {
			for _, p := range []string{"/etc/hosts.equiv", "/etc/ssh/shosts.equiv"} {
				st := readSystemTrustSource(fs, p)
				d.reasons.add(st.Reasons...)
				d.system = append(d.system, st)
			}
		}
	}
	for _, acct := range accounts {
		files := []trustFile{}
		if acct.home == "" {
			d.reasons.add(reasonHomeUnreadable)
			d.files[acct.name] = files
			continue
		}
		var kinds []string
		if kerberos {
			kinds = append(kinds, "k5login")
		}
		if rhosts {
			kinds = append(kinds, "rhosts", "shosts")
		}
		homeChecked, homeUnreadable := false, false
		for _, kind := range kinds {
			p, _ := expandPath("."+kind, acct.home, acct.name)
			tf := readTrustSource(fs, p, ownerRule{uid: acct.uid}, kind)
			if tf.Status == statusUnreadable || tf.Status == statusRejected {
				if !homeChecked {
					_, hl := fs.statDir(homeDirectory(acct.home), ownerRule{uid: acct.uid})
					homeChecked, homeUnreadable = true, hl.status != statusRead
				}
				if homeUnreadable {
					tf.Reasons = appendReason(tf.Reasons, reasonHomeUnreadable)
				}
			}
			d.reasons.add(tf.Reasons...)
			files = append(files, tf)
		}
		slices.SortFunc(files, func(a, b trustFile) int { return strings.Compare(a.Path, b.Path) })
		d.files[acct.name] = files
	}
	return d
}

func markParse(complete bool, reasons []string, unparsed int, tooLong bool) (bool, []string) {
	if unparsed > 0 {
		complete = false
		reasons = appendReason(reasons, reasonParseError)
	}
	if tooLong {
		complete = false
		reasons = appendReason(reasons, reasonLimitExceeded)
	}
	return complete, reasons
}

type ptyData struct {
	byUser  map[string]*ptyLogin
	reasons reasonSet
	usable  bool
}

var (
	wtmpPaths   = []string{"/var/log/wtmp", "/var/log/wtmp.1"}
	lastlogPath = "/var/log/lastlog"
	// Newer accounting stores this read does not parse.
	wtmpdbPath   = "/var/lib/wtmpdb/wtmp.db"
	lastlog2Path = "/var/lib/lastlog/lastlog2.db"
)

func readPTY(fs *fsReader, accounts []passwdEntry) ptyData {
	d := ptyData{byUser: map[string]*ptyLogin{}, reasons: reasonSet{}}
	wtmp := map[string]ptyRecord{}
	wtmpFound := false
	for _, p := range wtmpPaths {
		source := readWtmpSource(fs, p)
		if source.status == statusAbsent {
			continue
		}
		wtmpFound = true
		d.reasons.merge(source.reasons)
		d.usable = d.usable || source.usable
		for user, rec := range source.records {
			if previous, ok := wtmp[user]; !ok || rec.time > previous.time {
				wtmp[user] = rec
			}
		}
	}
	offsets := make([]int64, 0, len(accounts))
	for _, a := range accounts {
		offsets = append(offsets, int64(a.uid)*lastlogSize)
	}
	ll := readLastlogSource(fs, offsets)
	lastlogFound := ll.status != statusAbsent
	if lastlogFound {
		d.reasons.merge(ll.reasons)
		d.usable = d.usable || ll.usable
	}
	wtmpdb, _ := fs.exists(wtmpdbPath)
	lastlog2, _ := fs.exists(lastlog2Path)
	switch {
	case !wtmpFound && !lastlogFound && (wtmpdb || lastlog2):
		d.reasons.add(reasonPTYSourceUnsupported)
	case !wtmpFound && !lastlogFound:
		d.reasons.add(reasonPTYSourceAbsent)
	case (!wtmpFound && wtmpdb) || (!lastlogFound && lastlog2):
		d.reasons.add(reasonPTYSourceUnsupported)
	}
	for _, a := range accounts {
		var best *ptyLogin
		var bestTime int64
		if rec, ok := wtmp[a.name]; ok {
			best, bestTime = rec.login("wtmp"), rec.time
		}
		if rec, ok := ll.records[int64(a.uid)*lastlogSize]; ok && rec.time > bestTime {
			best = rec.login("lastlog")
		}
		d.byUser[a.name] = best
	}
	return d
}

func logParserPanic(cat string) {
	logExposurePanic(cat, "Exposure category parser panicked.")
}

// Log only a compile-time package source location from the panicking stack.
// The panic value, arguments and host paths are never formatted.
func exposurePanicSource() string {
	_, source := exposurePanicDetails("")
	return source
}

func exposurePanicDetails(stage string) (string, string) {
	var pcs [32]uintptr
	n := runtime.Callers(2, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	panicking, identified := false, false
	location := ""
	for {
		frame, more := frames.Next()
		if frame.Function == "runtime.gopanic" {
			panicking = true
		} else if panicking {
			if i := strings.LastIndex(frame.File, "/pkg/exposure/"); i >= 0 {
				if location == "" {
					location = frame.File[i+1:] + ":" + strconv.Itoa(frame.Line)
				}
				if !identified {
					switch {
					case strings.HasSuffix(frame.Function, ".serializeReport"),
						strings.HasSuffix(frame.Function, ".encodeValue"),
						strings.HasSuffix(frame.Function, ".wireTree"):
						stage, identified = "serialize", true
					case strings.HasSuffix(frame.Function, ".hashInput"):
						stage, identified = "hash", true
					case strings.HasSuffix(frame.Function, ".(*assembly).report"):
						stage, identified = "assemble", true
					}
				}
			}
		}
		if !more {
			break
		}
	}
	return stage, location
}

func logExposurePanic(cat, message string) {
	logExposurePanicAt(cat, exposurePanicSource(), message)
}

func logExposurePanicAt(stage, location, message string) {
	log.Debug().Str("category", stage).Str("source", location).Msg(message)
}
