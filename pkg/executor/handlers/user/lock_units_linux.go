package user

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/alpacax/alpamon/v2/pkg/executor/handlers/common"
)

const unitShowProperties = "Id,User,LoadState,DynamicUser,Transient,ActiveState,Triggers,Accept"
const unitBatchSize = 128

// NSS lookups share this budget apart from the unit work, so slow lookups
// cannot use up the time that drop-ins and stops need.
const nssLookupBudget = 15 * time.Second

type accountUnit struct {
	name           string
	transient      bool
	running        bool
	acceptTemplate bool
	triggers       []string
}

func (l *linuxAccountLocker) unitProperty(ctx context.Context, unit, property string) (string, error) {
	// systemd cannot show an uninstantiated template. Loading an inert instance
	// resolves its properties without starting it.
	if strings.HasSuffix(unit, "@.service") {
		unit = strings.TrimSuffix(unit, "@.service") + "@alpamon-lock-probe.service"
	}
	value, err := l.run(ctx, l.systemctl, "show", "--property="+property, "--value", "--", unit)
	return strings.TrimSpace(value), err
}

func (l *linuxAccountLocker) unitProperties(ctx context.Context, names []string) (map[string]map[string]string, error) {
	properties := make(map[string]map[string]string)
	var errs []error
	for chunk := range slices.Chunk(names, unitBatchSize) {
		args := []string{"show", "--property=" + unitShowProperties, "--"}
		for _, name := range chunk {
			if strings.HasSuffix(name, "@.service") {
				name = strings.TrimSuffix(name, "@.service") + "@alpamon-lock-probe.service"
			}
			args = append(args, name)
		}
		output, err := l.run(ctx, l.systemctl, args...)
		var blocks []map[string]string
		block := make(map[string]string)
		for line := range strings.SplitSeq(output, "\n") {
			if strings.TrimSpace(line) == "" {
				if len(block) > 0 {
					blocks = append(blocks, block)
					block = make(map[string]string)
				}
				continue
			}
			if key, value, ok := strings.Cut(line, "="); ok {
				block[key] = value
			}
		}
		if len(block) > 0 {
			blocks = append(blocks, block)
		}
		if err != nil || len(blocks) != len(chunk) {
			if len(chunk) == 1 {
				if err != nil {
					errs = append(errs, fmt.Errorf("unit_unresolved: %s: %w", chunk[0], err))
				} else {
					errs = append(errs, fmt.Errorf("unit_unresolved: %s", chunk[0]))
				}
				continue
			}
			for _, name := range chunk {
				resolved, err := l.unitProperties(ctx, []string{name})
				errs = append(errs, err)
				if props, ok := resolved[name]; ok {
					properties[name] = props
				}
			}
			continue
		}
		for i, name := range chunk {
			properties[name] = blocks[i]
		}
	}
	return properties, errors.Join(errs...)
}

func (l *linuxAccountLocker) accountUnits(ctx, lookupCtx context.Context, name string, uid uint64) ([]accountUnit, error) {
	var names []string
	seenNames := make(map[string]bool)
	var errs []error
	output, err := l.run(ctx, l.systemctl, "list-units", "--all", "--type=service,timer,socket,path", "--no-legend", "--no-pager", "--plain")
	if err != nil {
		errs = append(errs, err)
	}
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 1 && fields[1] == "not-found" {
			continue
		}
		if len(fields) > 0 && !seenNames[fields[0]] {
			seenNames[fields[0]] = true
			names = append(names, fields[0])
		}
	}
	output, err = l.run(ctx, l.systemctl, "list-unit-files", "--type=service", "--no-legend")
	if err != nil {
		errs = append(errs, err)
	}
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && validService(fields[0]) && !strings.HasSuffix(fields[0], "@.service") && !seenNames[fields[0]] {
			seenNames[fields[0]] = true
			names = append(names, fields[0])
		}
	}
	properties, err := l.unitProperties(ctx, names)
	errs = append(errs, err)
	var sockets []string
	for _, unit := range names {
		if strings.HasSuffix(unit, ".socket") && properties[unit]["Accept"] == "yes" {
			sockets = append(sockets, unit)
		}
	}
	socketServices, err := l.socketServices(ctx, sockets)
	errs = append(errs, err)
	var services []string
	templates := make(map[string]bool)
	serviceTriggers := make(map[string][]string)
	for _, unit := range names {
		props, resolved := properties[unit]
		if !resolved {
			continue
		}
		if validService(unit) && !strings.HasSuffix(unit, "@.service") {
			services = append(services, unit)
			continue
		}
		if strings.HasSuffix(unit, "@.service") {
			continue
		}
		triggers := props["Triggers"]
		if strings.HasSuffix(unit, ".socket") && props["Accept"] == "yes" {
			var ok bool
			triggers, ok = socketServices[unit]
			if !ok {
				continue
			}
			if triggers == "" {
				triggers = strings.TrimSuffix(unit, ".socket") + "@.service"
			}
			templates[triggers] = strings.HasSuffix(triggers, "@.service")
		}
		for _, service := range strings.Fields(triggers) {
			if validService(service) && (!strings.HasSuffix(service, "@.service") || templates[service]) {
				services = append(services, service)
				serviceTriggers[service] = append(serviceTriggers[service], unit)
			}
		}
	}
	// disable-linger stops the account's user manager, so nothing may list it
	// any more. show loads it from user@.service and resolves User=%i.
	services = append(services, "user@"+strconv.FormatUint(uid, 10)+".service")
	var probes []string
	seen := make(map[string]bool)
	for _, service := range services {
		if seen[service] {
			continue
		}
		seen[service] = true
		// Reuse the first pass, including a failed chunk; probe only newly named services.
		if !seenNames[service] {
			probes = append(probes, service)
		}
	}
	extra, err := l.unitProperties(ctx, probes)
	errs = append(errs, err)
	for service, props := range extra {
		properties[service] = props
	}
	type nssOwner struct {
		uid   uint64
		found bool
		err   error
	}
	nssOwners := make(map[string]nssOwner)
	var nssDeadline time.Time
	var units []accountUnit
	clear(seen)
	for _, service := range services {
		if seen[service] {
			continue
		}
		seen[service] = true
		props, resolved := properties[service]
		if !resolved {
			continue
		}
		owner := props["User"]
		if owner == "" {
			switch props["LoadState"] {
			case "loaded", "masked":
			case "not-found", "bad-setting":
				// systemd starts nothing from a unit file it cannot find or parse.
				continue
			default:
				errs = append(errs, fmt.Errorf("unit_unresolved: %s", service))
				continue
			}
		}
		matches := owner == name || owner == strconv.FormatUint(uid, 10)
		if owner != "" && owner != "root" && !matches {
			if ownerUID, err := strconv.ParseUint(owner, 10, 32); err == nil {
				matches = ownerUID == uid
			} else {
				account, found, err := common.UserExists(l.handler.lookupUser, owner)
				switch {
				case err == nil && found && account != nil:
					matches = account.Uid == strconv.FormatUint(uid, 10)
				case err != nil || found || strings.ContainsAny(owner[:1], "+0123456789"):
					// A failed lookup leaves the owner unknown, and older systemd
					// may read a User= led by a digit or "+" as a uid.
					errs = append(errs, fmt.Errorf("unit_unresolved: %s", service))
					continue
				default:
					// lookupUser reads only /etc/passwd, so ask NSS for the uid.
					result, cached := nssOwners[owner]
					if !cached {
						if nssDeadline.IsZero() {
							nssDeadline = time.Now().Add(nssLookupBudget)
						}
						result.uid, result.found, result.err = l.nssUID(lookupCtx, nssDeadline, owner)
						nssOwners[owner] = result
					}
					switch {
					case result.err != nil:
						errs = append(errs, fmt.Errorf("unit_unresolved: %s: %w", service, result.err))
						continue
					case result.found:
						matches = result.uid == uid
					case props["DynamicUser"] == "yes":
						// For an absent name, systemd allocates a fresh uid from the dynamic range.
						continue
					default:
						// Exit 2 cannot tell an absent account from an unavailable directory, so the owner stays unknown.
						errs = append(errs, fmt.Errorf("unit_unresolved: %s", service))
						continue
					}
				}
			}
		}
		if !matches {
			continue
		}
		active := props["ActiveState"]
		unit := accountUnit{name: service, transient: props["Transient"] == "yes", running: active != "inactive" && active != "failed" && active != "", acceptTemplate: templates[service]}
		for _, trigger := range serviceTriggers[service] {
			if properties[trigger]["ActiveState"] == "active" {
				unit.triggers = append(unit.triggers, trigger)
			}
		}
		units = append(units, unit)
	}
	return units, errors.Join(errs...)
}

func (l *linuxAccountLocker) nssUID(ctx context.Context, budget time.Time, name string) (uint64, bool, error) {
	getent, err := l.resolveTool("getent")
	if err != nil {
		return 0, false, err
	}
	now := time.Now()
	if !now.Before(budget) {
		return 0, false, fmt.Errorf("lookup budget spent")
	}
	deadline := now.Add(5 * time.Second)
	if budget.Before(deadline) {
		deadline = budget
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	code, output, err := l.handler.Executor.Run(ctx, getent, "passwd", "--", name)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return 0, false, fmt.Errorf("getent did not finish: %w", ctxErr)
	}
	if code == 2 {
		return 0, false, nil
	}
	if code != 0 || err != nil {
		return 0, false, fmt.Errorf("getent exited %d: %s (%v)", code, strings.TrimSpace(output), err)
	}
	fields := strings.Split(strings.TrimSpace(output), ":")
	if len(fields) != 7 {
		return 0, false, fmt.Errorf("getent returned an invalid passwd entry")
	}
	uid, err := strconv.ParseUint(fields[2], 10, 32)
	if err != nil {
		return 0, false, fmt.Errorf("getent returned an invalid uid: %w", err)
	}
	return uid, true, nil
}

func (l *linuxAccountLocker) installDropIns(ctx context.Context, name string, units []accountUnit, states map[string]accountLockState, state *accountLockState) error {
	var errs []error
	written := make(map[string]bool)
	var paths []string
	for _, unit := range units {
		if unit.transient {
			continue
		}
		service := unit.name
		for _, root := range l.files.unitDirs {
			path := filepath.Join(root, service+".d", lockDropInName)
			if written[path] {
				continue
			}
			written[path] = true
			conflict := false
			if unit.acceptTemplate {
				for other, saved := range states {
					if other != name && slices.Contains(saved.DropIns, path) {
						errs = append(errs, fmt.Errorf("unit_lock_conflict: %s", unit.name))
						conflict = true
					}
				}
			}
			if conflict {
				continue
			}
			paths = append(paths, path)
			if !slices.Contains(state.DropIns, path) {
				state.DropIns = append(state.DropIns, path)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(append(errs, err)...)
	}
	states[name] = *state
	if err := l.store.save(states); err != nil {
		return errors.Join(append(errs, fmt.Errorf("lock_state_failed: %w", err))...)
	}
	content := "[Unit]\nConditionPathExists=!" + filepath.Join(l.files.markerDir, name) + "\n"
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		if err := l.files.write(path, content, 0644, 0755); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
		}
	}

	return errors.Join(errs...)
}

func (l *linuxAccountLocker) stopServices(ctx context.Context, name string, uid uint64, units []accountUnit) error {
	var running []string
	var persistent []string
	for _, unit := range units {
		if !unit.running {
			continue
		}
		running = append(running, unit.name)
		if !unit.transient {
			persistent = append(persistent, unit.name)
		}
	}
	if len(running) == 0 {
		return nil
	}
	err := l.runForAccount(ctx, name, uid, l.systemctl, append([]string{"stop", "--no-block", "--job-mode=ignore-dependencies", "--"}, running...)...)
	if err == nil {
		return nil
	}
	// A disappearing transient unit fails the batch even when every persistent
	// stop was accepted. Verify those jobs before discounting the batch error.
	if len(persistent) == len(running) {
		return err
	}
	var errs []error
	for _, unit := range persistent {
		active, activeErr := l.unitProperty(ctx, unit, "ActiveState")
		if activeErr != nil {
			errs = append(errs, errors.Join(err, activeErr))
			continue
		}
		if active == "inactive" || active == "failed" || active == "deactivating" {
			continue
		}
		job, jobErr := l.unitProperty(ctx, unit, "Job")
		if jobErr != nil || job == "" {
			errs = append(errs, errors.Join(err, jobErr))
		}
	}
	return errors.Join(errs...)
}

// Service= is not a socket D-Bus property. Read each socket separately because
// its content can include comments that resemble systemctl's unit headers.
func (l *linuxAccountLocker) socketServices(ctx context.Context, names []string) (map[string]string, error) {
	result := make(map[string]string)
	var errs []error
	for _, name := range names {
		output, err := l.run(ctx, l.systemctl, "cat", "--", name)
		if err != nil {
			errs = append(errs, fmt.Errorf("unit_unresolved: %s: %w", name, err))
			continue
		}
		service, err := socketService(output)
		if err != nil {
			errs = append(errs, fmt.Errorf("unit_unresolved: %s: %w", name, err))
			continue
		}
		result[name] = service
	}
	return result, errors.Join(errs...)
}

func socketService(output string) (string, error) {
	section, service, continued := "", "", ""
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		line = continued + line
		if strings.HasSuffix(line, "\\") {
			continued = strings.TrimSuffix(line, "\\") + " "
			continue
		}
		continued = ""
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if found && section == "[Socket]" && strings.TrimSpace(key) == "Service" {
			service = strings.Trim(strings.TrimSpace(value), "\"'")
			if service != "" && (!validService(service) || strings.ContainsAny(service, "%\\")) {
				return "", fmt.Errorf("invalid socket service")
			}
		}
	}
	return service, nil
}

func (l *linuxAccountLocker) stoppedTriggers(ctx context.Context, triggers []string) []string {
	var left []string
	for _, unit := range triggers {
		result, err := l.unitProperty(ctx, unit, "Result")
		if err != nil || result == "trigger-limit-hit" {
			left = append(left, unit)
		}
	}
	return left
}
