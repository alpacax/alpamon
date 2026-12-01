package runner

const (
	maxCheckedSudo         = 4096
	maxCheckedSudoPerOwner = 128
)

type checkedSudoRecord struct {
	start      uint64
	generation *struct{ serial byte }
	owner      *SessionInfo
	positive   bool
	witness    sudoPeerWitness
}

// Record a positive check so a later approval can detect a lost or changed owner.
func (am *AuthManager) rememberCheckedSudoLocked(pid int, start uint64, owner *SessionInfo, lookup func(int) (uint64, bool)) bool {
	return am.rememberSudoOwnerLocked(pid, start, owner, true, nil, lookup)
}

func (am *AuthManager) rememberSudoOwnerLocked(pid int, start uint64, owner *SessionInfo, positive bool, retain func() (sudoPeerWitness, bool), lookup func(int) (uint64, bool)) bool {
	if am.sudoStopped || start == 0 || owner == nil {
		return false
	}
	if existing, ok := am.checkedSudo[pid]; ok {
		if !existing.gone() && existing.start == start {
			if existing.owner == owner {
				if positive && !existing.positive {
					existing.positive = true
					am.checkedSudo[pid] = existing
				}
				return true
			}
			if existing.positive || am.sudoOwnerLiveLocked(existing.owner) {
				return false
			}
		}
		current, _ := lookup(pid)
		if current != start {
			return false
		}
		am.forgetCheckedSudoLocked(pid)
	}

	count := am.countCheckedSudoLocked(owner)
	if count >= maxCheckedSudoPerOwner || len(am.checkedSudo) >= maxCheckedSudo {
		for key, recorded := range am.checkedSudo {
			if count >= maxCheckedSudoPerOwner && recorded.owner != owner {
				continue
			}
			if recorded.replaced(key, lookup) || !recorded.positive && !am.sudoOwnerLiveLocked(recorded.owner) {
				am.forgetCheckedSudoLocked(key)
				if recorded.owner == owner {
					count--
				}
				if count < maxCheckedSudoPerOwner && len(am.checkedSudo) < maxCheckedSudo {
					break
				}
			}
		}
	}
	if count >= maxCheckedSudoPerOwner || len(am.checkedSudo) >= maxCheckedSudo {
		return false
	}
	if am.checkedSudo == nil {
		am.checkedSudo = make(map[int]checkedSudoRecord)
	}
	record := checkedSudoRecord{start: start, owner: owner, positive: positive, generation: new(struct{ serial byte })}
	if retain != nil {
		witness, ok := retain()
		if !ok {
			// The descriptor limit can be lower than the cache limit.
			for key, cached := range am.checkedSudo {
				if cached.gone() {
					am.forgetCheckedSudoLocked(key)
				}
			}
			witness, ok = retain()
			if !ok {
				return false
			}
		}
		record.witness = witness
	}
	am.checkedSudo[pid] = record
	return true
}

func (am *AuthManager) countCheckedSudoLocked(owner *SessionInfo) int {
	count := 0
	for _, record := range am.checkedSudo {
		if record.owner == owner {
			count++
		}
	}
	return count
}

func (am *AuthManager) checkedSudoOwnerLocked(pid int, start uint64) *SessionInfo {
	return am.checkedSudoRecordLocked(pid, start).owner
}

func (am *AuthManager) checkedSudoRecordLocked(pid int, start uint64) checkedSudoRecord {
	record := am.checkedSudo[pid]
	if record.gone() {
		am.forgetCheckedSudoLocked(pid)
		return checkedSudoRecord{}
	}
	if start != 0 && start == record.start || start == 0 && record.witness.state != nil && record.witness.state() == sudoPeerLive {
		return record
	}
	return checkedSudoRecord{}
}

func (record checkedSudoRecord) replaced(pid int, lookup func(int) (uint64, bool)) bool {
	if record.witness.state != nil {
		return record.gone()
	}
	current, _ := lookup(pid)
	return current != 0 && current != record.start
}

func (record checkedSudoRecord) gone() bool {
	return record.witness.state != nil && record.witness.state() == sudoPeerGone
}

func (am *AuthManager) forgetCheckedSudoLocked(pid int) {
	if release := am.checkedSudo[pid].witness.release; release != nil {
		release()
	}
	delete(am.checkedSudo, pid)
}

func (record checkedSudoRecord) sameGeneration(other checkedSudoRecord) bool {
	return record.generation == other.generation && record.start == other.start &&
		record.owner == other.owner && record.positive == other.positive
}

// rememberSudoObservation acquires process evidence and retains descriptors
// outside the request-map lock, then installs only against its snapshot.
func (am *AuthManager) rememberSudoObservation(pid int, id sudoIdentity, owner *SessionInfo, positive bool) {
	if id.start == 0 || owner == nil {
		return
	}
	if !positive && id.peerState != nil && id.peerState() != sudoPeerLive {
		return
	}
	am.mu.RLock()
	existing := am.checkedSudo[pid]
	pressure := len(am.checkedSudo) >= maxCheckedSudo || am.countCheckedSudoLocked(owner) >= maxCheckedSudoPerOwner
	var snapshot map[int]checkedSudoRecord
	if pressure {
		snapshot = make(map[int]checkedSudoRecord, len(am.checkedSudo))
		for key, record := range am.checkedSudo {
			snapshot[key] = record
		}
	}
	stopped := am.sudoStopped
	am.mu.RUnlock()
	if stopped {
		return
	}

	existingGone := existing.gone()
	current := id.start
	if existing.owner != nil && (existingGone || existing.start != id.start) {
		current, _ = sudoProcessStart(pid)
	}
	replaced := make(map[int]checkedSudoRecord)
	for key, record := range snapshot {
		if record.replaced(key, sudoProcessStart) {
			replaced[key] = record
		}
	}
	var witness sudoPeerWitness
	retained := true
	if id.retainPeer != nil {
		witness, retained = id.retainPeer()
	}
	var release []func()
	if witness.release != nil {
		defer func() {
			if witness.release != nil {
				witness.release()
			}
		}()
	}
	defer func() {
		for _, closeWitness := range release {
			closeWitness()
		}
	}()
	deleteRecord := func(key int) {
		if closeWitness := am.checkedSudo[key].witness.release; closeWitness != nil {
			release = append(release, closeWitness)
		}
		delete(am.checkedSudo, key)
	}

	am.mu.Lock()
	defer am.mu.Unlock()
	if am.sudoStopped || !am.checkedSudo[pid].sameGeneration(existing) {
		return
	}
	if existing.owner != nil && !existingGone && existing.start == id.start {
		if existing.owner == owner {
			existing.positive = existing.positive || positive
			am.checkedSudo[pid] = existing
			return
		}
		if existing.positive || am.sudoOwnerLiveLocked(existing.owner) {
			return
		}
	}
	if current != id.start || !retained {
		return
	}
	deleteRecord(pid)
	for key, observed := range replaced {
		if am.checkedSudo[key].sameGeneration(observed) {
			deleteRecord(key)
		}
	}
	if pressure {
		for key, record := range am.checkedSudo {
			if !record.positive && !am.sudoOwnerLiveLocked(record.owner) {
				deleteRecord(key)
			}
		}
	}
	if len(am.checkedSudo) >= maxCheckedSudo || am.countCheckedSudoLocked(owner) >= maxCheckedSudoPerOwner {
		return
	}
	if am.checkedSudo == nil {
		am.checkedSudo = make(map[int]checkedSudoRecord)
	}
	am.checkedSudo[pid] = checkedSudoRecord{
		start: id.start, owner: owner, positive: positive, witness: witness, generation: new(struct{ serial byte }),
	}
	witness = sudoPeerWitness{}
}
