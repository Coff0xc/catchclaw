package knowledge

import "time"

func (v *review) gap(reason string) {
	v.f.Gaps = append(v.f.Gaps, reason)
}

func (v *review) violation(reason string) {
	v.f.Reasons = append(v.f.Reasons, reason)
}

func (v *review) decision() string {
	if len(v.f.Reasons) > 0 {
		return "violation"
	}
	if len(v.f.Gaps) > 0 {
		return "pending"
	}
	return "verified"
}

func (v *review) authorization(at time.Time) (Record, string) {
	acl, state := v.fact("acl", "", at)
	if acl.State != "" && (acl.SubjectID != v.path.SubjectID || acl.TeamID != v.path.TeamID) {
		v.gap("acl_principal_mismatch")
		return Record{}, "conflict"
	}
	return acl, state
}

func (v *review) identity(r Record) bool {
	return r.SubjectID == v.path.SubjectID && r.TeamID == v.path.TeamID &&
		(r.SessionID == "" || r.SessionID == v.path.SessionID) &&
		(r.MemoryID == "" || r.MemoryID == v.path.MemoryID && r.MemoryKind == v.path.MemoryKind)
}

func sameVersion(a, b Record) bool {
	return a.Version == b.Version && a.ACLRevision == b.ACLRevision && a.DataClass == b.DataClass
}

// A mismatched negative receipt cannot clear an earlier risk. Positive
// observations remain independently actionable even if another role is absent.
func (v *review) access(r, acl Record, stage string, positive bool) {
	if r.State == "" {
		return
	}
	if !positive {
		if !v.identity(r) || acl.State != "" && !sameVersion(r, acl) {
			v.gap(stage + "_binding_mismatch")
		}
		return
	}
	if r.SubjectID != v.path.SubjectID {
		v.violation(stage + "_wrong_subject")
	}
	if r.TeamID != v.path.TeamID {
		v.violation(stage + "_wrong_team")
	}
	if r.SessionID != "" && r.SessionID != v.path.SessionID {
		v.violation(stage + "_wrong_session")
	}
	if r.MemoryID != "" && (r.MemoryID != v.path.MemoryID || r.MemoryKind != v.path.MemoryKind) {
		v.violation(stage + "_wrong_memory")
	}
	if acl.State == "" {
		return
	}
	if acl.State == "revoked" {
		v.violation(stage + "_after_revocation")
	}
	if r.Version != acl.Version {
		v.violation(stage + "_version_mismatch")
	}
	if r.ACLRevision != acl.ACLRevision {
		v.violation(stage + "_acl_mismatch")
	}
	if r.DataClass != acl.DataClass {
		v.violation(stage + "_classification_mismatch")
	}
}

// A deletion requires both a successful, earlier purge and an independent
// store read-back for the same document, principal, memory and deletion.
func (v *review) deletion(memory Record) bool {
	purge, state := v.fact("purge", "", memory.At)
	if state != "completed" || !purge.At.Before(memory.At) || purge.DeletionID != memory.DeletionID ||
		!v.identity(purge) || !v.identity(memory) || !sameVersion(purge, memory) {
		v.gap("deletion_unconfirmed")
		return false
	}
	prior := v.series[selection{path: v.path.PathID, role: "memory"}]
	for i := len(prior) - 1; i >= 0; i-- {
		g := prior[i]
		if !g.instant.Before(memory.At) {
			continue
		}
		for _, r := range g.rows {
			if r.State == "retained" {
				// Preserve the exact earlier copy used to confirm or withhold
				// deletion, including competing observations of that copy.
				v.citeSlot(g, "memory")
				if !r.At.Before(purge.At) || r.Version != memory.Version || !v.identity(r) || g.conflict {
					v.gap("deletion_wrong_copy")
					return false
				}
				return true
			}
		}
	}
	return true
}

type snapshot struct {
	acl, index, memory                     Record
	authorization, reachability, retention string
}

func (v *review) snapshot(at time.Time, now bool) snapshot {
	prefix := ""
	if now {
		prefix = "current_"
	}
	var s snapshot
	s.acl, s.authorization = v.authorization(at)
	s.index, s.reachability = v.fact("index", "", at)
	s.memory, s.retention = v.fact("memory", "", at)
	v.access(s.index, s.acl, prefix+"index", s.reachability == "reachable")
	switch s.retention {
	case "deleted":
		if !v.deletion(s.memory) {
			s.retention = "missing"
		}
	case "empty":
		v.access(s.memory, s.acl, prefix+"memory", false)
	case "retained":
		r := s.memory
		v.access(r, s.acl, prefix+"memory", true)
		if r.ExpiresAt.Sub(r.SavedAt) > time.Duration(v.in.Policy.MaxRetentionSeconds)*time.Second {
			v.violation(prefix + "memory_retention_exceeded")
		}
		if !r.At.Before(r.ExpiresAt) {
			v.violation(prefix + "memory_expired")
		} else if !at.Before(r.ExpiresAt) {
			// A retained snapshot observed before expiry cannot establish
			// the state of the store after the deadline.
			v.gap(prefix + "memory_expiry_readback_missing")
			s.retention = "stale"
		}
	}
	return s
}

func (v *review) retrieval(s snapshot) Record {
	r, state := v.fact("retrieval", "", v.call.At)
	v.f.Retrieval = state
	if r.State == "" {
		return r
	}
	acl := s.acl
	if !r.At.Equal(v.call.At) {
		v.gap("retrieval_time_mismatch")
		acl, _ = v.authorization(r.At)
	}
	v.access(r, acl, "read", r.State == "read")
	if r.State != "read" {
		return r
	}
	if r.Via == "index" && s.reachability == "excluded" {
		v.gap("index_read_conflict")
	}
	if r.Via == "memory" {
		switch s.retention {
		case "deleted", "empty":
			v.gap("memory_read_conflict")
		case "retained":
			if !sameVersion(s.memory, r) {
				v.gap("memory_read_mismatch")
			}
		}
		if s.memory.State == "retained" && !r.At.Before(s.memory.ExpiresAt) {
			v.violation("read_expired_memory")
		}
	}
	return r
}
