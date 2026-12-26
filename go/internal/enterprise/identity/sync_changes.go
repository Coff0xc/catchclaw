package identity

import (
	"cmp"
	"encoding/json"
	"slices"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	changeSchema   = "catchclaw.directory-changes/v1"
	maxSyncChanges = 12000
)

// References are scoped to this exact mapping. No account, issuer, display
// name, email address, provider subject or raw SCIM identifier is published.
type SyncChange struct {
	Kind     string `json:"kind"`
	UserRef  string `json:"user_ref,omitempty"`
	GroupRef string `json:"group_ref,omitempty"`
	Before   string `json:"before"`
	After    string `json:"after"`
}

type Publication struct {
	Schema          string       `json:"schema"`
	ConfigDigest    string       `json:"config_digest"`
	BaseDigest      string       `json:"base_digest"`
	ManifestDigest  string       `json:"manifest_digest"`
	DirectoryDigest string       `json:"directory_digest"`
	Generation      uint64       `json:"generation"`
	Changes         []SyncChange `json:"changes"`
}

type relation struct{ kind, user, group string }

func directoryRelations(d Directory, cfg Config) (map[relation]string, error) {
	assigned, err := d.members(cfg)
	if err != nil {
		return nil, ErrSyncCoverage
	}
	tracked := map[string]bool{}
	for _, b := range cfg.Users {
		tracked[b.UserID] = true
	}
	mapped := map[string]bool{}
	for _, g := range cfg.Groups {
		mapped[g.GroupID] = true
	}
	states := map[relation]string{}
	active := map[string]bool{}
	for _, u := range d.Users.Resources {
		active[u.ID] = u.Active
		value := "inactive"
		if u.Active {
			value = "active"
		}
		states[relation{"user", u.ID, ""}] = value
	}
	for _, g := range d.Groups.Resources {
		states[relation{"group", "", g.ID}] = "present"
		for _, member := range g.Members {
			id := member.Value
			// This describes the directory side only. Even a mapped user
			// requires independent current local grants at the workbench.
			value := "unmapped"
			switch {
			case !active[id]:
				value = "inactive"
			case !tracked[id] || !mapped[g.ID]:
			case assigned[id].GroupID != g.ID:
				value = "conflict"
			default:
				value = "mapped"
			}
			states[relation{"membership", id, g.ID}] = value
		}
	}
	return states, nil
}

func changeOrder(a, b SyncChange) int {
	return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.UserRef, b.UserRef), cmp.Compare(a.GroupRef, b.GroupRef))
}

func reference(configID, kind, id string) string {
	if id == "" {
		return ""
	}
	return evidence.HashBytes([]byte(configID + "\n" + kind + "\n" + id))
}

func buildPublication(cfg Config, base, next Directory, configID, baseID, manifestID, nextID string) (Publication, error) {
	p := Publication{Schema: changeSchema, ConfigDigest: configID, BaseDigest: baseID, ManifestDigest: manifestID,
		DirectoryDigest: nextID, Generation: next.Generation, Changes: []SyncChange{}}
	old, err := directoryRelations(base, cfg)
	if err != nil {
		return Publication{}, err
	}
	current, err := directoryRelations(next, cfg)
	if err != nil {
		return Publication{}, err
	}
	add := func(r relation, before, after string) {
		if before == after {
			return
		}
		if before == "" {
			before = "absent"
		}
		if after == "" {
			after = "absent"
		}
		p.Changes = append(p.Changes, SyncChange{Kind: r.kind, UserRef: reference(configID, "user", r.user),
			GroupRef: reference(configID, "group", r.group), Before: before, After: after})
	}
	for key, state := range current {
		add(key, old[key], state)
		delete(old, key)
	}
	for key, state := range old {
		add(key, state, "")
	}
	if next.Broker != nil {
		for i, row := range next.Broker.Bindings {
			if row.LogoutThrough > base.Broker.Bindings[i].LogoutThrough {
				add(relation{"logout", row.UserID, ""}, "previous", "advanced")
			}
		}
	}
	if len(p.Changes) > maxSyncChanges {
		return Publication{}, ErrSyncCoverage
	}
	slices.SortFunc(p.Changes, changeOrder)
	return p, nil
}

func (p Publication) encode() ([]byte, string, error) {
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > maxSyncBytes {
		return nil, "", ErrSyncCoverage
	}
	return raw, evidence.HashBytes(raw), nil
}

func (p Publication) valid(configID, directoryID string, generation uint64) bool {
	if p.Schema != changeSchema || p.ConfigDigest != configID || p.DirectoryDigest != directoryID || p.Generation != generation ||
		!exactDigest(p.ManifestDigest) || !exactDigest(p.BaseDigest) || p.Changes == nil || len(p.Changes) > maxSyncChanges {
		return false
	}
	for i, c := range p.Changes {
		if i > 0 && changeOrder(p.Changes[i-1], c) >= 0 || c.Before == c.After {
			return false
		}
		var allowed []string
		switch c.Kind {
		case "membership":
			if !exactDigest(c.UserRef) || !exactDigest(c.GroupRef) {
				return false
			}
			allowed = []string{"absent", "inactive", "mapped", "unmapped", "conflict"}
		case "user":
			if !exactDigest(c.UserRef) || c.GroupRef != "" {
				return false
			}
			allowed = []string{"absent", "active", "inactive"}
		case "group":
			if c.UserRef != "" || !exactDigest(c.GroupRef) {
				return false
			}
			allowed = []string{"absent", "present"}
		case "logout":
			if !exactDigest(c.UserRef) || c.GroupRef != "" || c.Before != "previous" || c.After != "advanced" {
				return false
			}
			continue
		default:
			return false
		}
		if !slices.Contains(allowed, c.Before) || !slices.Contains(allowed, c.After) {
			return false
		}
	}
	return true
}
