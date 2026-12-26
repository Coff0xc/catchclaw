package identity

import "time"

// DirectoryVersion is a non-credential bookmark for a persistent workspace.
// It contains no subjects, provider configuration or group memberships.
type DirectoryVersion struct {
	Generation    uint64    `json:"generation"`
	AsOf          time.Time `json:"as_of"`
	Digest        string    `json:"digest"`
	Conflict      bool      `json:"conflict,omitempty"`
	BrokerLogouts string    `json:"broker_logouts,omitempty"`
}

// Version returns the last accepted version and any observed same-generation
// conflict. Callers must independently authorize each operation.
func (c *Client) Version() DirectoryVersion {
	c.mu.Lock()
	defer c.mu.Unlock()
	return DirectoryVersion{Generation: c.generation, AsOf: c.asOf, Digest: c.snapshotID, Conflict: c.conflict, BrokerLogouts: c.logoutBookmark()}
}
