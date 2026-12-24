package stream

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	pageEntrySize       = sha256.Size*2 + 8
	encodedCitationSize = sha256.Size + 4
	pageSegmentLimit    = 8 << 20
	maxCheckpointBytes  = 256 << 20
	maxCheckpointTasks  = 100000
	maxCatalogBytes     = 8 << 20
)

type pageSource struct {
	Run      string `json:"run"`
	Revision string `json:"revision"`
}

type pageSegment struct {
	Last  relationKey       `json:"last"`
	Hash  [sha256.Size]byte `json:"hash"`
	Count int               `json:"count"`
	Bytes int               `json:"bytes"`
}

type pageEntry struct {
	task relationKey
	hash [sha256.Size]byte
	body []byte
}

type pagePacker struct {
	catalog  *checkpointCatalog
	sources  map[pageSource]uint32
	entries  []pageEntry
	bytes    int
	segments [][]byte
}

// Canonical observation digests are exactly 32 bytes. Source and revision
// pairs are shared by ordinal. A future noncanonical reference keeps the
// full JSON page instead of silently altering the representation.
func (p *pagePacker) encode(page Page) (pageEntry, error) {
	raw, err := json.Marshal(page)
	if err != nil {
		return pageEntry{}, err
	}
	entry := pageEntry{task: relation('t', page.RootTaskID), hash: sha256.Sum256(raw)}
	if len(page.Evidence) > 50 {
		return entry, fmt.Errorf("refund page exceeds citation limit")
	}
	body := []byte{byte(len(page.Evidence))}
	for _, citation := range page.Evidence {
		id, ok := strings.CutPrefix(citation.ObservationRef, evidence.HashPrefix)
		var digest [sha256.Size]byte
		if !ok || len(id) != hex.EncodedLen(len(digest)) || id != strings.ToLower(id) {
			entry.body = append([]byte{255}, raw...)
			return entry, nil
		}
		if _, err := hex.Decode(digest[:], []byte(id)); err != nil {
			entry.body = append([]byte{255}, raw...)
			return entry, nil
		}
		source := pageSource{citation.SourceRunRef, citation.Revision}
		ordinal, seen := p.sources[source]
		if !seen {
			if len(p.catalog.Sources) >= maxCheckpointTasks {
				return entry, fmt.Errorf("refund page source directory exceeds budget")
			}
			ordinal = uint32(len(p.catalog.Sources))
			p.catalog.Sources = append(p.catalog.Sources, source)
			p.sources[source] = ordinal
		}
		body = binary.BigEndian.AppendUint32(body, ordinal)
		body = append(body, digest[:]...)
	}
	page.Evidence = nil
	base, err := json.Marshal(page)
	if err != nil {
		return entry, err
	}
	entry.body = append(body, base...)
	return entry, nil
}

func (p *pagePacker) add(page Page) error {
	entry, err := p.encode(page)
	if err != nil {
		return err
	}
	n := len(entry.body) + pageEntrySize
	if n > pageSegmentLimit || p.catalog.Bytes+p.bytes+n > maxCheckpointBytes {
		return fmt.Errorf("refund checkpoint exceeds byte budget")
	}
	// Validate the round trip before publication, including evidence order.
	if _, ok := p.catalog.decode(entry.body, page.RootTaskID, entry.hash); !ok {
		return fmt.Errorf("refund checkpoint changed a page")
	}
	if p.bytes+n > pageSegmentLimit {
		p.flush()
	}
	p.entries = append(p.entries, entry)
	p.bytes += n
	return nil
}

// Each segment starts with a sorted table of fixed-width task digests,
// offsets, lengths and complete page digests. No query order is an input.
func (p *pagePacker) flush() {
	if len(p.entries) == 0 {
		return
	}
	data := make([]byte, p.bytes)
	offset := len(p.entries) * pageEntrySize
	for i, entry := range p.entries {
		field := data[i*pageEntrySize : (i+1)*pageEntrySize]
		copy(field, entry.task[:])
		copy(field[sha256.Size:], entry.hash[:])
		binary.BigEndian.PutUint32(field[64:], uint32(offset))
		binary.BigEndian.PutUint32(field[68:], uint32(len(entry.body)))
		copy(data[offset:], entry.body)
		offset += len(entry.body)
	}
	p.catalog.Segments = append(p.catalog.Segments, pageSegment{p.entries[len(p.entries)-1].task, sha256.Sum256(data), len(p.entries), len(data)})
	p.catalog.Bytes += len(data)
	p.segments = append(p.segments, data)
	p.entries = nil
	p.bytes = 0
}

func (c *checkpointCatalog) decode(body []byte, task string, expected [sha256.Size]byte) (Page, bool) {
	var page Page
	if len(body) == 0 {
		return page, false
	}
	n := int(body[0])
	body = body[1:]
	if n == 255 {
		if json.Unmarshal(body, &page) != nil {
			return Page{}, false
		}
	} else {
		if n > 50 || len(body) < n*encodedCitationSize || json.Unmarshal(body[n*encodedCitationSize:], &page) != nil {
			return Page{}, false
		}
		page.Evidence = make([]verification.BehaviorCitation, n)
		for i := range n {
			idx := binary.BigEndian.Uint32(body)
			if uint64(idx) >= uint64(len(c.Sources)) {
				return Page{}, false
			}
			source := c.Sources[idx]
			page.Evidence[i] = verification.BehaviorCitation{SourceRunRef: source.Run, Revision: source.Revision,
				ObservationRef: evidence.HashPrefix + hex.EncodeToString(body[4:encodedCitationSize])}
			body = body[encodedCitationSize:]
		}
	}
	if page.Schema != c.PageSchema || page.Generation != c.Generation || page.RootTaskID != task || page.Scope != c.Scope ||
		page.TenantID != c.TenantID || page.Region != c.Region || !page.At.Equal(c.At) || !page.KnownAt.Equal(c.KnownAt) ||
		page.ComparedFullReplay || len(page.Evidence) > 50 || page.FullReportDigest == "" {
		return Page{}, false
	}
	raw, err := json.Marshal(page)
	return page, err == nil && sha256.Sum256(raw) == expected
}

func (c *checkpointCatalog) lookup(raw []byte, part pageSegment, key relationKey, task string) (Page, bool) {
	if len(raw) != part.Bytes || part.Count < 1 || part.Count > len(raw)/pageEntrySize {
		return Page{}, false
	}
	low, high := 0, part.Count
	for low < high {
		mid := (low + high) / 2
		field := raw[mid*pageEntrySize : (mid+1)*pageEntrySize]
		switch bytes.Compare(key[:], field[:sha256.Size]) {
		case -1:
			high = mid
		case 1:
			low = mid + 1
		default:
			offset := uint64(binary.BigEndian.Uint32(field[64:]))
			size := uint64(binary.BigEndian.Uint32(field[68:]))
			if offset < uint64(part.Count*pageEntrySize) || size == 0 || offset+size > uint64(len(raw)) {
				return Page{}, false
			}
			return c.decode(raw[offset:offset+size], task, [sha256.Size]byte(field[32:64]))
		}
	}
	return Page{}, false
}
