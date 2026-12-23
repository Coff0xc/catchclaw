package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func acceptCompareSemantics(args []string) {
	if len(args) != 2 {
		acceptFail("compare-semantics requires a previous snapshot and a current snapshot")
	}
	before, err := readSemanticSnapshot(args[0])
	if err != nil {
		acceptFail("load previous snapshot: %v", err)
	}
	after, err := readSemanticSnapshot(args[1])
	if err != nil {
		acceptFail("load current snapshot: %v", err)
	}
	changes, err := acceptance.CompareSemantics(before, after)
	if err != nil {
		acceptFail("compare snapshots: %v", err)
	}
	printAcceptanceJSON(changes)
}

func readSemanticSnapshot(path string) (acceptance.SemanticSnapshot, error) {
	const maxSnapshotSize = 16 << 20
	var snapshot acceptance.SemanticSnapshot
	file, err := os.Open(path)
	if err != nil {
		return snapshot, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSnapshotSize+1))
	if err != nil {
		return snapshot, err
	}
	if len(data) > maxSnapshotSize {
		return snapshot, fmt.Errorf("semantic snapshot exceeds %d bytes", maxSnapshotSize)
	}
	canonical, err := evidence.Canonical(data)
	if err != nil {
		return snapshot, err
	}
	err = json.Unmarshal(canonical, &snapshot)
	return snapshot, err
}
