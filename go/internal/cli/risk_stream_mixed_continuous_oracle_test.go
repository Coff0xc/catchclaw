package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
)

type mixedContinuousOracle struct {
	Pages           [][]mixedNextRead
	Exports         [][]byte
	ExactBytes      bool
	InputSHA256     string
	ExportsSHA256   string
	ReferenceSHA256 string
}

func continuousExports(t *testing.T, policy ingest.Policy, rounds int) ([][]byte, string) {
	t.Helper()
	hash := sha256.New()
	exports := make([][]byte, rounds+1)
	for i := range exports {
		exports[i] = mixedNextExport(t, policy, i)
		if i < rounds {
			sum := sha256.Sum256(exports[i])
			_, _ = hash.Write(sum[:])
		}
	}
	return exports, fmt.Sprintf("%x", hash.Sum(nil))
}

func appendContinuousExport(store *stream.Store, raw []byte, round int, timing *stream.AppendTiming) (stream.Commit, error) {
	commit, err := store.AppendWithTiming("business-approvals", raw, historyTime("10:20:00"), timing)
	if err == nil && (commit.Generation != mixedNextBase+uint64(round)+1 || commit.Replayed || commit.Observations != 4) {
		err = fmt.Errorf("unexpected commit: %+v", commit)
	}
	return commit, err
}

func buildContinuousOracle(t *testing.T, reference *stream.Store, policy ingest.Policy, rounds int) mixedContinuousOracle {
	t.Helper()
	exports, exportsSHA := continuousExports(t, policy, rounds)
	oracle := mixedContinuousOracle{Exports: exports, ExportsSHA256: exportsSHA,
		ExactBytes: true, Pages: make([][]mixedNextRead, rounds+1)}
	cases := mixedNextCases()
	hash := sha256.New()
	for i := range oracle.Pages {
		oracle.Pages[i] = mixedNextReference(t, reference, cases, mixedNextBase+uint64(i), true)
		for _, page := range oracle.Pages[i] {
			_, _ = hash.Write(page.raw)
			_, _ = hash.Write([]byte{'\n'})
		}
		if i < rounds {
			if _, err := appendContinuousExport(reference, exports[i], i, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	oracle.ReferenceSHA256 = fmt.Sprintf("%x", hash.Sum(nil))
	return oracle
}

func isMixedSHA256(raw string) bool {
	decoded, err := hex.DecodeString(raw)
	return err == nil && len(decoded) == sha256.Size && raw == strings.ToLower(raw)
}

// Validate the full shape and existing per-wave witnesses before authorizing
// a new scale copy to use their frozen page and full report digests.
func validateContinuousOracle(sample mixedNextResult, exportsSHA string, rounds int, mode string) error {
	cases := mixedNextCases()
	if sample.Mode != mode || sample.Workers != 4 && sample.Workers != 20 ||
		sample.ExportsSHA256 != exportsSHA || !isMixedSHA256(sample.ReferenceSHA256) ||
		len(sample.Cases) != len(cases) || len(sample.Reference) != rounds+1 || len(sample.Waves) != rounds ||
		len(sample.Baseline) != len(cases) || len(sample.Final) != len(cases) {
		return fmt.Errorf("oracle does not describe the fixed mixed workload")
	}
	for i, c := range sample.Cases {
		if c.Task != cases[i].Task || !c.At.Equal(cases[i].At) || !c.KnownAt.Equal(cases[i].KnownAt) {
			return fmt.Errorf("oracle case %d has different task or cutoff", i)
		}
	}
	for gen, witnesses := range sample.Reference {
		if len(witnesses) != len(cases) {
			return fmt.Errorf("incomplete oracle at generation %d", mixedNextBase+gen)
		}
		for slot, witness := range witnesses {
			wantCount := 100
			switch slot {
			case 0:
				wantCount += gen
			case 2:
				wantCount = 36
			}
			digest, ok := strings.CutPrefix(witness.ReportDigest, "sha256:")
			if witness.Generation != mixedNextBase+uint64(gen) || witness.Selected != wantCount ||
				witness.Revoked != (slot == 0 && gen > 0) || !isMixedSHA256(witness.PageSHA256) ||
				!ok || !isMixedSHA256(digest) {
				return fmt.Errorf("invalid witness at generation %d case %d", mixedNextBase+gen, slot)
			}
		}
	}
	for i, wave := range sample.Waves {
		if wave.Commit.Generation != mixedNextBase+uint64(i)+1 || wave.Commit.Replayed ||
			wave.Commit.Observations != 4 || len(wave.Reads) != sample.Workers {
			return fmt.Errorf("invalid oracle commit or readers at wave %d", i)
		}
		for slot, row := range wave.Reads {
			if row.Generation < mixedNextBase+uint64(i) || row.Generation > wave.Commit.Generation ||
				row.mixedNextWitness != sample.Reference[row.Generation-mixedNextBase][slot%len(cases)] {
				return fmt.Errorf("invalid oracle read at wave %d slot %d", i, slot)
			}
		}
	}
	for i := range cases {
		if sample.Baseline[i].mixedNextWitness != sample.Reference[0][i] ||
			sample.Final[i].mixedNextWitness != sample.Reference[rounds][i] {
			return fmt.Errorf("oracle baseline or restarted case %d differs", i)
		}
	}
	return nil
}

func loadContinuousOracle(t *testing.T, file, fingerprint string, policy ingest.Policy, rounds int) mixedContinuousOracle {
	t.Helper()
	if !isMixedSHA256(fingerprint) {
		t.Fatal("provide the independently recorded SHA-256 of the scale wave oracle")
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 16<<20 {
		t.Fatalf("oracle must be an existing regular JSON sample of at most 16 MiB: %v", err)
	}
	raw, err := os.ReadFile(file)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != fingerprint {
		t.Fatalf("oracle differs from the recorded SHA-256: %v", err)
	}
	exports, exportsSHA := continuousExports(t, policy, rounds)
	var sample mixedNextResult
	if err := json.Unmarshal(raw, &sample); err != nil {
		t.Fatal(err)
	}
	if err := validateContinuousOracle(sample, exportsSHA, rounds, "scale-copy-event-index"); err != nil {
		t.Fatal(err)
	}
	oracle := mixedContinuousOracle{Exports: exports, ExportsSHA256: exportsSHA, InputSHA256: fingerprint,
		ReferenceSHA256: sample.ReferenceSHA256, Pages: make([][]mixedNextRead, len(sample.Reference))}
	for i, witnesses := range sample.Reference {
		for _, witness := range witnesses {
			oracle.Pages[i] = append(oracle.Pages[i], mixedNextRead{mixedNextWitness: witness})
		}
	}
	return oracle
}

func TestRefundMixedContinuousOracleValidation(t *testing.T) {
	sample := mixedNextLocal(t, 4, 4)
	_, policy := readRefundPolicy(t)
	_, exportsSHA := continuousExports(t, policy, 4)
	if err := validateContinuousOracle(sample, exportsSHA, 4, sample.Mode); err != nil {
		t.Fatal(err)
	}
	// Valid aggregate metadata cannot hide a changed individual witness.
	sample.Reference[0][0].PageSHA256 = strings.Repeat("0", 64)
	if err := validateContinuousOracle(sample, exportsSHA, 4, sample.Mode); err == nil {
		t.Fatal("accepted a changed wave oracle witness")
	}
}

// Validate the frozen wave evidence independently without opening or copying
// any refund database.
func TestValidateRefundMixedContinuousScaleOracle(t *testing.T) {
	file := os.Getenv("CATCHCLAW_REFUND_MIXED_CONTINUOUS_ORACLE")
	if file == "" {
		t.Skip("select the independently recorded wave sample JSON")
	}
	_, policy := readRefundPolicy(t)
	_, rounds, err := mixedMeasurementProfile(os.Getenv("CATCHCLAW_REFUND_MIXED_PROFILE"))
	if err != nil {
		t.Fatal(err)
	}
	oracle := loadContinuousOracle(t, file, os.Getenv("CATCHCLAW_REFUND_MIXED_CONTINUOUS_ORACLE_SHA256"), policy, rounds)
	t.Logf("validated %d generations with four cases, oracle_sha256=%s ordered_exports_sha256=%s ordered_reference_pages_sha256=%s",
		len(oracle.Pages), oracle.InputSHA256, oracle.ExportsSHA256, oracle.ReferenceSHA256)
}
