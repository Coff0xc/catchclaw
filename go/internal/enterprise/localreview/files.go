package localreview

import (
	"errors"
	"os"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// ReadFile accepts an explicitly supplied local regular file. URLs and UNC
// paths cannot become evidence inputs, and the leaf cannot be a symlink.
func ReadFile(path string) ([]byte, error) {
	if strings.Contains(path, "://") || strings.HasPrefix(path, "//") || strings.HasPrefix(path, `\\`) {
		return nil, errors.New("local review requires local regular files")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > ingest.MaxInputBytes {
		return nil, errors.New("local review file unavailable or exceeds size limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("local review file unavailable")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("local review file changed while opening")
	}
	return ingest.ReadBounded(f)
}
