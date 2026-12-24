package workbench

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Verify one local page without opening a workspace or reading any policy.
// Only the original journal can accept the resulting receipt.
func auditReceiptCommand(args []string, out io.Writer) error {
	if len(args) != 1 || args[0] == "" {
		return errors.New("expected --audit-receipt FILE")
	}
	path, err := filepath.Abs(args[0])
	if err != nil || !localRecoveryPath(path) {
		return errAuditPacket
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return errAuditPacket
	}
	raw, err := readRecoveryFile(path, before, MaxAuditPageBytes)
	if err != nil {
		return errAuditPacket
	}
	receipt, err := AuditReceipt(raw)
	if err != nil {
		return err
	}
	_, err = out.Write(receipt)
	return err
}
