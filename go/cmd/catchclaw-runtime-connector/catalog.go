package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
)

func convertAssetCatalog(root *os.Root, names [4]string, policy, registration []byte, out io.Writer, clock func() time.Time) error {
	c, err := runtimeconnector.OpenAssetCatalog(policy, registration, clock())
	if err != nil {
		return err
	}
	native, err := read(root, names[2])
	if err != nil {
		return err
	}
	result, err := c.Convert(native, clock())
	if err != nil {
		return err
	}
	if err := write(root, names[3], result.Data); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "{\"assets\":%d,\"unknown_kind\":%d}\n", result.Assets, result.UnknownKind); err != nil {
		return errWrite
	}
	return nil
}
