// Command catchclaw-workbench is a standalone loopback interface. It has no
// dependency on the general CLI registry or any collection commands.
package main

import (
	"fmt"
	"os"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/workbench"
)

func main() {
	if err := workbench.Run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
