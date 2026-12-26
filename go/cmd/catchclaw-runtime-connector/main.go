// Command catchclaw-runtime-connector reads a local, operator-approved OTLP
// export. It neither opens a listener nor sends the result to an intake.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
)

const usage = "catchclaw-runtime-connector --policy FILE --registration FILE --input OTLP.json --output NEW.json\nUse local paths relative to the current directory. Output is a tool-call export only."

var (
	errOptions = errors.New("invalid_options (use --help)")
	errInput   = errors.New("unavailable_or_oversized_local_input")
	errOutput  = errors.New("new_local_output_required")
	errWrite   = errors.New("output_write_failed")
)

func main() {
	root, err := os.OpenRoot(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, "local_directory_unavailable")
		os.Exit(1)
	}
	err = run(root, os.Args[1:], os.Stdout, time.Now)
	_ = root.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(root *os.Root, args []string, out io.Writer, clock func() time.Time) error {
	flags := flag.NewFlagSet("catchclaw-runtime-connector", flag.ContinueOnError)
	// Flag and filesystem diagnostics can echo supplied names or values.
	flags.SetOutput(io.Discard)
	var names [4]string
	for i, name := range []string{"policy", "registration", "input", "output"} {
		flags.Func(name, "", func(value string) error {
			if names[i] != "" || value == "" {
				return errOptions
			}
			names[i] = value
			return nil
		})
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprintln(out, usage)
			return nil
		}
		return errOptions
	}
	if flags.NArg() != 0 || flags.NFlag() != len(names) {
		return errOptions
	}
	for _, name := range names {
		if !local(name) {
			return errOptions
		}
	}
	policy, err := read(root, names[0])
	if err != nil {
		return err
	}
	registration, err := read(root, names[1])
	if err != nil {
		return err
	}
	c, err := runtimeconnector.Open(policy, registration, clock())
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
	if err = write(root, names[3], result.Data); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "{\"calls\":%d,\"duplicates\":%d,\"skipped\":%d,\"sampling\":\"unknown\"}\n",
		result.Calls, result.Duplicates, result.Skipped)
	return nil
}

func local(name string) bool {
	if !filepath.IsLocal(name) || strings.Contains(name, ":") || strings.HasPrefix(name, "\\") {
		return false
	}
	for _, v := range strings.Split(filepath.ToSlash(name), "/") {
		if v == ".." {
			return false
		}
	}
	return true
}

// os.Root confines resolution. Reject indirect file and directory links too.
func parents(root *os.Root, name string) bool {
	for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
		info, err := root.Lstat(dir)
		if err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

func read(root *os.Root, name string) ([]byte, error) {
	if !parents(root, name) {
		return nil, errInput
	}
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > runtimeconnector.MaxDocumentBytes {
		return nil, errInput
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, errInput
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, errInput
	}
	data, err := io.ReadAll(io.LimitReader(f, runtimeconnector.MaxDocumentBytes+1))
	if err != nil || len(data) > runtimeconnector.MaxDocumentBytes {
		return nil, errInput
	}
	return data, nil
}

func write(root *os.Root, name string, data []byte) error {
	if !parents(root, name) {
		return errOutput
	}
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errOutput
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err != nil || closeErr != nil {
		if root.Remove(name) != nil {
			return errors.New("incomplete_output_cleanup_failed")
		}
		return errWrite
	}
	return nil
}
