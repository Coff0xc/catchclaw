// Command catchclaw-runtime-connector reads operator-approved local exports.
// Offline conversion writes a new file; watch mode delivers to a local intake.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
)

const usage = "catchclaw-runtime-connector --policy FILE --registration FILE --input OTLP.json --output NEW.json\ncatchclaw-runtime-connector --asset-catalog --policy FILE --registration FILE --input CATALOG.json --output NEW.json\ncatchclaw-runtime-connector --watch WORKSPACE [--once]\nUse local paths relative to the current directory. Watch mode requires an operator-bound loopback intake."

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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = dispatch(ctx, root, os.Args[1:], os.Stdout, time.Now)
	stop()
	_ = root.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func dispatch(ctx context.Context, root *os.Root, args []string, out io.Writer, clock func() time.Time) error {
	for _, arg := range args {
		if arg == "--watch" || strings.HasPrefix(arg, "--watch=") {
			return watch(ctx, root, args, out, clock)
		}
	}
	return run(root, args, out, clock)
}

func watch(ctx context.Context, root *os.Root, args []string, out io.Writer, clock func() time.Time) error {
	flags := flag.NewFlagSet("catchclaw-runtime-connector", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var workspace string
	var once bool
	flags.Func("watch", "", func(value string) error {
		if workspace != "" || value == "" {
			return errOptions
		}
		workspace = value
		return nil
	})
	flags.BoolFunc("once", "", func(value string) error {
		if once || value != "true" {
			return errOptions
		}
		once = true
		return nil
	})
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !local(workspace) {
		return errOptions
	}
	if !parents(root, workspace) {
		return errInput
	}
	info, err := root.Lstat(workspace)
	if err != nil || !info.IsDir() {
		return errInput
	}
	child, err := root.OpenRoot(workspace)
	if err != nil {
		return errInput
	}
	defer child.Close()
	current, err := child.Stat(".")
	if err != nil || !os.SameFile(info, current) {
		return errInput
	}
	spool, err := runtimeconnector.OpenSpool(child, clock)
	if err != nil {
		return err
	}
	defer spool.Close()
	encoder := json.NewEncoder(out)
	var previous runtimeconnector.SpoolProgress
	for {
		progress, err := spool.Step(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if progress != previous || once {
			if err := encoder.Encode(progress); err != nil {
				return errWrite
			}
			previous = progress
		}
		if once {
			switch progress.Code {
			case "accepted", "replayed", "waiting_registration", "waiting_export":
				return nil
			default:
				return errors.New("spool_held")
			}
		}
		timer := time.NewTimer(spool.Interval())
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func run(root *os.Root, args []string, out io.Writer, clock func() time.Time) error {
	flags := flag.NewFlagSet("catchclaw-runtime-connector", flag.ContinueOnError)
	// Flag and filesystem diagnostics can echo supplied names or values.
	flags.SetOutput(io.Discard)
	var names [4]string
	var assetCatalog bool
	flags.BoolFunc("asset-catalog", "", func(value string) error {
		if assetCatalog || value != "true" {
			return errOptions
		}
		assetCatalog = true
		return nil
	})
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
	flagCount := len(names)
	if assetCatalog {
		flagCount++
	}
	if flags.NArg() != 0 || flags.NFlag() != flagCount {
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
	if assetCatalog {
		return convertAssetCatalog(root, names, policy, registration, out, clock)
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
