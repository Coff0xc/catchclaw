// Command catchclaw-runtime hosts the governed evidence and review boundary.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeapi"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "catchclaw-runtime:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("catchclaw-runtime", flag.ContinueOnError)
	flags.SetOutput(stderr)
	config := flags.String("config", "", "operator-controlled runtime configuration file")
	state := flags.String("state", "", "existing private runtime state directory")
	listen := flags.String("listen", "127.0.0.1:8080", "numeric loopback IP and port (0 selects a free port)")
	init := flags.String("init-demo", "", "create a new synthetic exercise directory with local credentials")
	exercise := flags.String("exercise-demo", "", "run the local synthetic HTTP exercise in a new directory")
	serveDemo := flags.String("serve-demo", "", "seed a new private synthetic exercise and serve its interactive runtime desk")
	field := flags.String("init-field", "", "provision a new operator-authorized field workspace")
	registration := flags.String("registration", "", "explicit operator field registration JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if *field != "" || *registration != "" {
		mixed := false
		flags.Visit(func(f *flag.Flag) {
			if f.Name != "init-field" && f.Name != "registration" {
				mixed = true
			}
		})
		if *field == "" || *registration == "" || mixed {
			return errors.New("choose --init-field DIR --registration FILE independently")
		}
		result, err := runtimeapi.ProvisionField(*field, *registration, time.Now())
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(result)
	}
	if *init != "" || *exercise != "" {
		if *init != "" && *exercise != "" || *serveDemo != "" || *config != "" || *state != "" || *listen != "127.0.0.1:8080" {
			return errors.New("choose one synthetic exercise or a runtime service")
		}
		if *init != "" {
			if _, err := runtimeapi.CreateDemo(*init, time.Now()); err != nil {
				return err
			}
			return json.NewEncoder(stdout).Encode(struct {
				Config string `json:"config"`
				State  string `json:"state"`
				Mode   string `json:"mode"`
			}{filepath.Join(*init, "config.json"), filepath.Join(*init, "state"), "synthetic"})
		}
		result, err := runtimeapi.ExerciseDemo(ctx, *exercise)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}
	if *serveDemo != "" {
		mixed := false
		explicitListen := false
		flags.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "serve-demo":
			case "listen":
				explicitListen = true
			default:
				mixed = true
			}
		})
		if mixed {
			return errors.New("choose --serve-demo DIR with optional --listen independently")
		}
		if !explicitListen {
			*listen = "127.0.0.1:0"
		}
		*config = filepath.Join(*serveDemo, "config.json")
		*state = filepath.Join(*serveDemo, "state")
	}
	if *config == "" || *state == "" {
		return errors.New("use --config FILE --state DIR, --serve-demo DIR, --init-demo DIR, --exercise-demo DIR or --init-field DIR --registration FILE")
	}
	listener, err := runtimeapi.ListenLocal(*listen)
	if err != nil {
		return err
	}
	if *serveDemo != "" {
		// Validate/bind the local address before creating state, then use the
		// same real, restart-verified exercise as the offline demo command.
		if _, err := runtimeapi.ExerciseDemo(ctx, *serveDemo); err != nil {
			_ = listener.Close()
			return err
		}
	}
	service, err := runtimeapi.Open(*state, *config)
	if err != nil {
		_ = listener.Close()
		return err
	}
	defer service.Close()
	server := runtimeapi.HTTPServer(service)
	if _, err := fmt.Fprintf(stdout, "CatchClaw runtime: http://%s/healthz\n", listener.Addr().String()); err != nil {
		_ = listener.Close()
		return err
	}
	if *serveDemo != "" {
		if _, err := fmt.Fprintf(stdout, "Runtime desk / 实时工作台: http://%s/runtime/\nConsumer / 消费者: reviewer-demo, generation / 代次: 1\nPrivate credential file / 私有凭据: %s\n", listener.Addr().String(), filepath.Join(*serveDemo, "demo-credentials.json")); err != nil {
			_ = listener.Close()
			return err
		}
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := server.Shutdown(shutdownContext)
		if err != nil {
			_ = server.Close()
		}
		serveErr := <-done
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
		return errors.Join(err, serveErr)
	}
}
