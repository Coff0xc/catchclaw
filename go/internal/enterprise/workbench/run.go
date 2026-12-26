package workbench

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"time"
)

// Run serves the standalone application and the existing risk workbench command.
func Run(args []string, output, diagnostics io.Writer) error {
	if len(args) > 0 && args[0] == "--recovery" {
		return RunRecovery(args[1:], output, diagnostics)
	}
	if len(args) > 0 && args[0] == "--audit-receipt" {
		return auditReceiptCommand(args[1:], output)
	}
	set := flag.NewFlagSet("risk workbench", flag.ContinueOnError)
	set.SetOutput(diagnostics)
	dir := set.String("reports", "", "Open a read-only manifest directory instead of an interactive session")
	check := set.Bool("check", false, "Print the normalized case workspace as JSON")
	open := set.Bool("open", false, "Open the local workbench in your default browser")
	port := set.Int("port", 0, "Loopback port (0 selects a free port)")
	state := set.String("state", "", "Optional local data directory (default keeps data in memory)")
	queue := set.String("ticket-queue", "", "Read-only comparison with an initialized local synthetic ticket queue / 核对本机合成发件箱")
	policy := set.String("access", "", "Path to a scoped local access policy")
	initPath := set.String("init-access", "", "Create a new example access policy and print temporary tokens once")
	ownerDemo := set.String("owner-demo", "", "With --init-access only, register support-mcp for local protected receipt / 仅在初始化时登记本机合成签收")
	tenant := set.String("tenant", "example-enterprise", "Tenant for --init-access")
	region := set.String("region", "eu-demo", "Region for --init-access")
	environment := set.String("environment", "prod-sim", "Environment for --init-access")
	moduleName := set.String("analyze", "", analysisHelp())
	input := set.String("input", "", "Read and evaluate this synthetic analysis input")
	scenario := set.String("scenario", "", "Print the built-in synthetic input for one --analyze scenario")
	if err := set.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if set.NArg() != 0 || *port < 0 || *port > 65535 {
		return errors.New("risk workbench accepts a port in [0,65535] and no positional arguments")
	}
	if *open && (*initPath != "" || *check) {
		return errors.New("--open requires a browser session")
	}
	ownerSetup := false
	set.Visit(func(f *flag.Flag) { ownerSetup = ownerSetup || f.Name == "owner-demo" })
	if ownerSetup && (*initPath == "" || *ownerDemo != ownerDemoSubject) {
		return errors.New("--owner-demo support-mcp requires --init-access")
	}
	if err := validateTicketDirectories(set, *state, *queue, *initPath, *dir); err != nil {
		return err
	}
	analyzing, invalid := false, false
	set.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "analyze", "input", "scenario":
			analyzing = true
			invalid = invalid || f.Value.String() == ""
		default:
			invalid = true
		}
	})
	if analyzing {
		if invalid || *moduleName == "" || (*input != "" && *scenario != "") {
			return errors.New("use --analyze MODULE with either --input FILE or --scenario NAME or neither")
		}
		if *scenario != "" {
			return printScenario(*moduleName, *scenario, output)
		}
		return analyzeFile(*moduleName, *input, output)
	}
	if *initPath != "" {
		if *policy != "" || *dir != "" || *state != "" || *check || *port != 0 {
			return errors.New("--init-access must run separately")
		}
		scope := boundary{*tenant, *region, *environment}
		if ownerSetup {
			return initializePolicy(*initPath, scope, output, true)
		}
		return initializeAccess(*initPath, scope, output)
	}
	flags := false
	set.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "tenant", "region", "environment":
			flags = true
		}
	})
	if flags {
		return errors.New("--tenant, --region and --environment configure --init-access only")
	}
	if *dir == "" {
		if *check {
			return errors.New("--check requires --reports")
		}
		s, err := newSession(*state, *policy)
		if err != nil {
			return err
		}
		if *queue != "" {
			if err := s.attachTicketQueue(*queue); err != nil {
				if s.ticketQueue == nil {
					return errors.Join(err, s.close())
				}
				_, _ = fmt.Fprintln(diagnostics, "Ticket queue unavailable. Check the registered exercise and restart. / 本机发件箱不可用，请核对后重启。")
			}
		}
		return errors.Join(serveRiskWorkbench(s.handler, *port, output, s.schedule, *open, diagnostics), s.close())
	}
	if *state != "" || *policy != "" {
		return errors.New("--reports is a separate read-only mode without state or access options")
	}
	w, err := Load(*dir)
	if err != nil {
		return err
	}
	if *check {
		return json.NewEncoder(output).Encode(w.Check())
	}
	return serveRiskWorkbench(w.Handler, *port, output, nil, *open, diagnostics)
}

func serveRiskWorkbench(handler func(string) http.Handler, port int, output io.Writer, background func(context.Context) func(), open bool, diagnostics io.Writer) error {
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer listener.Close()
	host := listener.Addr().String()
	if _, err := fmt.Fprintf(output, "CatchClaw workbench: http://%s/\n", host); err != nil {
		return err
	}
	server := &http.Server{Handler: handler(host), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if background != nil {
		finish := background(ctx)
		defer finish()
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	if open {
		if err := launchBrowser(runtime.GOOS, listener.Addr()); err != nil {
			_, _ = fmt.Fprintln(diagnostics, "Open the printed loopback URL in your browser. The system launcher was unavailable.")
		}
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			return err
		}
		return nil
	}
}
