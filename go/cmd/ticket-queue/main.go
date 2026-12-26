// Command ticket-queue exercises a private, synthetic outbox. The only
// recipient is the separate local receiver file in the exercise directory.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type command struct {
	action, state, scenario, approval, grant, request, stop, delivery, recipient, reply string
	handoff                                                                             string
	at                                                                                  time.Time
	limit                                                                               int
	missing                                                                             bool
}

func parse(args []string, log io.Writer) (command, error) {
	var c command
	set := flag.NewFlagSet("ticket-queue", flag.ContinueOnError)
	set.SetOutput(log)
	set.StringVar(&c.state, "state", "", "Private exercise directory / 本机演练目录")
	set.StringVar(&c.action, "action", "", "init, prepare, approve, send, callback, timeout, reconcile, pause, resume, revoke, rollback, status")
	at := set.String("at", "", "Synthetic UTC clock, e.g. 2026-12-20T12:55:20Z / 合成时间")
	set.BoolVar(&c.missing, "unassigned", false, "Init without the secondary owner / 缺少次部署负责人")
	set.StringVar(&c.scenario, "scenario", "default", "Built-in ticket exercise, e.g. default, duplicate, rollback, paired / 工单样例")
	set.StringVar(&c.handoff, "handoff", "", "Compare the workbench reference with the original three deployments / 核对三部署交接引用")
	set.StringVar(&c.approval, "approval", "", "Registered synthetic approval file / 独立批准文件")
	set.StringVar(&c.grant, "approval-id", "", "Approval to revoke / 撤销的批准编号")
	set.StringVar(&c.request, "request", "", "Stable send request ID / 派发请求编号")
	set.IntVar(&c.limit, "limit", 1, "Maximum assignments, 1 or 2 / 本批上限")
	set.StringVar(&c.stop, "stop", "", "Interrupt before or after receipt / 中断点 before 或 after")
	set.StringVar(&c.delivery, "delivery", "", "Exact delivery ID / 交付编号")
	set.StringVar(&c.recipient, "recipient", "", "Current recipient / 当前接收方")
	set.StringVar(&c.reply, "reply", "", "Synthetic owner response, accept, reject or absent / 负责人回复")
	if err := set.Parse(args); err != nil {
		return c, err
	}
	flags, ok := map[string]string{
		"init": "unassigned", "status": "", "prepare": "at scenario limit handoff", "approve": "at approval", "send": "at request limit stop",
		"callback": "at delivery recipient reply", "timeout": "at", "pause": "at", "resume": "at", "reconcile": "at", "rollback": "at", "revoke": "at approval-id",
	}[c.action]
	if !ok || c.state == "" || set.NArg() != 0 {
		return c, errors.New("choose --state and --action, see --help")
	}
	allowed := " state action " + flags + " "
	set.Visit(func(f *flag.Flag) {
		if !strings.Contains(allowed, " "+f.Name+" ") || f.Name == "handoff" && (c.handoff == "" || c.scenario != "default") {
			ok = false
		}
	})
	if !ok {
		return c, errors.New("option does not belong to the selected action")
	}
	if c.action != "init" && c.action != "status" {
		t, err := time.Parse(time.RFC3339, *at)
		if err != nil || t.Location() != time.UTC {
			return c, errors.New("provide --at in UTC with a Z suffix")
		}
		c.at = t
	}
	return c, nil
}

func run(args []string, out, log io.Writer) (err error) {
	c, err := parse(args, log)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	var q *ticket.Queue
	if c.action == "init" {
		q, err = ticket.CreateQueue(c.state, directory(c.missing))
	} else {
		q, err = ticket.OpenQueue(c.state)
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, q.Close()) }()
	if err = c.apply(q); err != nil {
		return err
	}
	v, err := q.View()
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if c.action == "status" {
		return encoder.Encode(v)
	}
	return encoder.Encode(summarize(v))
}

func (c command) apply(q *ticket.Queue) error {
	switch c.action {
	case "init", "status":
		return nil
	case "prepare":
		raw, r, err := localReview(c.scenario)
		if err != nil {
			return err
		}
		if c.handoff != "" {
			ref, err := readLocalInput(c.handoff, ticket.MaxHandoffBytes)
			if err != nil {
				return errors.New("provide one synthetic --handoff reference file")
			}
			return q.PrepareWorkspace(c.at, raw, r, c.limit, ref)
		}
		return q.Prepare(c.at, raw, r, c.limit)
	case "approve":
		a, err := readApproval(c.approval)
		if err != nil {
			return err
		}
		return q.Approve(c.at, a)
	case "send":
		return q.Send(c.at, c.request, c.limit, c.stop)
	case "callback":
		return q.Callback(c.at, c.delivery, c.recipient, c.reply)
	default:
		return q.Control(c.at, c.action, c.grant)
	}
}

func readApproval(path string) (ticket.QueueApproval, error) {
	raw, err := readLocalInput(path, 16<<10)
	if err != nil {
		return ticket.QueueApproval{}, errors.New("provide one registered synthetic --approval file")
	}
	return ticket.ParseQueueApproval(raw)
}

func readLocalInput(path string, limit int64) ([]byte, error) {
	invalid := errors.New("expected one bounded regular file")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil, invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, invalid
	}
	return raw, nil
}

type progress struct {
	Deployment string `json:"deployment"`
	Round      uint64 `json:"round"`
	Review     string `json:"review"`
	Handoff    string `json:"handoff"`
	Recipient  string `json:"recipient,omitempty"`
	Delivery   string `json:"delivery_id,omitempty"`
}

type summary struct {
	Paused    bool       `json:"paused"`
	Retired   bool       `json:"retired"`
	Transfers int        `json:"receiver_transfers"`
	Recorded  int        `json:"recorded_receipts"`
	Events    int        `json:"history_entries"`
	Rows      []progress `json:"deployments"`
}

func summarize(v ticket.QueueView) summary {
	s := summary{Paused: v.Paused, Retired: v.Retired, Transfers: v.Transfers, Recorded: v.Recorded, Events: len(v.History), Rows: []progress{}}
	for _, i := range v.Items {
		if i.Status == "superseded" {
			continue
		}
		s.Rows = append(s.Rows, progress{Deployment: i.Assignment.DeploymentID, Round: i.Assignment.Round, Review: i.Review.State, Handoff: i.Status, Recipient: i.Recipient, Delivery: i.DeliveryID})
	}
	return s
}
