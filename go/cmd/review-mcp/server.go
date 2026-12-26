package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

const (
	maxFrame    = 32 << 10
	maxMessages = 1024
	queueDepth  = 8
)

const cancellation = "notifications/cancelled" //nolint:misspell // Wire spelling in both published MCP versions.

type operation struct {
	request request
	ctx     context.Context
	cancel  context.CancelFunc
}

// All outbound frames and pending request IDs share the same lock. A
// canceled read cannot publish a delayed result or cancel a reused ID.
type stream struct {
	mu     sync.Mutex
	out    io.Writer
	jobs   chan *operation
	active map[any]*operation
	failed bool
}

func (s *stream) write(reply response) {
	if s.failed {
		return
	}
	raw, err := json.Marshal(reply)
	if err != nil || len(raw) > maxFrame {
		s.failed = true
		return
	}
	raw = append(raw, '\n')
	n, err := s.out.Write(raw)
	s.failed = err != nil || n != len(raw)
}

func (s *stream) handle(p *protocol, line []byte) bool {
	r, reply := parse(line)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case reply.Error != nil:
		s.write(reply)
	case r.id == nil:
		if r.method == "notifications/initialized" {
			p.initialized(r)
		}
		if r.method == cancellation && only(r.params, "requestId", "reason", "_meta") {
			id := requestID(r.params["requestId"])
			if job := s.active[id]; job != nil {
				job.cancel()
				delete(s.active, id)
			}
		}
	case s.active[r.id] != nil:
		s.write(invalidRequest())
	default:
		if reply = p.route(r); reply.JSONRPC != "" {
			s.write(reply)
			break
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		job := &operation{request: r, ctx: ctx, cancel: cancel}
		select {
		case s.jobs <- job:
			s.active[r.id] = job
		default:
			cancel()
			s.write(failure(r.id, -32603, "Resource busy"))
		}
	}
	return !s.failed
}

func (s *stream) process(version string, read func(context.Context) (summary, bool)) {
	for job := range s.jobs {
		r := job.request
		var result summary
		var ok bool
		if job.ctx.Err() == nil {
			result, ok = read(job.ctx)
		}
		s.mu.Lock()
		if s.active[r.id] == job {
			delete(s.active, r.id)
			if job.ctx.Err() != nil {
				s.write(failure(r.id, -32603, "Read timed out"))
			} else {
				s.write(resource(version, r, result, ok))
			}
		}
		job.cancel()
		s.mu.Unlock()
	}
}

// A single bounded queue serializes expensive replays while stdin remains
// available for cancellation. EOF drains accepted messages. An oversized or
// incomplete frame is terminal, so its suffix can never become a request.
func serve(in io.Reader, out io.Writer, version string, read func(context.Context) (summary, bool)) bool {
	p := protocol{version: version, seen: map[any]bool{}}
	s := stream{out: out, jobs: make(chan *operation, queueDepth), active: map[any]*operation{}}
	done := make(chan struct{})
	go func() { defer close(done); s.process(version, read) }()
	input := bufio.NewReaderSize(in, maxFrame+2)
	clean := false
	for i := 0; ; i++ {
		line, err := input.ReadSlice('\n')
		if errors.Is(err, io.EOF) && len(line) == 0 {
			clean = true
			break
		}
		if err != nil || i >= maxMessages || len(line) > maxFrame+1 {
			s.mu.Lock()
			for id, job := range s.active {
				job.cancel()
				delete(s.active, id)
			}
			s.write(invalidRequest())
			s.mu.Unlock()
			break
		}
		if !s.handle(&p, line[:len(line)-1]) {
			break
		}
	}
	close(s.jobs)
	<-done
	return clean && !s.failed
}
