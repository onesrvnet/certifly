package gateway

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/onesrvnet/certifly/cli/internal/tui"
)

// pump reads what the person types and hands it to one reader after the other: the list of
// hosts, the wait for the approval, then the host. Without it, the list would swallow the
// first key typed after it closed.
type pump struct {
	data    chan []byte
	stopped chan struct{}
	stop    func()
	rest    []byte
}

func newPump(from io.Reader) *pump {
	p := &pump{data: make(chan []byte), stopped: make(chan struct{})}
	p.stop = sync.OnceFunc(func() { close(p.stopped) })
	go func() {
		defer close(p.data)
		for {
			buf := make([]byte, readBytes)
			n, err := from.Read(buf)
			if n > 0 {
				select {
				case p.data <- buf[:n]:
				case <-p.stopped:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return p
}

func (p *pump) Read(b []byte) (int, error) { return p.read(context.Background(), b) }

func (p *pump) read(ctx context.Context, b []byte) (int, error) {
	if ctx.Err() != nil {
		return 0, io.EOF
	}
	if len(p.rest) == 0 {
		select {
		case <-ctx.Done():
			return 0, io.EOF
		case data, ok := <-p.data:
			if !ok {
				return 0, io.EOF
			}
			p.rest = data
		}
	}
	n := copy(b, p.rest)
	p.rest = p.rest[n:]
	return n, nil
}

// lease reads from the pump until ctx ends.
type lease struct {
	ctx context.Context
	p   *pump
}

func (l lease) Read(b []byte) (int, error) { return l.p.read(l.ctx, b) }

// choose shows the list of hosts and connects to the one the person picks. It answers the
// client's requests itself and returns them for the host to get later.
func (s *session) choose(ctx context.Context, ch ssh.Channel, requests <-chan *ssh.Request, in *pump) (before []*ssh.Request, ok bool) {
	leave := func(message string, code uint32) ([]*ssh.Request, bool) {
		go ssh.DiscardRequests(requests)
		if message != "" {
			complain(ch, message)
		}
		exitWith(ch, code)
		return nil, false
	}
	var pty *ptyRequest
	environment := []string{}
	for shell := false; !shell; {
		req, open := <-requests
		if !open {
			return nil, false
		}
		reply := false
		switch req.Type {
		case "pty-req":
			var p ptyRequest
			if reply = pty == nil && ssh.Unmarshal(req.Payload, &p) == nil; reply {
				pty = &p
			}
		case "env":
			var v struct{ Name, Value string }
			// The host decides itself which of these it takes.
			if ssh.Unmarshal(req.Payload, &v) == nil && len(before) < 100 {
				reply = true
				before = append(before, &ssh.Request{Type: "env", Payload: req.Payload})
				if v.Name == "COLORTERM" || v.Name == "NO_COLOR" {
					environment = append(environment, v.Name+"="+v.Value)
				}
			}
		case "window-change":
			var w windowChange
			if pty != nil && ssh.Unmarshal(req.Payload, &w) == nil {
				pty.Cols, pty.Rows, pty.Width, pty.Height = w.Cols, w.Rows, w.Width, w.Height
			}
		case "shell", "exec", "subsystem":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			if req.Type != "shell" || pty == nil {
				return leave(s.problem, 255)
			}
			before = append(before, &ssh.Request{Type: "shell"})
			shell = true
			continue
		}
		if req.WantReply {
			_ = req.Reply(reply, nil)
		}
	}

	hosts, err := s.gateway.api.hosts(ctx, s.key, s.source)
	if err != nil {
		return leave(startError(err), 255)
	}

	// While the person chooses and approves, only size changes and the end of the channel matter.
	waiting, cancel := context.WithCancel(ctx)
	defer cancel()
	resized := make(chan [2]int, 1)
	settled, watching := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watching)
		for {
			select {
			case <-settled:
				return
			case req, open := <-requests:
				if !open {
					cancel()
					return
				}
				var w windowChange
				if req.Type == "window-change" && ssh.Unmarshal(req.Payload, &w) == nil {
					pty.Cols, pty.Rows, pty.Width, pty.Height = w.Cols, w.Rows, w.Width, w.Height
					// Only the newest size counts.
					select {
					case <-resized:
					default:
					}
					resized <- [2]int{int(orDefault(w.Cols, 80)), int(orDefault(w.Rows, 24))}
				}
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	}()
	settle := sync.OnceFunc(func() { close(settled); <-watching })
	defer settle()

	reading, stopReading := context.WithCancel(waiting)
	host, login, chosen, err := tui.Pick(waiting, tui.PickOptions{
		Hosts: hosts, Person: s.person.User.Name, Input: lease{reading, in}, Output: ch,
		Env:   append(environment, "TERM="+pty.Term),
		Width: int(orDefault(pty.Cols, 80)), Height: int(orDefault(pty.Rows, 24)), Resized: resized,
	})
	stopReading()
	if err != nil {
		if waiting.Err() == nil {
			s.gateway.log.Error("the list of hosts failed", "error", err)
			settle()
			return leave("The list of hosts could not be shown.", 255)
		}
		return nil, false
	}
	if !chosen {
		settle()
		return leave("", 0)
	}

	// Ctrl+C gives up waiting for the approval.
	approving, stopApproving := context.WithCancel(waiting)
	typed := make(chan struct{})
	go func() {
		defer close(typed)
		buf := make([]byte, 64)
		for {
			n, err := in.read(approving, buf)
			if err != nil {
				return
			}
			if strings.ContainsRune(string(buf[:n]), 3) {
				stopApproving()
				return
			}
		}
	}()
	problem, err := s.request(approving, login, host, func(text string) { _, _ = io.WriteString(ch, strings.ReplaceAll(text, "\n", "\r\n")) })
	gaveUp := errors.Is(err, context.Canceled)
	stopApproving()
	<-typed
	settle()
	if gaveUp {
		if ctx.Err() == nil {
			s.abandon()
		}
		return leave("", 255)
	}
	if problem != "" {
		return leave(problem, 255)
	}
	if !s.begin(ctx) {
		return nil, false
	}
	return append([]*ssh.Request{{Type: "pty-req", Payload: ssh.Marshal(*pty)}}, before...), true
}
