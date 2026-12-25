package gateway

import (
	"context"
	"io"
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

// choose shows the list of hosts and returns the one the person picks. It answers the client's
// requests itself and returns the terminal, for the host to get later.
func (s *session) choose(ctx context.Context, ch ssh.Channel, requests <-chan *ssh.Request, in *pump) (term *terminal, host, login string, ok bool) {
	leave := func(message string, code uint32) (*terminal, string, string, bool) {
		go ssh.DiscardRequests(requests)
		if message != "" {
			complain(ch, message)
		}
		exitWith(ch, code)
		return nil, "", "", false
	}
	if term, ok = gather(requests); !ok {
		return nil, "", "", false
	}
	term.use()
	if term.start.Type != "shell" || term.pty == nil {
		return leave(s.problem, 255)
	}

	hosts, err := s.gateway.api.hosts(ctx, s.key, s.source)
	if err != nil {
		return leave(startError(err), 255)
	}

	// While the person chooses and approves, only size changes and the end of the channel matter.
	waiting, cancel := context.WithCancel(ctx)
	defer cancel()
	screen, settle := term.hold(requests, ch, cancel)
	defer settle()

	reading, stopReading := context.WithCancel(waiting)
	screen.Input = lease{reading, in}
	var chosen bool
	host, login, chosen, err = tui.Pick(waiting, tui.PickOptions{Hosts: hosts, Person: s.person.User.Name, Screen: screen})
	stopReading()
	if err != nil {
		if waiting.Err() == nil {
			s.gateway.log.Error("the list of hosts failed", "error", err)
			settle()
			return leave("The list of hosts could not be shown.", 255)
		}
		return nil, "", "", false
	}
	if !chosen {
		settle()
		return leave("", 0)
	}

	return term, host, login, true
}
