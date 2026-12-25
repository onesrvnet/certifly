package gateway

import (
	"context"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/onesrvnet/certifly/cli/internal/tui"
)

const (
	// quickly is how long connecting may take before the screen for it shows.
	quickly = 300 * time.Millisecond
	// terminalWait is how long a question or a problem waits for a terminal to show it on. The
	// certifly command line opens its shell a moment after signing in.
	terminalWait = 5 * time.Second
	// guideLimit is how long the screen stays without the host being reached. certifly allows
	// further tries on one approval for as long.
	guideLimit = 15 * time.Minute
)

var (
	errNoTerminal = errors.New("no terminal to show this on")
	errLeft       = errors.New("the person left")
)

// guide connects the way to the host with the one terminal that shows it. The first terminal of
// a session takes it; everything else that the client opens only waits for the host.
type guide struct {
	mu    sync.Mutex
	taken bool
	// settled closes once it is known whether there is a terminal, which attended says.
	settled  chan struct{}
	attended bool

	updates chan tui.RouteUpdate
	answers chan bool
	// left closes when the person closed the screen.
	left chan struct{}
}

func newGuide() *guide {
	return &guide{settled: make(chan struct{}), updates: make(chan tui.RouteUpdate), answers: make(chan bool, 1), left: make(chan struct{})}
}

// take settles whether a terminal shows the way. Only the first caller decides that.
func (g *guide) take(terminal bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.taken {
		return false
	}
	g.taken, g.attended = true, terminal
	close(g.settled)
	return true
}

// tell changes what the terminal shows.
func (g *guide) tell(ctx context.Context, u tui.RouteUpdate) error {
	select {
	case g.updates <- u:
		return nil
	case <-g.left:
		return errLeft
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ask shows something that the person has to answer, once there is a terminal.
func (g *guide) ask(ctx context.Context, u tui.RouteUpdate) (bool, error) {
	timer := time.NewTimer(terminalWait)
	defer timer.Stop()
	select {
	case <-g.settled:
	case <-ctx.Done():
		return false, ctx.Err()
	case <-timer.C:
		g.take(false)
	}
	if !g.attended {
		return false, errNoTerminal
	}
	if err := g.tell(ctx, u); err != nil {
		return false, err
	}
	select {
	case yes := <-g.answers:
		return yes, nil
	case <-g.left:
		return false, errLeft
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// attend shows the way to the host on a terminal until the host is reached. It reports false
// when the person left or the client closed the channel, which is then done with. leaving runs
// before the client hears that it is over.
func (s *session) attend(ctx context.Context, ch ssh.Channel, requests <-chan *ssh.Request, in *pump, term *terminal, first tui.RouteUpdate, leaving func()) bool {
	g := s.guide
	term.use()
	waiting, cancel := context.WithTimeout(ctx, guideLimit)
	defer cancel()
	screen, settle := term.hold(requests, ch, cancel)
	defer settle()

	timer := time.NewTimer(quickly)
	defer timer.Stop()
	select {
	case <-s.ready:
		return true
	case next := <-g.updates:
		next.Gateway, next.Host, next.Login = orElse(next.Gateway, first.Gateway), orElse(next.Host, first.Host), orElse(next.Login, first.Login)
		first = next
	case <-timer.C:
	case <-waiting.Done():
		close(g.left)
		return false
	}

	reading, stopReading := context.WithCancel(waiting)
	screen.Input = lease{reading, in}
	left, problem, err := tui.ShowRoute(waiting, tui.RouteOptions{
		Screen: screen, Person: s.person.User.Name, First: first, Updates: g.updates, Done: s.ready,
		Answer: func(yes bool) { g.answers <- yes },
	})
	stopReading()
	if err == nil && !left {
		return true
	}
	if err != nil && waiting.Err() == nil {
		s.gateway.log.Error("the screen for connecting failed", "session", s.id, "error", err)
		problem = "The way to the host could not be shown."
	}
	settle()
	close(g.left)
	leaving()
	go ssh.DiscardRequests(requests)
	if problem == "" {
		exitWith(ch, 130)
		return false
	}
	if s.begun() {
		// So that certifly hears why it failed, not that the client went away.
		select {
		case <-s.ready:
		case <-ctx.Done():
		}
	}
	complain(ch, problem)
	exitWith(ch, 255)
	return false
}

// approve asks for the session the person picked, as often as they want to try, and then starts
// connecting.
func (s *session) approve(ctx, connecting context.Context, login, host string) {
	for {
		problem, err := s.request(ctx, login, host, func(started startedSession) {
			_ = s.guide.tell(ctx, tui.RouteUpdate{State: tui.RouteApproving, Gateway: started.GatewayName, Host: started.HostName, Login: started.Login, URL: started.Approval.URL, Code: started.Approval.UserCode})
		})
		if problem == "" {
			_ = s.guide.tell(ctx, tui.RouteUpdate{State: tui.RouteConnecting, Gateway: s.gatewayName, Host: s.host, Login: s.login})
			s.begin(connecting)
			return
		}
		if ctx.Err() != nil {
			return
		}
		s.gateway.log.Info("a session was not approved", "session", s.id, "error", err)
		if again, err := s.guide.ask(ctx, tui.RouteUpdate{State: tui.RouteFailed, Problem: problem}); err != nil || !again {
			return
		}
		s.abandon()
		s.id = ""
	}
}

func orElse(s, other string) string {
	if s == "" {
		return other
	}
	return s
}
