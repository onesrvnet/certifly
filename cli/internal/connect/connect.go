// Package connect opens SSH connections to hosts through a certifly gateway.
//
// To show the progress on a screen of its own, ssh first signs in without a terminal, as the
// master of a shared connection. What it prints gives the approval link, and its questions (a
// passphrase, the PIN or touch of a YubiKey) come in through an askpass helper. The shell then
// opens on the finished connection.
package connect

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/config"
	"github.com/onesrvnet/certifly/cli/internal/safetext"
	"github.com/onesrvnet/certifly/cli/internal/sshbin"
)

// Target is a host behind a gateway and how to sign in there.
type Target struct {
	Gateway  *api.Gateway
	Host     string
	Login    string
	Identity string
}

// Problems that show before ssh runs.
var (
	ErrNoGateway      = errors.New("this host group has no gateway yet; an admin picks one in certifly")
	ErrGatewayNotUp   = errors.New("the gateway of this host group is not set up yet")
	errGatewayAddress = errors.New("the server sent an unusable gateway address")
)

// These values come from the server and end up in ssh's arguments and known_hosts.
var (
	safeHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.:_-]*[A-Za-z0-9])?$`)
	safeName = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9._-]*)$`)
)

// options are the arguments for every ssh run. The person's ssh config stays out, so nothing in
// it can change where the connection goes.
func (t Target) options() ([]string, error) {
	g := t.Gateway
	if g == nil {
		return nil, ErrNoGateway
	}
	if g.HostPublicKey == "" {
		return nil, ErrGatewayNotUp
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(g.HostPublicKey))
	if err != nil || !safeHost.MatchString(g.PublicHost) || g.PublicPort < 1 || g.PublicPort > 65535 {
		return nil, errGatewayAddress
	}
	if !safeName.MatchString(t.Host) || !safeName.MatchString(t.Login) {
		return nil, fmt.Errorf("cannot connect to %q as %q", t.Host, t.Login)
	}
	if err := os.MkdirAll(config.Dir(), 0o700); err != nil {
		return nil, err
	}
	// One file per gateway, so that two connections at once cannot mix them up.
	known := filepath.Join(config.Dir(), "gateway_"+strings.NewReplacer(":", "_").Replace(g.PublicHost)+"_"+strconv.Itoa(g.PublicPort))
	line := knownhosts.Line([]string{net.JoinHostPort(g.PublicHost, strconv.Itoa(g.PublicPort))}, key)
	if err := config.WriteFileAtomic(known, []byte(line+"\n"), 0o600); err != nil {
		return nil, err
	}
	return []string{
		"-F", "none", "-p", strconv.Itoa(g.PublicPort), "-l", t.Login + "+" + t.Host, "-i", t.Identity,
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", `UserKnownHostsFile="` + known + `"`, "-o", "GlobalKnownHostsFile=none",
		"-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30", "-o", "SendEnv=LANG LC_*",
	}, nil
}

// Direct is a plain ssh run for the terminal, for scripts and systems without shared connections.
func (t Target) Direct(command ...string) (*exec.Cmd, error) {
	opts, err := t.options()
	if err != nil {
		return nil, err
	}
	args := append(opts, "--", t.Gateway.PublicHost)
	return sshbin.Command("ssh", append(args, command...)...), nil
}

// Supported reports whether ssh can share a connection here, which the progress screen needs.
func Supported() bool { return runtime.GOOS != "windows" }

// Stage is how far a connection is.
type Stage int

const (
	// Dialing: on the way to the gateway.
	Dialing Stage = iota
	// SigningIn: the gateway answered and wants the key.
	SigningIn
	// Approving: the key was accepted and the person is asked in the browser.
	Approving
	// Ready: the shell can open.
	Ready
)

// Event is a change to show. Err ends the attempt.
type Event struct {
	Stage Stage
	// URL and Code are set once an approval is needed.
	URL, Code string
	// Ask is a question from ssh, for as long as Ask.Done is open.
	Ask *Question
	Err error
}

// Conn is a connection on its way or open.
type Conn struct {
	events <-chan Event
	over   <-chan struct{}
	target Target
	socket string
	stop   context.CancelFunc
	done   chan struct{}
}

// Open starts signing in. The caller reads Next until Ready or an error, and calls Close at the end.
func Open(ctx context.Context, t Target) (*Conn, error) {
	opts, err := t.options()
	if err != nil {
		return nil, err
	}
	dir, err := socketDir()
	if err != nil {
		return nil, err
	}
	ctx, stop := context.WithCancel(ctx)
	fail := func(err error) (*Conn, error) {
		stop()
		os.RemoveAll(dir)
		return nil, err
	}
	events := make(chan Event, 32)
	c := &Conn{events: events, over: ctx.Done(), target: t, socket: filepath.Join(dir, "c"), stop: stop, done: make(chan struct{})}
	send := func(e Event) {
		select {
		case events <- e:
		case <-ctx.Done():
		}
	}
	askEnv, err := serveAskpass(ctx, filepath.Join(dir, "a"), func(q *Question) { send(Event{Stage: SigningIn, Ask: q}) })
	if err != nil {
		return fail(err)
	}
	args := append(opts, "-v", "-N", "-M", "-S", c.socket, "-o", "ControlPersist=no", "--", t.Gateway.PublicHost)
	cmd := sshbin.Command("ssh", args...)
	cmd.Env = append(os.Environ(), askEnv...)
	detach(cmd)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fail(err)
	}
	if err := cmd.Start(); err != nil {
		return fail(err)
	}
	go func() {
		<-ctx.Done()
		_ = cmd.Process.Kill()
	}()
	go func() {
		defer close(c.done)
		defer os.RemoveAll(dir)
		defer stop()
		said, ready := follow(stderr, func(e Event) {
			if e.Stage == Ready {
				e.Err = c.awaitSocket(ctx)
			}
			send(e)
		})
		err := cmd.Wait()
		if !ready && ctx.Err() == nil {
			send(Event{Err: explain(said, err)})
		}
	}()
	return c, nil
}

// Next waits for the next change; ok is false once the connection is closed.
func (c *Conn) Next() (e Event, ok bool) {
	select {
	case e = <-c.events:
		return e, true
	case <-c.over:
	}
	// The last event may have come together with the end.
	select {
	case e = <-c.events:
		return e, true
	default:
		return Event{}, false
	}
}

// awaitSocket waits until the shared connection takes sessions, right after signing in.
func (c *Conn) awaitSocket(ctx context.Context) error {
	for range 50 {
		if sshbin.Command("ssh", "-F", "none", "-S", c.socket, "-O", "check", "x").Run() == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return errors.New("ssh signed in but did not share the connection")
}

// Shell is the ssh run that opens the shell on the finished connection.
func (c *Conn) Shell() *exec.Cmd {
	// If the connection is gone, ssh would quietly open a new one; the proxy command prevents that.
	return sshbin.Command("ssh", "-F", "none", "-S", c.socket, "-o", "ControlMaster=no", "-o", "ProxyCommand=false", "-o", "LogLevel=ERROR",
		"-o", "SendEnv=LANG LC_*", "-t", "-l", c.target.Login+"+"+c.target.Host, "--", c.target.Gateway.PublicHost)
}

// Close ends the connection and removes its files.
func (c *Conn) Close() {
	c.stop()
	select {
	case <-c.done:
	case <-time.After(3 * time.Second):
	}
}

var codeLine = regexp.MustCompile(`^Code\s+([A-Z0-9]{4}-[A-Z0-9]{4})$`)

// follow reads what `ssh -v` prints and reports the stages. It returns the lines meant for the
// person, and whether the connection became ready.
func follow(r io.Reader, send func(Event)) (said []string, ready bool) {
	lines := bufio.NewScanner(r)
	link := ""
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if debug, ok := strings.CutPrefix(line, "debug1: "); ok {
			switch {
			case strings.HasPrefix(debug, "Connection established"):
				send(Event{Stage: SigningIn})
			case strings.HasPrefix(debug, "Entering interactive session"):
				ready = true
				send(Event{Stage: Ready})
			}
			continue
		}
		line = safetext.Clean(line)
		if line == "" || strings.HasPrefix(line, "Authenticated to ") || strings.HasPrefix(line, "OpenSSH_") {
			continue
		}
		if strings.HasPrefix(line, "https://") || strings.HasPrefix(line, "http://") {
			link = line
			continue
		}
		if code := codeLine.FindStringSubmatch(line); code != nil && link != "" {
			send(Event{Stage: Approving, URL: link, Code: code[1]})
			continue
		}
		if len(said) < 50 {
			said = append(said, line)
		}
	}
	// A very long line stops the scanner; ssh must still be able to write.
	_, _ = io.Copy(io.Discard, r)
	return said, ready
}

// explain picks the line that says best why ssh gave up: the gateway's own words, else ssh's last.
func explain(said []string, err error) error {
	for _, line := range said {
		if text, ok := strings.CutPrefix(line, "certifly: "); ok {
			return errors.New(text)
		}
	}
	for _, line := range said {
		if strings.Contains(line, "Host key verification failed") {
			return errors.New("the gateway shows a different host key than certifly knows; ask an admin before you connect")
		}
	}
	if len(said) > 0 {
		return errors.New(said[len(said)-1])
	}
	if err != nil {
		return fmt.Errorf("ssh: %w", err)
	}
	return errors.New("ssh ended before it was signed in")
}

// socketDir makes a private folder with a path short enough for a socket: ssh adds 17 characters
// to its name and systems allow about 104 in all.
func socketDir() (string, error) {
	base := ""
	if len(os.TempDir()) > 60 {
		base = "/tmp"
	}
	return os.MkdirTemp(base, "cfly")
}
