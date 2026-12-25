package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/safetext"
)

const (
	// loginGrace is how long a client may take to prove its key, touching a YubiKey included.
	loginGrace = 2 * time.Minute
	// maxPending bounds connections that have not signed in yet, in all and per address.
	maxPending          = 256
	maxPendingPerSource = 20
	// unreachableLimit is how long certifly may be silent before the gateway closes everything:
	// it can no longer learn that someone lost their access. certifly itself counts the sessions
	// as lost after the same time.
	unreachableLimit = 5 * time.Minute
	keepaliveEvery   = 30 * time.Second
	stopPatience     = 45 * time.Second
)

var defaultSyncInterval = 5 * time.Second

// Config is what the gateway is started with.
type Config struct {
	Server string
	// Token is the setup token. It is only needed for the first start.
	Token    string
	Listen   string
	StateDir string
	Version  string
	// AllowHTTP permits plain http to certifly, for tests.
	AllowHTTP bool
	Log       *slog.Logger
}

// Gateway is a gateway that certifly knows.
type Gateway struct {
	api     *certifly
	hostKey ssh.Signer
	server  string
	version string
	log     *slog.Logger

	mu       sync.Mutex
	sessions map[*session]struct{}
	pending  map[string]int
	waiting  int
	failures map[string]*failures
	stopping bool
	open     sync.WaitGroup

	// signIns ends when the gateway stops, and with it everyone who has not signed in yet.
	signIns     context.Context
	stopSignIns context.CancelFunc
}

// Setup loads the gateway's keys and registers it with certifly when the token is a new one.
// It waits for certifly to be reachable.
func Setup(ctx context.Context, cfg Config) (*Gateway, error) {
	st, err := loadState(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	previous := st.Identity
	fresh := cfg.Token != "" && hashToken(cfg.Token) != st.TokenHash
	if st.GatewayID == "" && !fresh {
		return nil, errors.New("this gateway is not set up yet: start it with a setup token from certifly")
	}
	if fresh {
		// Nothing is saved until certifly took the new key, so a wrong token does not break a
		// working gateway. The key file is named after the token: a start that breaks off after
		// certifly's answer continues with the same key.
		hash := hashToken(cfg.Token)
		st = state{TokenHash: hash, Server: st.Server, Identity: "identity-" + hash[:16]}
	}
	if cfg.Server != "" {
		st.Server = cfg.Server
	}
	if st.Server == "" {
		return nil, errors.New("the address of certifly is missing")
	}
	// People have the host key in their known_hosts, so it survives a new setup.
	hostKey, err := loadKey(cfg.StateDir, hostKeyFile)
	if err != nil {
		return nil, err
	}
	identity, err := loadKey(cfg.StateDir, st.Identity)
	if err != nil {
		return nil, err
	}
	client := newAPIClient(st.Server, cfg.Version, cfg.AllowHTTP)
	if fresh {
		if err := enroll(ctx, client, &st, cfg, identity, hostKey); err != nil {
			return nil, err
		}
		if previous != "" && previous != st.Identity {
			_ = os.Remove(filepath.Join(cfg.StateDir, previous))
		}
	}
	signIns, stopSignIns := context.WithCancel(context.Background())
	return &Gateway{
		api:      &certifly{client: client, identity: identity, gatewayID: st.GatewayID, audience: st.Audience},
		hostKey:  hostKey,
		server:   strings.TrimRight(st.Audience, "/"),
		version:  cfg.Version,
		log:      cfg.Log,
		sessions: map[*session]struct{}{},
		pending:  map[string]int{},
		failures: map[string]*failures{},

		signIns:     signIns,
		stopSignIns: stopSignIns,
	}, nil
}

func enroll(ctx context.Context, client *api.Client, st *state, cfg Config, identity, hostKey ssh.Signer) error {
	in := map[string]string{"token": cfg.Token, "public_key": keyLine(identity.PublicKey()), "host_public_key": keyLine(hostKey.PublicKey()), "version": cfg.Version}
	var out struct {
		GatewayID string `json:"gateway_id"`
		Audience  string `json:"audience"`
	}
	for {
		err := client.Call(ctx, "ssh_gateways.enroll", in, &out)
		if err == nil {
			break
		}
		if !temporary(err) {
			return fmt.Errorf("certifly refused the setup: %w", err)
		}
		cfg.Log.Warn("certifly cannot be reached, trying again", "error", err)
		if !sleep(ctx, 5*time.Second) {
			return ctx.Err()
		}
	}
	st.GatewayID, st.Audience = out.GatewayID, out.Audience
	return saveState(cfg.StateDir, *st)
}

// HostKeyFingerprint is what people compare on their first connection.
func (g *Gateway) HostKeyFingerprint() string { return ssh.FingerprintSHA256(g.hostKey.PublicKey()) }

// Serve takes connections until ctx ends, then closes every session and waits for the rest of
// their recordings.
func (g *Gateway) Serve(ctx context.Context, listener net.Listener) error {
	background, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.syncLoop(background)
	go func() {
		<-ctx.Done()
		listener.Close()
	}()
	var err error
	for {
		var conn net.Conn
		if conn, err = listener.Accept(); err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				// Out of file descriptors, for example. Sessions go on, so do not give up.
				g.log.Warn("could not take a connection", "error", err)
				if sleep(ctx, time.Second) {
					continue
				}
			}
			break
		}
		g.open.Go(func() { g.handle(conn) })
	}
	g.stop()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (g *Gateway) stop() {
	g.mu.Lock()
	g.stopping = true
	g.mu.Unlock()
	g.stopSignIns()
	g.endAll("gateway_stopped", "The gateway is restarting.")
	done := make(chan struct{})
	go func() { g.open.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(stopPatience):
		g.log.Warn("stopped before every session was closed")
	}
}

// add takes a session into the list that certifly hears about, unless the gateway is stopping.
func (g *Gateway) add(s *session) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopping {
		return false
	}
	g.sessions[s] = struct{}{}
	return true
}

func (g *Gateway) remove(s *session) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.sessions, s)
}

func (g *Gateway) list() []*session {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]*session, 0, len(g.sessions))
	for s := range g.sessions {
		out = append(out, s)
	}
	return out
}

func (g *Gateway) endAll(reason, message string) {
	for _, s := range g.list() {
		s.end(reason, message)
	}
}

// endMessages says why certifly wanted a session closed.
var endMessages = map[string]string{
	"access_removed":  "You no longer have access to this host.",
	"ended_by_admin":  "An administrator ended this session.",
	"ended_by_user":   "You ended this session in certifly.",
	"gateway_removed": "This gateway was removed from certifly.",
}

// syncLoop tells certifly every few seconds which sessions are open and closes those it no
// longer wants.
func (g *Gateway) syncLoop(ctx context.Context) {
	interval, last := defaultSyncInterval, time.Now()
	for ; ; sleep(ctx, interval) {
		if ctx.Err() != nil {
			return
		}
		open := map[string]*session{}
		ids := []string{}
		for _, s := range g.list() {
			// Before that, certifly does not count the session as open either.
			if s.connected() {
				open[s.id] = s
				ids = append(ids, s.id)
			}
		}
		call, cancel := context.WithTimeout(ctx, 20*time.Second)
		endings, next, err := g.api.sync(call, ids, g.version)
		cancel()
		if err != nil {
			g.log.Warn("could not reach certifly", "error", err)
			if refused(err) {
				g.endAll("gateway_stopped", endMessages["gateway_removed"])
			} else if time.Since(last) > unreachableLimit {
				g.endAll("gateway_stopped", "The gateway lost its connection to certifly.")
			}
			continue
		}
		last = time.Now()
		if next >= time.Second && next <= time.Minute {
			interval = next
		}
		for _, e := range endings {
			if s := open[e.SessionID]; s != nil {
				message := endMessages[e.Reason]
				if message == "" {
					message = "certifly ended this session."
				}
				s.end("closed", message)
			}
		}
	}
}

// admit counts a connection that has not signed in yet. It returns nil when there are too many.
func (g *Gateway) admit(source string) (release func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	source = network(source)
	if g.stopping || g.waiting >= maxPending || g.pending[source] >= maxPendingPerSource || g.blocked(source, time.Now()) {
		return nil
	}
	g.waiting++
	g.pending[source]++
	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.waiting--
		if g.pending[source]--; g.pending[source] == 0 {
			delete(g.pending, source)
		}
	})
}

// watchedConn ends ctx when the client goes away. While someone is being asked to approve, the
// SSH library reads ahead but tells nobody that the connection broke.
type watchedConn struct {
	net.Conn
	gone context.CancelFunc
}

func (c *watchedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.gone()
	}
	return n, err
}

func (g *Gateway) handle(raw net.Conn) {
	defer raw.Close()
	source, _, err := net.SplitHostPort(raw.RemoteAddr().String())
	if err != nil {
		return
	}
	// The zone of a link-local address means nothing to certifly.
	source, _, _ = strings.Cut(source, "%")
	release := g.admit(source)
	if release == nil {
		return
	}
	defer release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &watchedConn{raw, cancel}
	_ = raw.SetDeadline(time.Now().Add(loginGrace))

	// Until the sign-in is through, stopping the gateway cuts the connection.
	keep := context.AfterFunc(g.signIns, func() { raw.Close() })
	s := &session{gateway: g, source: source, raw: raw, ready: make(chan struct{}), guide: newGuide()}
	client, channels, requests, err := ssh.NewServerConn(conn, g.serverConfig(ctx, s))
	keep()
	if err != nil {
		g.log.Info("sign-in failed", "source", source, "session", s.id, "error", err)
		if s.strangers {
			g.countFailure(source)
		}
		s.abandon()
		return
	}
	_ = raw.SetDeadline(time.Time{})
	release()
	g.forgive(source)
	s.run(ctx, cancel, client, channels, requests)
}

// signInAlgorithms are the kinds of keys people can sign in with; certificates are not among them.
var signInAlgorithms = []string{
	ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
}

func (g *Gateway) serverConfig(ctx context.Context, s *session) *ssh.ServerConfig {
	known := map[string]*owner{}
	var pre ssh.ServerPreAuthConn
	say := func(text string) { _ = pre.SendAuthBanner(strings.ReplaceAll(text, "\n", "\r\n")) }
	// Once the answer is no, further keys must not start over and ask for another approval.
	over := false
	refuse := func(text string) error {
		over = true
		say("certifly: " + text + "\n")
		return errors.New(text)
	}
	cfg := &ssh.ServerConfig{
		ServerVersion:           "SSH-2.0-certifly",
		PublicKeyAuthAlgorithms: signInAlgorithms,
		PreAuthConnCallback:     func(c ssh.ServerPreAuthConn) { pre = c },
		// Asked for each key the client has, before it signs with one.
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if over {
				return nil, errors.New("already refused")
			}
			if _, isCert := key.(*ssh.Certificate); isCert {
				return nil, errors.New("certificates are not accepted")
			}
			id := string(key.Marshal())
			person, asked := known[id]
			if !asked {
				var err error
				person, err = g.api.identify(ctx, key)
				if err != nil && !badKey(err) {
					return nil, refuse("certifly cannot be reached, so no new connections can be opened. Try again later.")
				}
				known[id] = person
			}
			if person == nil {
				s.strangers = true
				return nil, errors.New("key not registered")
			}
			return &ssh.Permissions{}, nil
		},
		// The client has proven that it holds the key, a security key only after a touch.
		VerifiedPublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey, perms *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			if over {
				return nil, errors.New("already refused")
			}
			login, host := splitUser(meta.User())
			s.key, s.person, s.version = key, known[string(key.Marshal())], clip(string(meta.ClientVersion()), 255)
			problem, err := s.request(ctx, login, host, func(started startedSession) {
				say(fmt.Sprintf("\nApprove this connection in your browser:\n\n  %s\n\n  Host   %s\n  Login  %s\n  Code   %s\n\n", started.Approval.URL, started.HostName, started.Login, started.Approval.UserCode))
			})
			if api.IsCode(err, "ssh_host_not_found") && login == "" {
				// Without a host, ssh sends the name of the local user. Whoever comes with a
				// terminal gets the list of their hosts; everyone else gets this text.
				s.choosing, s.problem = true, problem
				return perms, nil
			}
			if problem != "" {
				return nil, refuse(problem)
			}
			return perms, nil
		},
		// Clients come here after all their keys were turned down, and show the text.
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			if !over {
				over = true
				_, _ = challenge("", "certifly: none of your SSH keys is registered. Add your key at "+g.server+"/ssh/access", nil, nil)
			}
			return nil, errors.New("no registered key")
		},
	}
	cfg.AddHostKey(g.hostKey)
	return cfg
}

// request asks certifly for a session and waits for the approval, which show asks for. It returns what to tell the
// person when that did not work.
func (s *session) request(ctx context.Context, login, host string, show func(startedSession)) (problem string, err error) {
	g := s.gateway
	started, err := g.api.start(ctx, startInput{PublicKey: keyLine(s.key), Host: host, Login: login, SourceIP: s.source, ClientVersion: s.version})
	if err != nil {
		return startError(err), err
	}
	s.id, s.host, s.login, s.gatewayName = started.SessionID, started.HostName, started.Login, orElse(started.GatewayName, "the gateway")
	if started.Status == "approved" {
		return "", nil
	}
	if started.Approval == nil {
		return "certifly gave an unexpected answer.", errors.New("no approval link")
	}
	if s.client == nil {
		// Still signing in: the time for that must cover the approval too.
		_ = s.raw.SetDeadline(started.ExpiresAt.Add(30 * time.Second))
	}
	show(started)
	if err := g.awaitApproval(ctx, started); err != nil {
		return approvalError(err), err
	}
	return "", nil
}

// badKey reports that certifly does not take this kind of key at all.
func badKey(err error) bool {
	var answer *api.Error
	return errors.As(err, &answer) && answer.Status == http.StatusBadRequest
}

// splitUser reads `login+host` or `host`.
func splitUser(user string) (login, host string) {
	if i := strings.LastIndex(user, "+"); i >= 0 {
		return user[:i], user[i+1:]
	}
	return "", user
}

func clip(s string, n int) string {
	s = safetext.Clean(s)
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}

func startError(err error) string {
	var answer *api.Error
	if !errors.As(err, &answer) || answer.Status >= 500 || answer.Message == "" {
		return "certifly cannot be reached, so no new connections can be opened. Try again later."
	}
	text := strings.TrimRight(answer.Message, ".") + "."
	switch answer.Code {
	case "ssh_host_not_found", "ssh_host_ambiguous":
		text += "\nConnect with <host>@ or <login>+<host>@ in front of the gateway's name."
	case "ssh_login_required":
		text += "\nConnect with <login>+<host>@ in front of the gateway's name."
	}
	return text
}

func approvalError(err error) string {
	switch {
	case api.IsCode(err, "ssh_session_denied"):
		return "The connection was denied."
	case api.IsCode(err, "ssh_session_expired"), errors.Is(err, errNotApproved):
		return "The connection was not approved in time."
	}
	return "The approval could not be checked. Try again."
}

var errNotApproved = errors.New("not approved in time")

func (g *Gateway) awaitApproval(ctx context.Context, started startedSession) error {
	every := time.Duration(max(started.Approval.IntervalSeconds, 1)) * time.Second
	for time.Now().Before(started.ExpiresAt.Add(5 * time.Second)) {
		if !sleep(ctx, every) {
			return ctx.Err()
		}
		status, err := g.api.poll(ctx, started.SessionID)
		if err != nil && !temporary(err) {
			return err
		}
		if err == nil && status == "approved" {
			return nil
		}
	}
	return errNotApproved
}
