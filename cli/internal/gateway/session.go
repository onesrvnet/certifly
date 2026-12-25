package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/onesrvnet/certifly/cli/internal/tui"
)

// session is one connection of a person to one host. It can carry several shells and commands.
type session struct {
	gateway *Gateway
	source  string
	raw     net.Conn

	// key and person come from the sign-in. strangers is set when a key was not registered.
	key       ssh.PublicKey
	person    *owner
	version   string
	strangers bool

	// choosing means that no host was named: the first terminal shows the list.
	choosing        bool
	id, host, login string
	gatewayName     string
	target          target
	client          *ssh.ServerConn

	// ready closes once the host is connected or could not be; upstream and problem say which.
	ready    chan struct{}
	upstream *ssh.Client
	problem  string
	// guide shows the way to the host on the person's terminal.
	guide *guide

	// tried is set once certifly was asked for a certificate.
	tried bool

	mu       sync.Mutex
	channels map[ssh.Channel]struct{}
	over     bool
	reason   string
	signed   bool
	dialing  bool
	picking  bool
	activity *recorder
	// logging is held while the activity log starts.
	logging sync.Mutex
	// work counts channels and recordings, which outlive the connection by a moment.
	work sync.WaitGroup
}

// connected reports whether certifly has the session as an open one.
func (s *session) connected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signed
}

// abandon tells certifly that a session it was asked for will not happen.
func (s *session) abandon() {
	if s.id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := s.gateway.api.end(ctx, s.id, "closed"); err != nil {
		s.gateway.log.Warn("could not report the end of a session", "session", s.id, "error", err)
	}
}

// run carries the session from the approved sign-in to its end.
func (s *session) run(ctx context.Context, cancel context.CancelFunc, client *ssh.ServerConn, channels <-chan ssh.NewChannel, requests <-chan *ssh.Request) {
	s.client = client
	s.channels = map[ssh.Channel]struct{}{}
	if !s.gateway.add(s) {
		client.Close()
		s.abandon()
		return
	}
	defer s.gateway.remove(s)
	go ssh.DiscardRequests(requests)
	go keepAlive(client, client.Close)
	if !s.choosing {
		s.begin(ctx)
	}

	for channel := range channels {
		if channel.ChannelType() == "direct-tcpip" {
			s.work.Go(func() { s.tunnel(ctx, channel) })
			continue
		}
		if channel.ChannelType() != "session" {
			_ = channel.Reject(ssh.Prohibited, "the gateway does not allow this")
			continue
		}
		s.work.Go(func() { s.serve(ctx, channel) })
	}
	// The client is gone. Whatever still runs on the host goes with it.
	s.end("closed", "")
	cancel()
	s.mu.Lock()
	dialing := s.dialing
	s.mu.Unlock()
	if dialing {
		<-s.ready
	}
	if s.upstream != nil {
		s.upstream.Close()
	}
	s.work.Wait()
	s.mu.Lock()
	reason, activity := s.reason, s.activity
	s.mu.Unlock()
	if activity != nil {
		activity.finish()
	}
	if s.id == "" {
		return
	}

	report, cancelReport := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelReport()
	log := s.gateway.log.With("session", s.id, "host", s.host, "login", s.login, "source", s.source)
	log.Info("session ended", "reason", reason)
	if err := s.gateway.api.end(report, s.id, reason); err != nil {
		log.Warn("could not report the end of a session", "error", err)
	}
}

// end closes the session from this side. Only the first reason counts.
func (s *session) end(reason, message string) {
	s.mu.Lock()
	if s.over {
		s.mu.Unlock()
		return
	}
	s.over = true
	s.reason = reason
	open := make([]ssh.Channel, 0, len(s.channels))
	for ch := range s.channels {
		open = append(open, ch)
	}
	s.mu.Unlock()
	go func() {
		// A client that does not read its output must not hold up the end.
		timer := time.AfterFunc(2*time.Second, func() { s.raw.Close() })
		defer timer.Stop()
		if message != "" {
			for _, ch := range open {
				complain(ch, message)
			}
		}
		s.client.Close()
	}()
}

const recordingFailedText = "The session could not be recorded, so it was closed."

func (s *session) recordingFailed(err error) {
	s.gateway.log.Error("the recording failed", "session", s.id, "error", err)
	s.end("recording_failed", recordingFailedText)
}

func complain(ch ssh.Channel, message string) {
	fmt.Fprintf(ch.Stderr(), "\r\ncertifly: %s\r\n", message)
}

// begin starts connecting to the host, unless the session is already over.
func (s *session) begin(ctx context.Context) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over {
		return false
	}
	s.dialing = true
	go s.connect(ctx)
	return true
}

// begun reports whether connecting to the host has started.
func (s *session) begun() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dialing
}

// connect logs in to the host, as often as the person wants to try.
func (s *session) connect(ctx context.Context) {
	defer close(s.ready)
	var reason, message string
	var err error
	for {
		if reason, message, err = s.dial(ctx); err == nil {
			break
		}
		s.gateway.log.Warn("could not connect to the host", "session", s.id, "host", s.host, "reason", reason, "error", err)
		again, askErr := s.guide.ask(ctx, tui.RouteUpdate{State: tui.RouteFailed, Problem: message})
		if askErr != nil || !again {
			break
		}
	}
	if err == nil {
		s.gateway.log.Info("session started", "session", s.id, "host", s.host, "login", s.login, "source", s.source, "recorded", s.target.Recorded)
		go s.reportKeyExchanges(ctx)
		go keepAlive(s.upstream, s.upstream.Close)
		go func() {
			_ = s.upstream.Wait()
			// Channels still deliver what they have; then there is nothing left to be open for.
			time.AfterFunc(time.Second, func() { s.end("closed", "The host closed the connection.") })
		}()
		return
	}
	s.problem = message
	s.mu.Lock()
	if !s.over {
		s.over, s.reason = true, reason
	}
	s.mu.Unlock()
	// A client without a shell, only there to forward ports, would otherwise wait forever.
	time.AfterFunc(3*time.Second, func() { s.client.Close() })
}

func (s *session) reportKeyExchanges(ctx context.Context) {
	client, host := keyExchange(s.client.Conn), keyExchange(s.upstream.Conn)
	if client == "" || host == "" {
		return
	}
	// A single command may be over before this is through.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := s.gateway.api.keyExchanges(ctx, s.id, client, host); err != nil {
		s.gateway.log.Info("could not report the key exchanges", "session", s.id, "client", client, "host", host, "error", err)
	}
}

func keyExchange(conn ssh.Conn) string {
	if c, ok := conn.(ssh.AlgorithmsConnMetadata); ok {
		return c.Algorithms().KeyExchange
	}
	return ""
}

// dial logs in to the host with a key and a certificate made for this one session.
func (s *session) dial(ctx context.Context) (reason, message string, err error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "host_login_failed", "The gateway could not make a key.", err
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return "host_login_failed", "The gateway could not make a key.", err
	}
	call, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	retry := s.tried
	s.tried = true
	if s.target, err = s.gateway.api.sign(call, s.id, signer.PublicKey(), retry); err != nil {
		return "host_login_failed", startError(err), err
	}
	s.mu.Lock()
	s.signed = true
	s.mu.Unlock()

	certSigner, err := certificateSigner(s.target.Certificate, signer)
	if err != nil {
		return "host_login_failed", "certifly gave an unexpected answer.", err
	}
	upstream, shown, reason, message, err := s.reach(ctx, certSigner)
	if shown != nil {
		if upstream, reason, message, err = s.reachWithNewKey(ctx, signer, shown); err != nil {
			return reason, message, err
		}
	}
	if err != nil {
		return reason, message, err
	}
	s.upstream = upstream
	return "", "", nil
}

// reachWithNewKey asks the person about the key the host showed, saves it and connects again.
func (s *session) reachWithNewKey(ctx context.Context, signer ssh.Signer, shown ssh.PublicKey) (upstream *ssh.Client, reason, message string, err error) {
	fail := func(message string, err error) (*ssh.Client, string, string, error) {
		return nil, "host_key_changed", message, err
	}
	about := "The host " + s.host + " shows a new host key, " + describeKey(shown) + ". "
	if !s.target.CanAcceptHostKey {
		return fail(about+"Ask an operator or admin to accept it.", errors.New("unknown host key "+ssh.FingerprintSHA256(shown)))
	}
	accepted, err := s.guide.ask(ctx, tui.RouteUpdate{State: tui.RouteHostKey, Key: describeKey(shown)})
	if errors.Is(err, errNoTerminal) {
		return fail(about+"Connect with a terminal to accept it.", err)
	}
	if !accepted {
		return fail("The new host key of "+s.host+" was not accepted.", errors.Join(errors.New("host key not accepted"), err))
	}
	call, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	next, err := s.gateway.api.acceptHostKey(call, s.id, shown, signer.PublicKey())
	if err != nil {
		return fail(startError(err), err)
	}
	s.gateway.log.Info("a new host key was accepted", "session", s.id, "host", s.host, "fingerprint", ssh.FingerprintSHA256(shown))
	s.target = next
	certSigner, err := certificateSigner(next.Certificate, signer)
	if err != nil {
		return nil, "host_login_failed", "certifly gave an unexpected answer.", err
	}
	upstream, again, reason, message, err := s.reach(ctx, certSigner)
	if again != nil {
		return fail("The host "+s.host+" shows yet another host key, "+describeKey(again)+".", err)
	}
	return upstream, reason, message, err
}

func certificateSigner(line string, signer ssh.Signer) (ssh.Signer, error) {
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, err
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("not a certificate")
	}
	return ssh.NewCertSigner(cert, signer)
}

// reach connects to the host. shown is the host's key when certifly does not know it.
func (s *session) reach(ctx context.Context, signer ssh.Signer) (upstream *ssh.Client, shown ssh.PublicKey, reason, message string, err error) {
	pins, algorithms, err := hostKeyPins(s.target.HostPublicKeys)
	if err != nil {
		return nil, nil, "host_key_changed", "certifly knows no host key for this host.", err
	}
	address := net.JoinHostPort(s.target.Address, strconv.Itoa(s.target.Port))
	raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, "host_unreachable", "The host " + s.host + " cannot be reached.", err
	}
	_ = raw.SetDeadline(time.Now().Add(30 * time.Second))
	conn, channels, requests, err := ssh.NewClientConn(raw, address, &ssh.ClientConfig{
		User:              s.target.Login,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		ClientVersion:     "SSH-2.0-certifly",
		HostKeyAlgorithms: algorithms,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if !slices.Contains(pins, string(key.Marshal())) {
				shown = key
				return errors.New("unknown host key " + ssh.FingerprintSHA256(key))
			}
			return nil
		},
	})
	if err != nil {
		raw.Close()
		var mismatch *ssh.AlgorithmNegotiationError
		if errors.As(err, &mismatch) && mismatch.What == "host key" {
			shown = shownKey(ctx, address)
		}
		switch {
		case shown != nil, mismatch != nil && mismatch.What == "host key":
			return nil, shown, "host_key_changed", "The host " + s.host + " shows a different host key than the one certifly knows. Tell an administrator before you connect.", err
		case errors.As(err, new(net.Error)):
			return nil, nil, "host_unreachable", "The host " + s.host + " does not answer.", err
		}
		return nil, nil, "host_login_failed", "The host " + s.host + " did not accept the login " + s.target.Login + ".", err
	}
	_ = raw.SetDeadline(time.Time{})
	return ssh.NewClient(conn, channels, requests), nil, "", "", nil
}

// hostKeyPins returns the accepted host keys and the algorithms to ask the host for, so that a
// host with several keys shows one certifly knows.
func hostKeyPins(lines []string) (pins, algorithms []string, err error) {
	for _, line := range lines {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			return nil, nil, err
		}
		pins = append(pins, string(key.Marshal()))
		if key.Type() == ssh.KeyAlgoRSA {
			algorithms = append(algorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		} else {
			algorithms = append(algorithms, key.Type())
		}
	}
	if len(pins) == 0 {
		return nil, nil, errors.New("no host keys")
	}
	return pins, algorithms, nil
}

type requester interface {
	SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error)
	Wait() error
}

// keepAlive closes a connection whose other end stopped answering.
func keepAlive(conn requester, closeConn func() error) {
	for {
		time.Sleep(keepaliveEvery)
		timer := time.AfterFunc(2*keepaliveEvery, func() { _ = closeConn() })
		// Any answer will do, also a no.
		_, _, err := conn.SendRequest("keepalive@openssh.com", true, nil)
		timer.Stop()
		if err != nil {
			return
		}
	}
}

func (s *session) track(ch ssh.Channel) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.channels[ch] = struct{}{}
}

func (s *session) untrack(ch ssh.Channel) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.channels, ch)
}

func exitWith(ch ssh.Channel, code uint32) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
	_ = ch.Close()
}

type ptyRequest struct {
	Term                      string
	Cols, Rows, Width, Height uint32
	Modes                     string
}

type windowChange struct{ Cols, Rows, Width, Height uint32 }

// prepare takes a channel up to the point where the host is reached or could not be. On the first
// terminal that is where the person picks a host, if they named none, and sees how it goes. What
// they type goes through in, when it is not nil. ok is false when the channel is done with.
func (s *session) prepare(ctx context.Context, ch ssh.Channel, requests <-chan *ssh.Request) (term *terminal, in *pump, ok bool) {
	s.mu.Lock()
	picks := s.choosing && !s.picking
	s.picking = s.picking || picks
	s.mu.Unlock()
	if !picks {
		if term, ok = gather(requests); !ok {
			return nil, nil, false
		}
		// Where the person picks the host, the terminal they do it on has the guide.
		if s.choosing || !s.guide.take(term.interactive()) || !term.interactive() {
			return term, nil, true
		}
		in = newPump(ch)
		return term, in, s.attend(ctx, ch, requests, in, term, tui.RouteUpdate{State: tui.RouteConnecting, Gateway: s.gatewayName, Host: s.host, Login: s.login}, func() {})
	}

	in = newPump(ch)
	again := func() {
		// Another terminal on the same connection may try again.
		s.mu.Lock()
		s.picking = false
		s.mu.Unlock()
	}
	term, host, login, ok := s.choose(ctx, ch, requests, in)
	if !ok {
		again()
		return nil, in, false
	}
	s.guide.take(true)
	approving, stop := context.WithCancel(ctx)
	approved := make(chan struct{})
	go func() {
		defer close(approved)
		s.approve(approving, ctx, login, host)
	}()
	withdraw := sync.OnceFunc(func() {
		stop()
		<-approved
		if !s.begun() && ctx.Err() == nil {
			s.abandon()
			s.id, s.guide = "", newGuide()
			again()
		}
	})
	ok = s.attend(ctx, ch, requests, in, term, tui.RouteUpdate{State: tui.RouteApproving, Gateway: "the gateway", Host: host, Login: login}, withdraw)
	if !ok {
		withdraw()
	}
	stop()
	return term, in, ok
}

// serve carries one shell or command.
func (s *session) serve(ctx context.Context, incoming ssh.NewChannel) {
	ch, requests, err := incoming.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	s.track(ch)
	defer s.untrack(ch)
	var stdin io.Reader = ch
	var before []*ssh.Request
	select {
	case <-s.ready:
	default:
		term, in, ok := s.prepare(ctx, ch, requests)
		if in != nil {
			defer in.stop()
			stdin = in
		}
		if !ok {
			return
		}
		before = term.replay()
	}
	select {
	case <-s.ready:
	case <-ctx.Done():
		return
	}
	if s.upstream == nil && len(before) > 0 {
		if start := before[len(before)-1]; start.WantReply {
			_ = start.Reply(true, nil)
		}
	}
	if s.upstream == nil {
		go ssh.DiscardRequests(requests)
		complain(ch, s.problem)
		exitWith(ch, 255)
		return
	}
	up, upRequests, err := s.upstream.OpenChannel("session", nil)
	if err != nil {
		go ssh.DiscardRequests(requests)
		complain(ch, "The host did not open another session.")
		exitWith(ch, 255)
		return
	}
	defer up.Close()

	var pty *ptyRequest
	// What the client's own terminal can show.
	var vars []string
	var rec *recorder
	started := false
	finished := make(chan struct{})
	for {
		var req *ssh.Request
		if len(before) > 0 {
			req, before = before[0], before[1:]
		} else {
			select {
			case <-finished:
				go ssh.DiscardRequests(requests)
				if rec != nil {
					ch.Close()
					rec.finish()
				}
				return
			case r, ok := <-requests:
				if !ok {
					// The client closed the channel, so the command on the host loses its terminal.
					up.Close()
					if started {
						<-finished
					}
					if rec != nil {
						rec.finish()
					}
					return
				}
				req = r
			}
		}

		ok := false
		switch req.Type {
		case "pty-req":
			var p ptyRequest
			if !started && ssh.Unmarshal(req.Payload, &p) == nil {
				vars = append(vars, "TERM="+p.Term)
				if known := knownTerm(p.Term); known != p.Term {
					p.Term = known
					req.Payload = ssh.Marshal(p)
				}
				if ok = forward(up, req); ok {
					pty = &p
				}
			}
		case "window-change":
			var w windowChange
			if ssh.Unmarshal(req.Payload, &w) == nil {
				ok = forward(up, req)
				if rec != nil && pty != nil {
					rec.resize(w.Cols, w.Rows)
				} else if pty != nil {
					pty.Cols, pty.Rows = w.Cols, w.Rows
				}
			}
		case "env":
			ok = forward(up, req)
			if v := terminalVar(req.Payload); v != "" {
				vars = append(vars, v)
			}
		case "signal", "break", "eow@openssh.com":
			ok = forward(up, req)
		case "shell", "exec", "subsystem":
			if started {
				break
			}
			// The payload is the command or the name of the subsystem.
			var what struct{ Text string }
			if req.Type != "shell" && ssh.Unmarshal(req.Payload, &what) != nil {
				break
			}
			if req.Type == "subsystem" && what.Text != "sftp" {
				break
			}
			if s.target.Recorded {
				info := recordingInfo{kind: map[string]string{"shell": "shell", "exec": "command", "subsystem": "sftp"}[req.Type], command: what.Text, terminal: pty != nil}
				if pty != nil {
					info.term, info.cols, info.rows = pty.Term, pty.Cols, pty.Rows
				}
				if rec, err = startRecording(ctx, s.gateway.api, s.id, info, s.recordingFailed); err != nil {
					// Tell the person before the end closes the channel under the text.
					s.untrack(ch)
					complain(ch, recordingFailedText)
					exitWith(ch, 255)
					s.recordingFailed(err)
					return
				}
			}
			if pty != nil {
				card := tui.SessionCard{Host: s.host, Login: s.target.Login, Gateway: s.gatewayName, ID: s.id, Recorded: s.target.Recorded}
				_ = card.Write(ch.Stderr(), vars, int(orDefault(pty.Cols, 80)))
			}
			started = true
			// The host's answer first: a refused command has no output to wait for.
			if ok, _ = up.SendRequest(req.Type, true, req.Payload); !ok {
				up.Close()
			}
			go func() {
				defer close(finished)
				relay(ch, stdin, up, upRequests, watch(rec, req.Type, what.Text))
			}()
		}
		if req.WantReply {
			_ = req.Reply(ok, nil)
		}
	}
}

func forward(to ssh.Channel, req *ssh.Request) bool {
	// Whether there is a terminal matters here, even when the client does not ask.
	ok, err := to.SendRequest(req.Type, req.WantReply || req.Type == "pty-req", req.Payload)
	return ok && err == nil
}

// relay moves data both ways until the host is done, then passes on how the command ended.
func relay(ch ssh.Channel, stdin io.Reader, up ssh.Channel, upRequests <-chan *ssh.Request, w watcher) {
	// The recording first: nothing goes through that was not recorded.
	through := func(tap, to io.Writer) io.Writer {
		if tap == nil {
			return to
		}
		return io.MultiWriter(tap, to)
	}
	go func() {
		if _, err := io.CopyBuffer(through(w.input, up), struct{ io.Reader }{stdin}, make([]byte, readBytes)); err != nil {
			up.Close()
			return
		}
		_ = up.CloseWrite()
	}()

	var output sync.WaitGroup
	copyOut := func(to io.Writer, from io.Reader) {
		if _, err := io.CopyBuffer(to, struct{ io.Reader }{from}, make([]byte, readBytes)); err != nil {
			up.Close()
		}
	}
	output.Go(func() { copyOut(through(w.output, ch), up) })
	output.Go(func() { copyOut(through(w.errors, ch.Stderr()), up.Stderr()) })

	var exit *ssh.Request
	for req := range upRequests {
		switch req.Type {
		case "exit-status", "exit-signal":
			exit = req
		case "eow@openssh.com", "xon-xoff":
			_, _ = ch.SendRequest(req.Type, false, req.Payload)
		}
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
	}
	output.Wait()
	if w.done != nil {
		w.done()
	}
	if exit != nil {
		_, _ = ch.SendRequest(exit.Type, false, exit.Payload)
	}
	_ = ch.CloseWrite()
	_ = ch.Close()
}
