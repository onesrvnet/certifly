package connect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/onesrvnet/certifly/cli/internal/api"
)

// The test binary is its own askpass helper, as certifly is.
func TestMain(m *testing.M) {
	if code, ran := Askpass(); ran {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// standIn is a gateway that shows an approval link and waits for approve before it lets anyone in.
func standIn(t *testing.T, approve <-chan bool) *api.Gateway {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, _ := ssh.NewSignerFromKey(private)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(conn, hostKey, approve)
		}
	}()
	return &api.Gateway{Name: "Jump", PublicHost: "127.0.0.1", PublicPort: ln.Addr().(*net.TCPAddr).Port, HostPublicKey: string(ssh.MarshalAuthorizedKey(hostKey.PublicKey()))}
}

func serve(conn net.Conn, hostKey ssh.Signer, approve <-chan bool) {
	var pre ssh.ServerPreAuthConn
	cfg := &ssh.ServerConfig{
		PreAuthConnCallback: func(c ssh.ServerPreAuthConn) { pre = c },
		PublicKeyCallback:   func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return &ssh.Permissions{}, nil },
		VerifiedPublicKeyCallback: func(meta ssh.ConnMetadata, _ ssh.PublicKey, p *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			_ = pre.SendAuthBanner(fmt.Sprintf("\r\nApprove this connection in your browser:\r\n\r\n  https://pki.example.com/ssh/sessions/1/approve\r\n\r\n  Host   %s\r\n  Code   BCDF-GHJK\r\n\r\n", meta.User()))
			if !<-approve {
				_ = pre.SendAuthBanner("certifly: The connection was denied.\r\n")
				return nil, errors.New("denied")
			}
			return p, nil
		},
	}
	cfg.AddHostKey(hostKey)
	_, channels, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for c := range channels {
		ch, reqs, err := c.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range reqs {
				_ = r.Reply(true, nil)
				if r.Type == "shell" {
					_, _ = io.WriteString(ch, "hello from the host\r\n")
					_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 7})
					ch.Close()
				}
			}
		}()
	}
}

func target(t *testing.T, g *api.Gateway, passphrase string) Target {
	t.Helper()
	t.Setenv("CERTIFLY_CONFIG_DIR", filepath.Join(t.TempDir(), "with space"))
	t.Setenv("SSH_AUTH_SOCK", "")
	key := filepath.Join(t.TempDir(), "key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", passphrase, "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return Target{Gateway: g, Host: "web1.prod.corp", Login: "root", Identity: key}
}

func next(t *testing.T, c *Conn) Event {
	t.Helper()
	got := make(chan Event, 1)
	go func() {
		if e, ok := c.Next(); ok {
			got <- e
		}
	}()
	select {
	case e := <-got:
		return e
	case <-time.After(15 * time.Second):
		t.Fatal("nothing happened")
		return Event{}
	}
}

func TestOpenAsksShowsTheApprovalAndOpensTheShell(t *testing.T) {
	approve := make(chan bool, 1)
	c, err := Open(context.Background(), target(t, standIn(t, approve), "open sesame"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if e := next(t, c); e.Stage != SigningIn || e.Ask != nil {
		t.Fatalf("first %+v", e)
	}
	e := next(t, c)
	if e.Ask == nil || e.Ask.Touch || e.Ask.Confirm || !strings.Contains(e.Ask.Text, "passphrase") {
		t.Fatalf("question %+v", e.Ask)
	}
	e.Ask.Answer("open sesame", true)
	if e = next(t, c); e.Stage != Approving || e.URL != "https://pki.example.com/ssh/sessions/1/approve" || e.Code != "BCDF-GHJK" {
		t.Fatalf("approval %+v", e)
	}
	approve <- true
	if e = next(t, c); e.Stage != Ready || e.Err != nil {
		t.Fatalf("ready %+v", e)
	}
	shell := c.Shell()
	shell.Stdin = strings.NewReader("")
	out, err := shell.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 || !strings.Contains(string(out), "hello from the host") {
		t.Fatalf("shell: %v, %q", err, out)
	}
	c.Close()
	if _, err := os.Stat(filepath.Dir(c.socket)); !os.IsNotExist(err) {
		t.Fatal("the socket folder is still there")
	}
	// Without the shared connection the shell must not open one of its own.
	if out, err := c.Shell().CombinedOutput(); err == nil || strings.Contains(string(out), "hello") {
		t.Fatalf("connected again: %q", out)
	}
}

func TestOpenSaysWhyItFailed(t *testing.T) {
	approve := make(chan bool, 1)
	g := standIn(t, approve)
	failure := func(target Target) string {
		t.Helper()
		c, err := Open(context.Background(), target)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for {
			if e := next(t, c); e.Err != nil {
				return e.Err.Error()
			}
		}
	}
	approve <- false
	if got := failure(target(t, g, "")); got != "The connection was denied." {
		t.Fatalf("denied: %q", got)
	}
	other := *g
	other.HostPublicKey = standIn(t, approve).HostPublicKey
	if got := failure(target(t, &other, "")); !strings.Contains(got, "different host key") {
		t.Fatalf("host key: %q", got)
	}
	gone := *g
	gone.PublicPort = 1
	if got := failure(target(t, &gone, "")); !strings.Contains(got, "refused") {
		t.Fatalf("nothing there: %q", got)
	}
}

func TestCloseStopsWaiting(t *testing.T) {
	c, err := Open(context.Background(), target(t, standIn(t, nil), ""))
	if err != nil {
		t.Fatal(err)
	}
	for next(t, c).Stage != Approving {
	}
	c.Close()
	select {
	case <-c.done:
	default:
		t.Fatal("ssh is still running")
	}
}

func TestTouchEndsWithTheHelper(t *testing.T) {
	dir, err := socketDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	asked := make(chan *Question, 1)
	env, err := serveAskpass(t.Context(), filepath.Join(dir, "a"), func(q *Question) { asked <- q })
	if err != nil {
		t.Fatal(err)
	}
	helper := exec.Command(os.Args[0], "Confirm user presence for key ED25519-SK SHA256:x")
	helper.Env = append(append(os.Environ(), env...), "SSH_ASKPASS_PROMPT=none")
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	q := <-asked
	if !q.Touch {
		t.Fatalf("%+v", q)
	}
	// ssh stops the helper once the key was touched.
	_ = helper.Process.Kill()
	_ = helper.Wait()
	select {
	case <-q.Done:
	case <-time.After(5 * time.Second):
		t.Fatal("still asking")
	}
}

func TestOptionsRefuseUnsafeValues(t *testing.T) {
	t.Setenv("CERTIFLY_CONFIG_DIR", t.TempDir())
	good := standIn(t, nil)
	with := func(change func(*api.Gateway)) *api.Gateway { g := *good; change(&g); return &g }
	for name, target := range map[string]Target{
		"no gateway":     {Host: "web1", Login: "root"},
		"not set up":     {Gateway: with(func(g *api.Gateway) { g.HostPublicKey = "" }), Host: "web1", Login: "root"},
		"option as host": {Gateway: with(func(g *api.Gateway) { g.PublicHost = "-oProxyCommand=x" }), Host: "web1", Login: "root"},
		"two hosts":      {Gateway: with(func(g *api.Gateway) { g.PublicHost = "a,b" }), Host: "web1", Login: "root"},
		"no port":        {Gateway: with(func(g *api.Gateway) { g.PublicPort = 0 }), Host: "web1", Login: "root"},
		"login":          {Gateway: good, Host: "web1", Login: "-x"},
		"host":           {Gateway: good, Host: "a b", Login: "root"},
	} {
		if _, err := target.Direct(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := (Target{Gateway: good, Host: "web1", Login: "root"}).Direct("uptime"); err != nil {
		t.Fatal(err)
	}
}
