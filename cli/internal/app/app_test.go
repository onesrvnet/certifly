package app_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/app"
	"github.com/onesrvnet/certifly/cli/internal/config"
	"github.com/onesrvnet/certifly/cli/internal/connect"
	"github.com/onesrvnet/certifly/cli/internal/fake"
	"github.com/onesrvnet/certifly/cli/internal/keys"
	"github.com/onesrvnet/certifly/cli/internal/session"
)

func isolate(t *testing.T) (home string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CERTIFLY_CONFIG_DIR", filepath.Join(home, "cfg"))
	t.Setenv("CERTIFLY_SESSION_FILE", "1")
	t.Setenv("CERTIFLY_OPENSSH_DIR", "/usr/bin")
	t.Setenv("SSH_AUTH_SOCK", "")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	return home
}

func signedIn(t *testing.T, srv *fake.Server) *app.App {
	t.Helper()
	a, err := app.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetServer(srv.URL); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p, err := session.Start(ctx, a.Client())
	if err != nil {
		t.Fatal(err)
	}
	s, err := p.Wait(ctx, a.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SaveSession(s); err != nil {
		t.Fatal(err)
	}
	return a
}

// skKey is a security key's public half; nothing here signs with it.
func skKey(t *testing.T) (line, fingerprint string) {
	t.Helper()
	blob := ssh.Marshal(struct {
		Type string
		Key  []byte
		App  string
	}{ssh.KeyAlgoSKED25519, make([]byte, 32), "ssh:certifly"})
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ssh.FingerprintSHA256(pub)
}

func TestFetchFindsTheKeyToConnectWith(t *testing.T) {
	home := isolate(t)
	srv := fake.New()
	defer srv.Close()
	a := signedIn(t, srv)
	reloaded, _ := app.Load()
	if !reloaded.SignedIn() || reloaded.Session.User.Username != "flexusma" {
		t.Fatalf("session not stored: %+v", reloaded.Session)
	}

	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srv.HostKey.PublicKey())))
	file := filepath.Join(home, ".ssh", "id_ed25519")
	for path, data := range map[string]string{file: "private", file + ".pub": line + " me@laptop\n"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fetch := func() app.Overview {
		ov, err := a.Fetch(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return ov
	}
	ov := fetch()
	if len(ov.Hosts) != 7 || len(ov.Sessions) != 2 || len(ov.Keys) != 1 || ov.Keys[0].Label() != "~/.ssh/id_ed25519" {
		t.Fatalf("overview: %d hosts, %d sessions, keys %+v", len(ov.Hosts), len(ov.Sessions), ov.Keys)
	}
	host := func(slug string) api.ReachableHost {
		for _, h := range ov.Hosts {
			if h.HostGroup.Slug == slug {
				return h
			}
		}
		t.Fatal(slug)
		return api.ReachableHost{}
	}
	if _, _, err := ov.Target(host("staging"), "deploy"); err != keys.ErrNoKey {
		t.Fatalf("an unregistered key: %v", err)
	}

	// Registered in the browser: staging takes it, prod still wants a YubiKey.
	now := time.Now()
	srv.UserKeys = []api.UserKey{{ID: "k", Name: "Old", Fingerprint: ssh.FingerprintSHA256(srv.HostKey.PublicKey()), RevokedAt: &now}}
	if ov = fetch(); ov.Keys[0].Registered {
		t.Fatal("a revoked key counts as registered")
	}
	srv.UserKeys[0].RevokedAt = nil
	ov = fetch()
	target, key, err := ov.Target(host("staging"), "deploy")
	if err != nil || target.Identity != file || key.Label() != "Old" || target.Host != "db-01.staging.corp" {
		t.Fatalf("target %+v, key %+v: %v", target, key, err)
	}
	if _, _, err := ov.Target(host("prod"), "root"); err != keys.ErrNeedsYubi {
		t.Fatalf("prod: %v", err)
	}

	// A registered YubiKey goes first everywhere.
	sk, fingerprint := skKey(t)
	a.Config.SKKey = filepath.Join(config.Dir(), "id_ed25519_sk")
	for path, data := range map[string]string{a.Config.SKKey: "handle", a.Config.SKKey + ".pub": sk + "\n"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv.Registered[fingerprint] = true
	ov = fetch()
	for _, slug := range []string{"prod", "staging"} {
		if target, _, err := ov.Target(host(slug), "root"); err != nil || target.Identity != a.Config.SKKey {
			t.Fatalf("%s: %+v %v", slug, target, err)
		}
	}
	ov.Access.HostGroups[0].Gateway = nil
	if _, _, err := ov.Target(host("prod"), "root"); err != connect.ErrNoGateway {
		t.Fatalf("no gateway: %v", err)
	}
}

func TestHistoryAndLogin(t *testing.T) {
	isolate(t)
	a, _ := app.Load()
	h := api.ReachableHost{ID: "1", HostGroup: api.HostGroupRef{Slug: "prod"}, Logins: []string{"ops", "root", "me"}}
	var history app.History
	if got := a.Login(h, history); got != "ops" {
		t.Fatalf("first login: %s", got)
	}
	a.Config.DefaultLogins = map[string]string{"prod": "root"}
	if got := a.Login(h, history); got != "root" {
		t.Fatalf("default login: %s", got)
	}
	history.Visited("1", "me", time.Now())
	history.Visited("2", "x", time.Now())
	history.Visited("1", "me", time.Now())
	if !history.ToggleFavourite("2") || len(history.Recent) != 2 || history.Recent[0].HostID != "1" {
		t.Fatalf("history: %+v", history)
	}
	if err := history.Save(); err != nil {
		t.Fatal(err)
	}
	history = app.LoadHistory()
	if got := a.Login(h, history); got != "me" || !history.IsFavourite("2") {
		t.Fatalf("after loading: %s %+v", got, history)
	}
	// A login that was taken away is not offered.
	h.Logins = []string{"ops"}
	if got := a.Login(h, history); got != "ops" {
		t.Fatalf("lost login: %s", got)
	}
}
