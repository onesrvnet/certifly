package tui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"golang.org/x/crypto/ssh"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/app"
	"github.com/onesrvnet/certifly/cli/internal/connect"
	"github.com/onesrvnet/certifly/cli/internal/fake"
	"github.com/onesrvnet/certifly/cli/internal/session"
)

func frame(m tea.Model) string { return ansi.Strip(m.View().Content) }

func key(s string) tea.KeyPressMsg {
	switch s {
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	}
	return pressed(s)
}

// send updates the model and runs what comes back at once, except timers and terminal requests.
func send(t *testing.T, m tea.Model, msg tea.Msg) tea.Model {
	t.Helper()
	m, cmd := m.Update(msg)
	return drain(t, m, cmd)
}

func drain(t *testing.T, m tea.Model, cmd tea.Cmd) tea.Model {
	t.Helper()
	if cmd == nil {
		return m
	}
	got := make(chan tea.Msg, 1)
	go func() { got <- cmd() }()
	select {
	case msg := <-got:
		switch msg := msg.(type) {
		case nil, frameMsg, tickMsg:
			return m
		case tea.BatchMsg:
			for _, c := range msg {
				m = drain(t, m, c)
			}
			return m
		default:
			return send(t, m, msg)
		}
	case <-time.After(300 * time.Millisecond): // shorter than the blinking of a cursor
		return m
	}
}

// signedIn is the TUI at a size, signed in to a fake server and loaded, without animations.
func signedIn(t *testing.T, srv *fake.Server, width, height int) (tea.Model, *app.App) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CERTIFLY_CONFIG_DIR", filepath.Join(home, "cfg"))
	t.Setenv("CERTIFLY_SESSION_FILE", "1")
	t.Setenv("CERTIFLY_OPENSSH_DIR", "/usr/bin")
	t.Setenv("SSH_AUTH_SOCK", "")
	// No test may open the browser.
	t.Setenv("PATH", t.TempDir())
	_ = os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	_ = os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519"), []byte("private"), 0o600)
	_ = os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519.pub"), ssh.MarshalAuthorizedKey(srv.HostKey.PublicKey()), 0o600)
	a, _ := app.Load()
	a.Config.Animations = false
	if err := a.SetServer(srv.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SaveSession(session.Session{Server: srv.URL, Token: "cfc_test", ExpiresAt: time.Now().Add(12 * time.Hour), User: srv.User}); err != nil {
		t.Fatal(err)
	}
	var m tea.Model = New(a)
	m, _ = m.Update(tea.WindowSizeMsg{Width: width, Height: height})
	m, _ = m.Update(tea.BackgroundColorMsg{})
	ov, err := a.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return send(t, m, overviewMsg{ov: ov}), a
}

func want(t *testing.T, m tea.Model, texts ...string) {
	t.Helper()
	out := frame(m)
	t.Log("\n" + out)
	for _, s := range texts {
		if !strings.Contains(out, s) {
			t.Fatalf("missing %q", s)
		}
	}
}

// click presses the left button on the first place where text shows.
func click(t *testing.T, m tea.Model, text string) tea.Model {
	t.Helper()
	for y, line := range strings.Split(frame(m), "\n") {
		if i := strings.Index(line, text); i >= 0 {
			return send(t, m, tea.MouseClickMsg{X: ansiWidth(line[:i]), Y: y, Button: tea.MouseLeft})
		}
	}
	t.Fatalf("nothing to click at %q in\n%s", text, frame(m))
	return m
}

func TestScreens(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	for _, size := range [][2]int{{120, 30}, {70, 24}, {48, 14}} {
		m, _ := signedIn(t, srv, size[0], size[1])
		for _, tab := range []struct {
			key   string
			texts []string
		}{
			{"1", []string{"db-01.prod.corp", "7 hosts", "flexusma"}},
			{"2", []string{"1 running", "ops@web-01.prod.corp"}},
			{"3", []string{"Registered", "~/.ssh/id_ed25519"}},
			{"4", []string{"Signed in as", "Animations"}},
		} {
			m = send(t, m, key(tab.key))
			want(t, m, tab.texts...)
			want(t, m, "1 Hosts", "2 Sessions", "3 Keys", "4 Settings")
			for _, line := range strings.Split(frame(m), "\n") {
				if ansiWidth(line) != size[0] {
					t.Fatalf("%q is %d wide, not %d", line, ansiWidth(line), size[0])
				}
			}
			if strings.Contains(m.View().Content, "z\x1b") || markPattern.MatchString(m.View().Content) {
				t.Fatal("click marks are left in the frame")
			}
		}
	}
}

func TestSectionsSearchAndLogins(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	m, _ := signedIn(t, srv, 120, 30)
	if strings.Contains(frame(m), "All hosts") {
		t.Fatal("a heading without other sections")
	}
	m = send(t, m, key("down"))
	m = send(t, m, key("f"))
	want(t, m, "Favourites", "All hosts", "Added to favourites", "★")
	if h, _ := m.(Model).hosts.selected(); h.Name != "db-01.staging.corp" && h.Name != "queue-01.prod.corp" {
		t.Fatalf("the selection moved to %s", h.Name)
	}
	pinned, _ := m.(Model).hosts.selected()
	if !app.LoadHistory().IsFavourite(pinned.ID) {
		t.Fatal("the favourite was not kept")
	}

	m = send(t, m, key("/"))
	for _, c := range "wpr" {
		m = send(t, m, key(string(c)))
	}
	want(t, m, "4 of 7", "web-01.prod.corp")
	if strings.Contains(frame(m), "Favourites") {
		t.Fatal("headings while searching")
	}
	// Letters that are shortcuts elsewhere go into the search.
	m = send(t, m, key("q"))
	want(t, m, "wprq", "No host matches.")
	m = send(t, m, key("esc"))
	want(t, m, "7 hosts", "Favourites")

	m = click(t, m, "web-01.prod.corp")
	m = send(t, m, key("tab"))
	h := m.(Model).hosts
	if s, _ := h.selected(); s.Name != "web-01.prod.corp" || h.loginFor(s) != "root" {
		t.Fatalf("selected %s as %s", s.Name, h.loginFor(s))
	}
	m = send(t, m, tea.MouseWheelMsg{Button: tea.MouseWheelDown})
	if s, _ := m.(Model).hosts.selected(); s.Name != "web-02.prod.corp" && s.Name != "web-01.staging.corp" {
		t.Fatalf("the wheel went to %s", s.Name)
	}
}

func TestMouseReachesEverything(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	for _, width := range []int{120, 70} {
		m, a := signedIn(t, srv, width, 30)
		m = click(t, m, "Sessions")
		want(t, m, "1 running", "end")
		m = click(t, m, " End ")
		want(t, m, "End it?")
		m = click(t, m, " No ")
		if strings.Contains(frame(m), "End it?") {
			t.Fatal("No did not cancel")
		}
		m = click(t, m, "Settings")
		m = send(t, m, key("down"))
		m = click(t, m, "Colours")
		if got := m.(Model).settings.cursor; got != 3 {
			t.Fatalf("setting %d is selected", got)
		}
		m = click(t, m, "›")
		if a.Config.Theme != "light" {
			t.Fatalf("theme %s", a.Config.Theme)
		}
		m = send(t, m, key("ctrl+k"))
		want(t, m, "Go to", "Search hosts and actions")
		m = click(t, m, "Register YubiKey")
		if got := m.(Model); got.tab != tabKeys || got.find != nil {
			t.Fatal("the palette did not lead to the keys")
		}
	}
}

// Before typing, the palette starts with the last host, so enter goes back to it.
func TestPaletteStartsWithRecentHosts(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	m, _ := signedIn(t, srv, 100, 30)
	model := m.(Model)
	hosts := model.overview.Hosts
	model.history.Visited(hosts[2].ID, hosts[2].Logins[0], time.Now().Add(-time.Hour))
	model.history.Visited(hosts[4].ID, hosts[4].Logins[0], time.Now())
	m = send(t, model, key("ctrl+k"))
	shown := m.(Model).find.shown
	if shown[0].label != app.HostName(hosts[4]) || shown[1].label != app.HostName(hosts[2]) || shown[2].kind != "Action" {
		t.Fatalf("starts with %s, %s, %s", shown[0].label, shown[1].label, shown[2].label)
	}
}

func TestEndingASession(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	m, _ := signedIn(t, srv, 100, 30)
	m = send(t, m, key("2"))
	m = send(t, m, key("x"))
	// Only y ends it; any other letter, shortcuts included, cancels.
	m = send(t, m, key("q"))
	want(t, m, "1 running")
	m = send(t, m, key("x"))
	m = send(t, m, key("y"))
	want(t, m, "None running", "Ending the session on web-01.prod.corp")
}

// Without a registered key the way to a host leads to the keys first.
func TestConnectWithoutAKey(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	m, _ := signedIn(t, srv, 100, 30)
	m = send(t, m, key("enter"))
	want(t, m, "You need a registered key for this host", "On this computer, not registered")
}

func TestConnectScreen(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	srv.UserKeys = []api.UserKey{{ID: "k", Name: "Laptop", Fingerprint: ssh.FingerprintSHA256(srv.HostKey.PublicKey())}}
	_, a := signedIn(t, srv, 100, 30)
	ov, _ := a.Fetch(context.Background())
	u := &ui{theme: NewTheme(true), now: time.Now()}
	to := connectTarget{ov.Hosts[1], "deploy"}
	way := &connectModel{ui: u, app: a, to: to}
	way.target, way.key, way.err = ov.Target(to.host, to.login)
	if way.err != nil {
		t.Fatal(way.err)
	}
	show := func(texts ...string) {
		t.Helper()
		u.zones.reset()
		out := ansi.Strip(u.zones.scan(way.View(96, 26)))
		t.Log("\n" + out)
		for _, s := range texts {
			if !strings.Contains(out, s) {
				t.Fatalf("missing %q", s)
			}
		}
	}
	show("You", "Jump host", "db-01.staging.corp", "Reach Jump host", "Sign in with Laptop")
	way.stage = connect.SigningIn
	way.ask = &connect.Question{Touch: true}
	show("✓ Reach Jump host", "Touch your YubiKey now")
	way.ask = &connect.Question{Text: "Enter passphrase for key"}
	show("Enter passphrase for key")
	way.ask, way.stage, way.link, way.code = nil, connect.Approving, srv.URL+"/ssh/sessions/1/approve", "BCDF-GHJK"
	show("✓ Sign in with Laptop", "B C D F - G H J K", "Open again", "/ssh/sessions/1/approve")

	// A link to another site is never opened.
	way.conn = nil
	_ = way.event(connect.Event{Stage: connect.Approving, URL: "https://evil.example/x", Code: "BCDF-GHJK"})
	show("✗ Approve in your browser", "approval link for another site")
}

func TestSetup(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CERTIFLY_CONFIG_DIR", filepath.Join(home, "cfg"))
	t.Setenv("CERTIFLY_SESSION_FILE", "1")
	t.Setenv("CERTIFLY_OPENSSH_DIR", "/usr/bin")
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Setenv("PATH", t.TempDir())
	a, _ := app.Load()
	a.Config.Animations = false
	var m tea.Model = New(a)
	m.Init()
	m, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	// The field takes typing at once, without a click or key to focus it.
	for _, r := range srv.URL {
		m, _ = m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	want(t, m, "Which certifly server do you use?", "❯ "+srv.URL, "◆ Server")
	m, cmd := m.Update(key("enter"))
	started := cmd()
	m, _ = m.Update(started)
	want(t, m, "W D J B - M J H T", "Waiting for approval", "✓ Server", "◆ Sign in")
	s := m.(Model).setup
	approved, err := s.pending.Wait(context.Background(), a.Client())
	if err != nil {
		t.Fatal(err)
	}
	m = send(t, m, loginApprovedMsg{s.pending, approved, nil})
	want(t, m, "Which key do you want to connect with?", "Register a YubiKey", "Later", "✓ Sign in")
	m = click(t, m, "Later")
	want(t, m, "7 hosts")
}

func TestThemesAndMotion(t *testing.T) {
	srv := fake.New()
	defer srv.Close()
	m, a := signedIn(t, srv, 120, 30)
	a.Config.Animations = true
	for _, colors := range []string{"certifly", "catppuccin", "terminal"} {
		for _, dark := range []bool{true, false} {
			a.Config.Colors = colors
			model := m.(Model)
			model.dark = dark
			(&model).setTheme()
			m = model
			m, _ = m.Update(key("2"))
			m, _ = m.Update(key("1"))
			m, _ = m.Update(key("down"))
			if (&model).frames() == 0 {
				t.Fatal("nothing moves")
			}
			if w := ansiWidth(strings.Split(m.View().Content, "\n")[5]); w != 120 {
				t.Fatalf("%s: %d wide while moving", colors, w)
			}
		}
	}
	// Once everything has arrived, no more frames are drawn.
	model := m.(Model)
	model.ui.now = time.Now().Add(time.Minute)
	if d := (&model).frames(); d != 0 {
		t.Fatalf("still drawing every %v", d)
	}
}
