package tui

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/onesrvnet/certifly/cli/internal/app"
	"github.com/onesrvnet/certifly/cli/internal/config"
	"github.com/onesrvnet/certifly/cli/internal/keys"
	"github.com/onesrvnet/certifly/cli/internal/session"
)

type setupStep int

const (
	stepServer setupStep = iota
	stepSignIn
	stepKey
)

// setupModel is the first start: the server, signing in with the browser, and an SSH key.
type setupModel struct {
	ui     *ui
	app    *app.App
	step   setupStep
	server textinput.Model
	// pending is the sign-in that waits for the browser.
	pending *session.Pending
	opened  bool
	cancel  context.CancelFunc
	err     error
	// keys takes over for the last step; choice is its cursor.
	keys   keysModel
	loaded bool
	choice int
	bar    tween
}

type (
	loginStartedMsg struct {
		pending *session.Pending
		opened  bool
		err     error
	}
	loginApprovedMsg struct {
		pending *session.Pending
		s       session.Session
		err     error
	}
	// setupDoneMsg leaves the setup for the list of hosts.
	setupDoneMsg struct{}
)

func newSetup(u *ui, a *app.App) setupModel {
	in := textinput.New()
	in.Placeholder = "certifly.example.com"
	in.Prompt = "❯ "
	in.SetValue(strings.TrimPrefix(a.Config.Server, "https://"))
	in.SetWidth(44)
	m := setupModel{ui: u, app: a, server: in, keys: keysModel{ui: u, app: a}}
	if a.Config.Server == "" {
		// Focus here: Init has a value receiver, so focusing there would only focus a copy.
		m.server.Focus()
	} else {
		m.goTo(stepSignIn)
	}
	return m
}

func (m *setupModel) goTo(step setupStep) {
	m.step, m.err = step, nil
	m.ui.moveTo(&m.bar, float64(step), 400*time.Millisecond)
}

func (m setupModel) Init() tea.Cmd {
	if m.step == stepServer {
		return textinput.Blink
	}
	return m.start()
}

func (m setupModel) start() tea.Cmd {
	client := m.app.Client()
	client.Token = ""
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		p, err := session.Start(ctx, client)
		if err != nil {
			return loginStartedMsg{err: err}
		}
		return loginStartedMsg{pending: p, opened: session.OpenBrowser(p.BrowserURL)}
	}
}

// stop gives up a sign-in that is waiting.
func (m *setupModel) stop() {
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.pending = nil
}

func (m setupModel) Update(msg tea.Msg) (setupModel, tea.Cmd) {
	switch msg := msg.(type) {
	case loginStartedMsg:
		if m.step != stepSignIn {
			return m, nil
		}
		if m.err = msg.err; msg.err != nil {
			return m, nil
		}
		m.pending, m.opened = msg.pending, msg.opened
		ctx, cancel := context.WithDeadline(context.Background(), m.pending.ExpiresAt)
		m.cancel = cancel
		p, client := m.pending, m.app.Client()
		client.Token = ""
		return m, func() tea.Msg {
			s, err := p.Wait(ctx, client)
			return loginApprovedMsg{p, s, err}
		}
	case loginApprovedMsg:
		if msg.pending != m.pending || errors.Is(msg.err, context.Canceled) {
			return m, nil
		}
		m.stop()
		if m.err = msg.err; msg.err != nil {
			return m, nil
		}
		if _, err := m.app.SaveSession(msg.s); err != nil {
			m.err = err
			return m, nil
		}
		m.goTo(stepKey)
		return m, m.load()
	case overviewMsg:
		if m.step != stepKey {
			return m, nil
		}
		if m.err = msg.err; msg.err != nil {
			return m, nil
		}
		m.keys.ov, m.loaded = msg.ov, true
		if m.ready() {
			// Everything is there already: show the tick for a moment and go on.
			return m, tea.Tick(900*time.Millisecond, func(time.Time) tea.Msg { return setupDoneMsg{} })
		}
		return m, nil
	case keyAddedMsg:
		m.keys.reg, m.loaded = nil, false
		return m, m.load()
	case tea.KeyPressMsg:
		return m.key(msg)
	}
	if m.step == stepKey {
		return m, m.keys.update(msg)
	}
	if m.step == stepServer {
		var cmd tea.Cmd
		m.server, cmd = m.server.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m setupModel) load() tea.Cmd { return fetch(m.app) }

// ready reports whether there is a key to connect with.
func (m setupModel) ready() bool {
	_, err := keys.Pick(m.keys.ov.Keys, false)
	return m.loaded && err == nil
}

func (m setupModel) key(msg tea.KeyPressMsg) (setupModel, tea.Cmd) {
	switch m.step {
	case stepServer:
		switch msg.String() {
		case "enter":
			value := config.NormalizeServer(m.server.Value())
			if value == "" {
				return m, nil
			}
			if u, err := url.Parse(value); err != nil || u.Host == "" {
				m.err = errors.New("this is not a server address")
				return m, nil
			}
			if err := m.app.SetServer(value); err != nil {
				m.err = err
				return m, nil
			}
			m.server.Blur()
			m.goTo(stepSignIn)
			return m, m.start()
		case "esc":
			return m, tea.Quit
		}
		var cmd tea.Cmd
		m.server, cmd = m.server.Update(msg)
		return m, cmd
	case stepSignIn:
		switch msg.String() {
		case "c":
			if m.pending != nil {
				return m, tea.SetClipboard(m.pending.BrowserURL)
			}
		case "o":
			if m.pending != nil {
				session.OpenBrowser(m.pending.BrowserURL)
			}
		case "enter":
			if m.err != nil {
				m.err = nil
				return m, m.start()
			}
		case "e":
			m.stop()
			m.goTo(stepServer)
			return m, m.server.Focus()
		case "esc", "q":
			m.stop()
			return m, tea.Quit
		}
	case stepKey:
		if m.err != nil && msg.String() == "enter" {
			m.err = nil
			return m, m.load()
		}
		if m.keys.reg != nil || m.keys.adding != nil {
			return m, m.keys.update(msg)
		}
		if !m.loaded || m.ready() {
			return m, nil
		}
		n := len(m.choices())
		switch msg.String() {
		case "up", "k":
			m.choice = (m.choice + n - 1) % n
		case "down", "j":
			m.choice = (m.choice + 1) % n
		case "enter":
			return m, m.choose(m.choice)
		case "esc", "q":
			return m, func() tea.Msg { return setupDoneMsg{} }
		}
	}
	return m, nil
}

// choices are the ways to get a key: a YubiKey, one of the keys on this computer, or later.
func (m setupModel) choices() []string {
	out := []string{"Register a YubiKey"}
	for _, k := range m.keys.localKeys() {
		out = append(out, "Use "+k.Label())
	}
	return append(out, "Later")
}

func (m *setupModel) choose(i int) tea.Cmd {
	switch last := len(m.choices()) - 1; {
	case i == 0:
		return m.keys.register()
	case i < last:
		return m.keys.add(i - 1)
	default:
		return func() tea.Msg { return setupDoneMsg{} }
	}
}

func (m *setupModel) click(id string) tea.Cmd {
	for i, c := range m.choices() {
		if id == "choice:"+c {
			m.choice = i
			return m.choose(i)
		}
	}
	return nil
}

func (m setupModel) help() [][2]string {
	switch {
	case m.step == stepServer:
		return [][2]string{{"↵", "continue"}, {"esc", "quit"}}
	case m.err != nil && m.step == stepSignIn:
		return [][2]string{{"↵", "try again"}, {"e", "change server"}, {"esc", "quit"}}
	case m.err != nil:
		return [][2]string{{"↵", "try again"}}
	case m.step == stepSignIn:
		return [][2]string{{"o", "open again"}, {"c", "copy link"}, {"e", "change server"}, {"esc", "quit"}}
	case m.keys.reg != nil:
		return m.keys.reg.help()
	case m.keys.adding != nil:
		return [][2]string{{"esc", "back"}}
	case m.loaded && !m.ready():
		return [][2]string{{"↑↓", "choose"}, {"↵", "continue"}, {"esc", "later"}}
	}
	return nil
}

// waiting reports whether a spinner is on screen.
func (m setupModel) waiting() bool { return m.step != stepServer && m.err == nil && !m.ready() }

func (m setupModel) View(width, height int) string {
	u, t := m.ui, m.ui.theme
	w := min(width-4, 64)
	var lines []string
	if height > 20 {
		for _, l := range u.largeLogo() {
			lines = append(lines, strings.Repeat(" ", max((w-ansiWidth(l))/2, 0))+l)
		}
		lines = append(lines, "", "")
	}
	lines = append(lines, m.steps(w), "", "")
	switch m.step {
	case stepServer:
		lines = append(lines, t.Strong.Render("Which certifly server do you use?"), "", m.server.View())
	case stepSignIn:
		lines = append(lines, m.viewSignIn(w)...)
	case stepKey:
		lines = append(lines, m.viewKey(w)...)
	}
	if m.err != nil {
		lines = append(lines, "")
		lines = append(lines, strings.Split(t.Bad.Width(w).Render("✗ "+m.err.Error()), "\n")...)
	}
	for i, l := range lines {
		lines[i] = fit(l, w)
	}
	return center(strings.Join(lines, "\n"), width, height)
}

// steps is the bar over the three steps, which fills as they get done.
func (m setupModel) steps(w int) string {
	u, t := m.ui, m.ui.theme
	names := []string{"Server", "Sign in", "SSH key"}
	used := 0
	for _, n := range names {
		used += ansiWidth(n) + 4
	}
	gap := max((w-used)/2, 2)
	var b strings.Builder
	at := m.bar.at(u.now)
	for i, name := range names {
		mark, st := "◇", t.Dim
		switch {
		case i < int(m.step) || i == int(stepKey) && m.ready():
			mark, st = "✓", t.OK
		case i == int(m.step):
			mark, st = "◆", t.Title
		}
		b.WriteString(st.Render(mark + " " + name))
		if i < len(names)-1 {
			full := int(float64(gap)*min(max(at-float64(i), 0), 1) + 0.5)
			b.WriteString(" " + t.Key.Render(strings.Repeat("━", full)) + t.Dim.Render(strings.Repeat("┄", gap-full)) + " ")
		}
	}
	return b.String()
}

func (m setupModel) viewSignIn(w int) []string {
	u, t := m.ui, m.ui.theme
	if m.err != nil {
		return []string{t.Strong.Render("Sign in to " + serverHost(m.app.Config.Server))}
	}
	if m.pending == nil {
		return []string{u.spinner() + t.Dim.Render(" Contacting "+serverHost(m.app.Config.Server))}
	}
	where := "Your browser is open. Approve this code there:"
	if !m.opened {
		where = "Open this link on any device and approve this code:"
	}
	lines := []string{t.Strong.Render(where), "", "   " + t.Key.Render(strings.Join(strings.Split(m.pending.UserCode, ""), " ")), ""}
	if !m.opened {
		lines = append(lines, truncate(m.pending.BrowserURL, w), "")
	}
	return append(lines, u.button("key:o", "Open again", false)+" "+u.button("key:c", "Copy link", false), "", u.spinner()+" Waiting for approval  "+t.Dim.Render(left(m.pending.ExpiresAt)))
}

func (m setupModel) viewKey(w int) []string {
	u, t := m.ui, m.ui.theme
	switch {
	case m.err != nil:
		return nil
	case m.keys.reg != nil:
		return strings.Split(m.keys.reg.View(w), "\n")
	case m.keys.adding != nil:
		return []string{
			t.Strong.Render("Add the key in your browser"), "",
			"1. Choose Add key on the page that opened.",
			"2. Paste. " + m.keys.adding.Label() + " is already copied.", "",
			u.spinner() + " Waiting for the key",
		}
	case !m.loaded:
		return []string{u.spinner() + t.Dim.Render(" Looking for your SSH keys")}
	case m.ready():
		k, _ := keys.Pick(m.keys.ov.Keys, false)
		return []string{t.OK.Render("✓") + " You connect with " + t.Strong.Render(k.Label())}
	}
	lines := []string{t.Strong.Render("Which key do you want to connect with?"), ""}
	for i, c := range m.choices() {
		k := 0.0
		if i == m.choice {
			k = 1
		} else if u.hover == "choice:"+c {
			k = 0.4
		}
		lines = append(lines, u.zones.mark("choice:"+c, u.selectedRow(t.Row.Render(c), w, k)))
	}
	if m.keys.err != nil {
		lines = append(lines, "")
		lines = append(lines, strings.Split(t.Bad.Width(w).Render("✗ "+m.keys.err.Error()), "\n")...)
	}
	return lines
}
