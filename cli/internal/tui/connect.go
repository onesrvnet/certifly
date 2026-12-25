package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/onesrvnet/certifly/cli/internal/app"
	"github.com/onesrvnet/certifly/cli/internal/connect"
	"github.com/onesrvnet/certifly/cli/internal/keys"
	"github.com/onesrvnet/certifly/cli/internal/safetext"
	"github.com/onesrvnet/certifly/cli/internal/session"
)

// connectModel is the way to a host: the route and the steps, until the shell opens.
type connectModel struct {
	ui     *ui
	app    *app.App
	to     connectTarget
	target connect.Target
	key    keys.Key
	conn   *connect.Conn

	stage connect.Stage
	link  string
	code  string
	// opened is set when the browser came up with the approval by itself.
	opened bool
	ask    *connect.Question
	input  textinput.Model
	err    error
	copied bool
	// way is the position on the route: 0 the person, 1 the gateway, 2 the host.
	way tween
}

type (
	// connEventMsg belongs to one attempt; an earlier attempt's events are dropped.
	connEventMsg struct {
		conn *connect.Conn
		e    connect.Event
	}
	askOverMsg struct{ ask *connect.Question }
	openMsg    struct{ conn *connect.Conn }
	shellMsg   struct {
		conn    *connect.Conn
		to      connectTarget
		started time.Time
		err     error
		// problem is what the gateway said last, if anything.
		problem string
	}
)

// startConnect begins to connect. A problem that shows right away is on the screen too.
func startConnect(u *ui, a *app.App, ov app.Overview, to connectTarget) (*connectModel, tea.Cmd) {
	m := &connectModel{ui: u, app: a, to: to, input: textinput.New()}
	m.input.Prompt = "❯ "
	m.input.EchoMode = textinput.EchoPassword
	if m.target, m.key, m.err = ov.Target(to.host, to.login); m.err != nil {
		return m, nil
	}
	return m, m.open()
}

func (m *connectModel) open() tea.Cmd {
	m.stage, m.link, m.code, m.ask, m.err, m.opened, m.copied, m.way = connect.Dialing, "", "", nil, nil, false, false, tween{}
	if m.conn, m.err = connect.Open(context.Background(), m.target); m.err != nil {
		m.conn = nil
		return nil
	}
	return m.next()
}

func (m *connectModel) next() tea.Cmd {
	c := m.conn
	return func() tea.Msg {
		if e, ok := c.Next(); ok {
			return connEventMsg{c, e}
		}
		return nil
	}
}

// close gives up; ssh ends in the background.
func (m *connectModel) close() {
	if m.conn != nil {
		go m.conn.Close()
		m.conn = nil
	}
}

func (m *connectModel) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case connEventMsg:
		if msg.conn != m.conn {
			return nil
		}
		return m.event(msg.e)
	case askOverMsg:
		if m.ask == msg.ask {
			m.ask = nil
		}
		return nil
	case tea.KeyPressMsg:
		return m.press(msg)
	}
	if m.ask != nil {
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		return cmd
	}
	return nil
}

func (m *connectModel) event(e connect.Event) tea.Cmd {
	if e.Err != nil {
		m.err, m.ask = e.Err, nil
		m.close()
		return nil
	}
	if e.Ask != nil {
		m.ask = e.Ask
		m.input.SetValue("")
		over := func() tea.Msg { <-e.Ask.Done; return askOverMsg{e.Ask} }
		return tea.Batch(m.next(), over, m.input.Focus())
	}
	m.stage = max(m.stage, e.Stage)
	switch e.Stage {
	case connect.SigningIn:
		m.ui.moveTo(&m.way, 1, 350*time.Millisecond)
	case connect.Approving:
		m.ask = nil
		if err := session.CheckBrowserURL(e.URL, m.app.Config.Server, m.app.InsecureHTTP); err != nil {
			m.err = errors.New("the gateway sent an approval link for another site")
			m.close()
			return nil
		}
		m.link, m.code = e.URL, e.Code
		m.opened = session.OpenBrowser(e.URL)
	case connect.Ready:
		m.ask = nil
		// The gateway shows the rest of the way on the same kind of screen.
		c := m.conn
		return func() tea.Msg { return openMsg{c} }
	}
	return m.next()
}

// shell hands the terminal to ssh on the finished connection.
func (m *connectModel) shell() tea.Cmd {
	c, to, started := m.conn, m.to, time.Now()
	sh := &cleanShell{Cmd: c.Shell(), height: m.ui.height}
	return tea.Exec(sh, func(err error) tea.Msg {
		c.Close()
		return shellMsg{c, to, started, err, sh.said.problem()}
	})
}

// direct runs ssh the ordinary way, where it cannot share a connection.
func direct(u *ui, target connect.Target, to connectTarget) tea.Cmd {
	cmd, err := target.Direct()
	if err != nil {
		return func() tea.Msg { return shellMsg{to: to, err: err} }
	}
	started := time.Now()
	sh := &cleanShell{Cmd: cmd, height: u.height}
	return tea.Exec(sh, func(err error) tea.Msg { return shellMsg{nil, to, started, err, sh.said.problem()} })
}

// cleanShell starts a program on an empty screen. What was there before the TUI, or is left of an
// earlier session, moves up into the scrollback.
type cleanShell struct {
	*exec.Cmd
	height int
	said   lastWords
}

func (c *cleanShell) SetStdin(r io.Reader) {
	if c.Stdin == nil {
		c.Stdin = r
	}
}

func (c *cleanShell) SetStdout(w io.Writer) {
	if c.Stdout == nil {
		c.Stdout = w
	}
}

func (c *cleanShell) SetStderr(w io.Writer) {
	if c.Stderr == nil {
		c.Stderr = io.MultiWriter(w, &c.said)
	}
}

func (c *cleanShell) Run() error {
	if c.Stdout != nil {
		_, _ = io.WriteString(c.Stdout, "\x1b[999;1H"+strings.Repeat("\n", max(c.height, 1))+"\x1b[H")
	}
	// The shared connection may hold on to the pipe behind Stderr for longer than ssh runs.
	c.WaitDelay = time.Second
	err := c.Cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		return nil
	}
	return err
}

// lastWords keeps the end of what ssh writes to stderr. Programs in the shell do not write there,
// their output comes through the terminal, so this is the gateway or ssh itself.
type lastWords struct {
	mu   sync.Mutex
	tail []byte
}

func (l *lastWords) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tail = append(l.tail, p...)
	if over := len(l.tail) - 4096; over > 0 {
		l.tail = append([]byte(nil), l.tail[over:]...)
	}
	return len(p), nil
}

// problem is the last thing the gateway said about why there is no shell any more.
func (l *lastWords) problem() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	last := ""
	for line := range strings.Lines(string(l.tail)) {
		text, ok := strings.CutPrefix(strings.TrimSpace(line), "certifly: ")
		// Older gateways say this at the start.
		if ok && text != "this session is recorded" {
			last = safetext.Clean(strings.TrimSuffix(strings.TrimPrefix(text, "The host "), "."))
		}
	}
	return last
}

func (m *connectModel) press(key tea.KeyPressMsg) tea.Cmd {
	switch {
	case m.err != nil:
		if key.String() == "enter" && m.target.Gateway != nil {
			return m.open()
		}
	case m.ask != nil && m.ask.Confirm:
		switch key.String() {
		case "y", "n":
			m.ask.Answer("", key.String() == "y")
			m.ask = nil
		}
	case m.ask != nil && !m.ask.Touch:
		if key.String() == "enter" {
			m.ask.Answer(m.input.Value(), true)
			m.input.SetValue("")
			m.ask = nil
			return nil
		}
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(key)
		return cmd
	case m.waiting():
		switch key.String() {
		case "o":
			m.opened = session.OpenBrowser(m.link)
		case "c":
			m.copied = true
			return tea.SetClipboard(m.link)
		}
	}
	return nil
}

// waiting reports whether the browser approval is what is missing.
func (m *connectModel) waiting() bool { return m.err == nil && m.stage == connect.Approving }

func (m *connectModel) hints() [][2]string {
	switch {
	case m.err != nil && m.target.Gateway != nil:
		return [][2]string{{"↵", "try again"}, {"esc", "back"}}
	case m.err != nil:
		return [][2]string{{"esc", "back"}}
	case m.ask != nil && m.ask.Confirm:
		return [][2]string{{"y", "yes"}, {"n", "no"}, {"esc", "cancel"}}
	case m.ask != nil && !m.ask.Touch:
		return [][2]string{{"↵", "continue"}, {"esc", "cancel"}}
	case m.waiting():
		return [][2]string{{"o", "open again"}, {"c", "copy link"}, {"esc", "cancel"}}
	}
	return [][2]string{{"esc", "cancel"}}
}

func (m *connectModel) View(width, height int) string {
	u, gateway := m.ui, "Gateway"
	if m.target.Gateway != nil {
		gateway = m.target.Gateway.Name
	}
	w := min(width-4, 72)
	lines := []string{u.route(w, m.way, m.err != nil), u.names(w, m.way, gateway, app.HostName(m.to.host)), "", ""}
	lines = append(lines, m.steps(w)...)
	for i, l := range lines {
		lines[i] = fit(l, w)
	}
	return center(strings.Join(lines, "\n"), width, height)
}

func (m *connectModel) steps(w int) []string {
	u, t := m.ui, m.ui.theme
	gateway := "the gateway"
	if m.target.Gateway != nil {
		gateway = m.target.Gateway.Name
	}
	key := m.key.Label()
	if m.key.SK {
		key = "YubiKey " + key
	}
	list := []step{{text: "Reach " + gateway}, {text: "Sign in with " + key}, {text: "Approve in your browser"}, {text: "Connect to " + app.HostName(m.to.host) + " as " + m.to.login}}
	switch {
	case m.ask != nil && m.ask.Touch:
		list[1].more = []string{u.smallYubiKey(true) + "   " + t.Warn.Render("Touch your YubiKey now")}
	case m.ask != nil && m.ask.Confirm:
		list[1].more = []string{t.Strong.Render(truncate(m.ask.Text, w-4)), u.button("key:y", "Yes", true) + " " + u.button("key:n", "No", false)}
	case m.ask != nil:
		m.input.SetWidth(w - 8)
		list[1].more = []string{t.Dim.Render(truncate(m.ask.Text, w-4)), m.input.View()}
	}
	if m.waiting() {
		where := "Your browser shows this code:"
		if !m.opened {
			where = "Open this link on any device and compare the code:"
		}
		list[2].more = []string{t.Dim.Render(where), "", "   " + t.Key.Render(strings.Join(strings.Split(m.code, ""), " ")), ""}
		if !m.opened {
			list[2].more = append(list[2].more, truncate(m.link, w-4), "")
		}
		copyLabel := "Copy link"
		if m.copied {
			copyLabel = "Copied"
		}
		list[2].more = append(list[2].more, u.button("key:o", "Open again", false)+" "+u.button("key:c", copyLabel, false))
	}
	switch {
	case m.stage == connect.Ready && m.link == "":
		list[2].text = "Already approved"
	case m.stage == connect.Ready:
		list[2].text = "Approved"
	}
	problem := ""
	if m.err != nil {
		problem = m.err.Error()
	}
	return u.steps(w, list, int(m.stage), problem)
}

// ending is the line shown after a session.
func (m shellMsg) ending() (text string, ok bool) {
	name, took := app.HostName(m.to.host), lasted(time.Since(m.started))
	var exit interface{ ExitCode() int }
	switch {
	case m.err == nil:
		return fmt.Sprintf("%s, %s", name, took), true
	case !errors.As(m.err, &exit):
		return m.err.Error(), false
	case exit.ExitCode() == 255 && m.problem != "":
		return m.problem, false
	case exit.ExitCode() == 255:
		return fmt.Sprintf("Lost the connection to %s after %s", name, took), false
	default:
		// The last command's exit code is nobody's problem here.
		return fmt.Sprintf("%s, %s", name, took), true
	}
}
