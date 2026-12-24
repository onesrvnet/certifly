package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os/exec"
	"strings"
	"sync"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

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
		took := 450 * time.Millisecond
		m.ui.moveTo(&m.way, 2, took)
		if !m.ui.motion {
			took = 0
		}
		c := m.conn
		return tea.Tick(took+80*time.Millisecond, func(time.Time) tea.Msg { return openMsg{c} })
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
	w := min(width-4, 72)
	lines := []string{m.route(w), m.names(w), "", ""}
	lines = append(lines, m.steps(w)...)
	for i, l := range lines {
		lines[i] = fit(l, w)
	}
	return center(strings.Join(lines, "\n"), width, height)
}

// stops are the columns of the person, the gateway and the host on the route.
func stops(w int) [3]int { return [3]int{w / 8, w / 2, w - 1 - w/8} }

func (m *connectModel) route(w int) string {
	u, t := m.ui, m.ui.theme
	at := stops(w)
	way := m.way.at(u.now)
	reached := float64(at[0])
	if way <= 1 {
		reached += way * float64(at[1]-at[0])
	} else {
		reached = float64(at[1]) + (way-1)*float64(at[2]-at[1])
	}
	// While waiting at a stop, a light runs along the part that is ahead or already done.
	light := -1.0
	if u.motion && m.err == nil && !m.way.moving(u.now) {
		k := math.Mod(u.now.Sub(u.started).Seconds()/1.4, 1)
		switch {
		case way < 1:
			light = float64(at[0]) + k*float64(at[1]-at[0])
		case way < 2:
			light = float64(at[1]) + k*float64(at[2]-at[1])
		}
	}
	var b strings.Builder
	for x := range w {
		fx := float64(x)
		stop := -1
		for i, s := range at {
			if x == s {
				stop = i
			}
		}
		k := (fx - float64(at[0])) / float64(at[2]-at[0])
		done := t.blend(t.Brand, t.Accent, k)
		switch {
		case stop >= 0 && fx <= reached+0.5:
			b.WriteString(lipgloss.NewStyle().Foreground(done).Bold(true).Render("◆"))
		case stop >= 0:
			c := t.Muted
			if m.err != nil {
				c = t.Border
			}
			b.WriteString(lipgloss.NewStyle().Foreground(c).Render("◇"))
		case x < at[0] || x > at[2]:
			b.WriteByte(' ')
		case m.way.moving(u.now) && math.Abs(fx-reached) < 0.5:
			b.WriteString(t.Strong.Render("●"))
		case fx < reached:
			b.WriteString(lipgloss.NewStyle().Foreground(done).Render("━"))
		case light >= 0 && math.Abs(fx-light) < 3:
			c := t.blend(t.Brand, t.Border, math.Abs(fx-light)/3)
			b.WriteString(lipgloss.NewStyle().Foreground(c).Render("┄"))
		default:
			b.WriteString(lipgloss.NewStyle().Foreground(t.Border).Render("┄"))
		}
	}
	return b.String()
}

func (m *connectModel) names(w int) string {
	t := m.ui.theme
	gateway := "Gateway"
	if m.target.Gateway != nil {
		gateway = m.target.Gateway.Name
	}
	at := stops(w)
	line := ""
	for i, name := range []string{"You", gateway, app.HostName(m.to.host)} {
		name = truncate(name, w/3-1)
		start := min(max(at[i]-ansiWidth(name)/2, ansiWidth(line)+min(i, 1)), w-ansiWidth(name))
		st := t.Dim
		if m.way.at(m.ui.now) >= float64(i) {
			st = t.Strong
		}
		line = fit(line, start) + st.Render(name)
	}
	return line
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
	type step struct {
		text string
		more []string
	}
	list := []step{{text: "Reach " + gateway}, {text: "Sign in with " + key}, {text: "Approve in your browser"}, {text: "Open the shell as " + m.to.login}}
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
	if m.stage == connect.Ready && m.link == "" {
		list[2].text = "Already approved"
	}
	current := min(int(m.stage), len(list)-1)
	var out []string
	for i, s := range list {
		mark, st := t.Dim.Render("○"), t.Dim
		switch {
		case i < current:
			mark, st = t.OK.Render("✓"), t.Row
		case i == current && m.err != nil:
			mark, st = t.Bad.Render("✗"), t.Strong
			s.more = strings.Split(t.Bad.Width(w-4).Render(m.err.Error()), "\n")
		case i == current:
			mark, st = u.spinner(), t.Strong
		}
		out = append(out, "  "+mark+" "+st.Render(s.text))
		for _, line := range s.more {
			out = append(out, "    "+line)
		}
	}
	return out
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
