package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/app"
	"github.com/onesrvnet/certifly/cli/internal/session"
)

// sessionsModel lists the person's own sessions, running ones first.
type sessionsModel struct {
	ui     *ui
	app    *app.App
	list   []api.SSHSession
	cursor int
	offset int
	rows   int
	sel    tween
	since  time.Time
	// ending is the session the person is asked about.
	ending string
}

type (
	sessionsMsg struct {
		list []api.SSHSession
		err  error
	}
	sessionEndedMsg struct {
		name string
		err  error
	}
)

// refreshSessions is how often the list is read again while it is on screen.
const refreshSessions = 5 * time.Second

func (m sessionsModel) load() tea.Cmd {
	a := m.app
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		list, err := a.Client().Sessions(ctx, 50)
		return sessionsMsg{list, err}
	}
}

func (m *sessionsModel) set(list []api.SSHSession) {
	id := ""
	if s, ok := m.selected(); ok {
		id = s.ID
	}
	m.list = slices.Clone(list)
	slices.SortStableFunc(m.list, func(a, b api.SSHSession) int {
		if ra, rb := a.Status == "active", b.Status == "active"; ra != rb {
			if ra {
				return -1
			}
			return 1
		}
		return 0
	})
	m.cursor = max(slices.IndexFunc(m.list, func(s api.SSHSession) bool { return s.ID == id }), 0)
	m.sel = tween{from: float64(m.cursor), to: float64(m.cursor)}
	m.scroll()
}

func (m *sessionsModel) scroll() {
	m.rows = max(m.rows, 3)
	m.offset = max(min(m.offset, m.cursor, len(m.list)-m.rows), m.cursor-m.rows+1, 0)
}

func (m *sessionsModel) setCursor(i int) {
	if len(m.list) == 0 {
		return
	}
	m.cursor = min(max(i, 0), len(m.list)-1)
	m.scroll()
	m.ui.moveTo(&m.sel, float64(m.cursor), glide)
}

func (m sessionsModel) selected() (api.SSHSession, bool) {
	if m.cursor >= len(m.list) {
		return api.SSHSession{}, false
	}
	return m.list[m.cursor], true
}

func (m sessionsModel) moving() bool {
	return m.sel.moving(m.ui.now) || m.ui.appearing(min(m.rows, len(m.list)), m.since)
}

func canEnd(s api.SSHSession) bool { return s.Status == "active" && s.EndRequestedAt == nil }

func (m *sessionsModel) askEnd() {
	if s, ok := m.selected(); ok && canEnd(s) {
		m.ending = s.ID
	}
}

func (m *sessionsModel) end() tea.Cmd {
	i := slices.IndexFunc(m.list, func(s api.SSHSession) bool { return s.ID == m.ending })
	m.ending = ""
	if i < 0 {
		return nil
	}
	a, s := m.app, m.list[i]
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return sessionEndedMsg{s.Host.Name, a.Client().EndSession(ctx, s.ID)}
	}
}

func (m *sessionsModel) click(id string, double bool) tea.Cmd {
	kind, rest, _ := strings.Cut(id, ":")
	switch kind {
	case "session":
		m.setCursor(slices.IndexFunc(m.list, func(s api.SSHSession) bool { return s.ID == rest }))
		if double {
			m.openPage()
		}
	case "end":
		m.setCursor(slices.IndexFunc(m.list, func(s api.SSHSession) bool { return s.ID == rest }))
		m.askEnd()
	}
	return nil
}

func (m sessionsModel) openPage() {
	if s, ok := m.selected(); ok {
		session.OpenBrowser(m.app.Config.Server + "/ssh/sessions/" + s.ID)
	}
}

func (m *sessionsModel) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.MouseWheelMsg:
		switch msg.Button {
		case tea.MouseWheelUp:
			m.setCursor(m.cursor - 1)
		case tea.MouseWheelDown:
			m.setCursor(m.cursor + 1)
		}
	case tea.KeyPressMsg:
		if m.ending != "" {
			if msg.String() == "y" {
				return m.end()
			}
			m.ending = ""
			return nil
		}
		switch msg.String() {
		case "up", "k":
			m.setCursor(m.cursor - 1)
		case "down", "j":
			m.setCursor(m.cursor + 1)
		case "x":
			m.askEnd()
		case "o", "enter":
			m.openPage()
		}
	}
	return nil
}

func (m sessionsModel) help() [][2]string {
	if m.ending != "" {
		return [][2]string{{"y", "end session"}, {"n", "cancel"}}
	}
	out := [][2]string{{"o", "open in browser"}}
	if s, ok := m.selected(); ok && canEnd(s) {
		out = append([][2]string{{"x", "end"}}, out...)
	}
	return out
}

func (m sessionsModel) View(width int) string {
	u, t := m.ui, m.ui.theme
	if len(m.list) == 0 {
		return t.Dim.Render("No sessions yet. Connect to a host and it shows up here.")
	}
	running := 0
	hostW := 10
	for _, s := range m.list {
		hostW = max(hostW, ansiWidth(s.Login+"@"+s.Host.Name))
		if s.Status == "active" {
			running++
		}
	}
	hostW = min(hostW, max(width-24, 14))
	head := fmt.Sprintf("%d running", running)
	if running == 0 {
		head = "None running"
	}
	lines := []string{t.Dim.Render(head), ""}
	for i := m.offset; i < min(len(m.list), m.offset+m.rows); i++ {
		s := m.list[i]
		mark, state := t.Dim.Render("○"), t.Dim.Render(sessionState(s))
		if s.Status == "active" {
			mark = t.OK.Render("●")
			state = t.OK.Render(sessionState(s))
		}
		line := mark + " " + fit(t.Row.Render(truncate(s.Login+"@"+s.Host.Name, hostW)), hostW) + "  " + state
		switch {
		case m.ending == s.ID:
			ask := t.Warn.Render("End it? ") + u.button("key:y", "Yes", true) + " " + u.button("key:n", "No", false)
			line = fit(line, width-2-ansiWidth(ask)-1) + " " + ask
		case i == m.cursor && canEnd(s):
			line = fit(line, width-2-7) + " " + u.button("end:"+s.ID, "End", false)
		}
		k := u.highlight(m.sel, i)
		if k == 0 && u.hover == "session:"+s.ID {
			k = 0.4
		}
		lines = append(lines, u.appear(u.zones.mark("session:"+s.ID, u.selectedRow(line, width, k)), i-m.offset, m.since))
	}
	return strings.Join(lines, "\n")
}

func sessionState(s api.SSHSession) string {
	since := s.CreatedAt
	if s.StartedAt != nil {
		since = *s.StartedAt
	}
	when := ago(time.Since(since))
	switch {
	case s.EndRequestedAt != nil && s.EndedAt == nil:
		return "ending"
	case s.Status == "active":
		return "running " + lasted(time.Since(since))
	case s.Status == "ended" && s.EndedAt != nil && s.StartedAt != nil:
		return fit(lasted(s.EndedAt.Sub(since)), 11) + " " + when
	case s.Status == "pending" || s.Status == "approved":
		return "waiting"
	default:
		return fit("no access", 11) + " " + when
	}
}
