package tui

import (
	"context"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// RouteState is what the way to a host waits for.
type RouteState int

const (
	// RouteApproving: the person has to approve in their browser.
	RouteApproving RouteState = iota
	// RouteConnecting: the gateway is on its way to the host.
	RouteConnecting
	// RouteHostKey: the person has to decide about a new host key.
	RouteHostKey
	// RouteFailed: the person can try again or leave.
	RouteFailed
)

// RouteUpdate is a change on the way.
type RouteUpdate struct {
	State RouteState
	// Gateway, Host and Login replace the names shown so far, unless empty.
	Gateway, Host, Login string
	// URL and Code are for the approval.
	URL, Code string
	// Key is the kind and fingerprint of a new host key.
	Key string
	// Problem is why it failed.
	Problem string
}

// RouteOptions are what the screen shows while the gateway connects to a host, and where.
type RouteOptions struct {
	Screen
	// Person is shown in the corner.
	Person  string
	First   RouteUpdate
	Updates <-chan RouteUpdate
	// Answer gets the decision about a host key, or true for another try. It must not block.
	Answer func(bool)
	// Done ends the screen: the host is reached.
	Done <-chan struct{}
}

// ShowRoute shows the way to a host until Done, or until the person leaves. problem is what went
// wrong last when they left after a failure.
func ShowRoute(ctx context.Context, o RouteOptions) (left bool, problem string, err error) {
	end, err := o.run(ctx, newRouteModel(o), func(send func(tea.Msg), done <-chan struct{}) {
		for {
			select {
			case u := <-o.Updates:
				send(u)
			case <-o.Done:
				send(routeDoneMsg{})
				return
			case <-done:
				return
			}
		}
	})
	if err != nil {
		return false, "", err
	}
	m := end.(routeModel)
	if m.left && m.now.State == RouteFailed {
		problem = m.now.Problem
	}
	return m.left, problem, nil
}

type (
	routeDoneMsg struct{}
	routeTickMsg struct{}
)

// routeModel is the second half of the TUI's way to a host, in the same frame.
type routeModel struct {
	ui            *ui
	person        string
	width, height int
	answer        func(bool)
	now           RouteUpdate
	// failedAt is the step that failed.
	failedAt int
	question *hostKeyQuestion
	copied   bool
	left     bool
}

func newRouteModel(o RouteOptions) routeModel {
	now := time.Now()
	m := routeModel{ui: &ui{theme: NewTheme(true), motion: true, now: now, started: now.Add(-shine)}, person: o.Person, width: o.Width, height: o.Height, answer: o.Answer}
	return m.follow(o.First)
}

// The spinner turns ten times a second, which is little enough for a slow line.
func routeTick() tea.Cmd {
	return tea.Tick(slowFrame, func(time.Time) tea.Msg { return routeTickMsg{} })
}

func (m routeModel) Init() tea.Cmd { return tea.Batch(tea.RequestBackgroundColor, routeTick()) }

func (m routeModel) step() int {
	switch m.now.State {
	case RouteApproving:
		return 1
	case RouteFailed:
		return m.failedAt
	}
	return 2
}

func (m routeModel) follow(u RouteUpdate) routeModel {
	at := m.step()
	keep := func(to *string, old string) {
		if *to == "" {
			*to = old
		}
	}
	keep(&u.Gateway, m.now.Gateway)
	keep(&u.Host, m.now.Host)
	keep(&u.Login, m.now.Login)
	m.now, m.failedAt, m.question, m.copied = u, at, nil, false
	if u.State == RouteHostKey {
		m.question = &hostKeyQuestion{host: u.Host, key: u.Key, shown: time.Now()}
	}
	return m
}

// decide passes an answer on and goes back to waiting.
func (m routeModel) decide(yes bool) routeModel {
	next := RouteUpdate{State: RouteConnecting}
	if m.step() == 1 {
		next.State = RouteApproving
	}
	m = m.follow(next)
	m.answer(yes)
	return m
}

func (m routeModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	m.ui.now = time.Now()
	switch msg := msg.(type) {
	case routeDoneMsg:
		return m, tea.Quit
	case routeTickMsg:
		return m, routeTick()
	case RouteUpdate:
		return m.follow(msg), nil
	case tea.BackgroundColorMsg:
		m.ui.theme = newTheme("certifly", msg.IsDark(), msg.Color)
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.MouseClickMsg:
		if m.question != nil {
			if yes, over := m.question.click(msg, m.ui); over {
				return m.decide(yes), nil
			}
		}
	case tea.KeyPressMsg:
		key := msg.String()
		if key == "ctrl+c" {
			m.left = true
			return m, tea.Quit
		}
		if m.question != nil {
			if yes, over := m.question.press(key, m.ui.now); over {
				return m.decide(yes), nil
			}
			return m, nil
		}
		switch {
		case key == "esc":
			m.left = true
			return m, tea.Quit
		case key == "enter" && m.now.State == RouteFailed:
			return m.decide(true), nil
		case key == "c" && m.now.State == RouteApproving && m.now.URL != "":
			m.copied = true
			return m, tea.SetClipboard(m.now.URL)
		}
	}
	return m, nil
}

func (m routeModel) hints() [][2]string {
	switch {
	case m.question != nil:
		return [][2]string{{"←→", "choose"}, {"↵", "confirm"}, {"esc", "no"}}
	case m.now.State == RouteFailed:
		return [][2]string{{"↵", "try again"}, {"esc", "close"}}
	case m.now.State == RouteApproving && m.now.URL != "":
		label := "copy link"
		if m.copied {
			label = "copied"
		}
		return [][2]string{{"c", label}, {"esc", "cancel"}}
	}
	return [][2]string{{"esc", "cancel"}}
}

func (m routeModel) steps(w int) []string {
	t := m.ui.theme
	list := []step{{text: "Sign in to " + m.now.Gateway}, {text: "Approve in your browser"}, {text: "Connect to " + m.now.Host + " as " + m.now.Login}}
	if m.now.State == RouteApproving && m.now.URL != "" {
		list[1].more = []string{t.Dim.Render("Open this link on any device and compare the code:"), ""}
		// Each part of a long link still leads to all of it.
		for _, part := range strings.Split(ansi.Hardwrap(m.now.URL, w-4, false), "\n") {
			list[1].more = append(list[1].more, t.Row.Hyperlink(m.now.URL).Render(part))
		}
		list[1].more = append(list[1].more, "", "   "+t.Key.Render(strings.Join(strings.Split(m.now.Code, ""), " ")), "")
	}
	if m.step() == 2 {
		list[1].text = "Approved"
	}
	return m.ui.steps(w, list, m.step(), m.now.Problem)
}

func (m routeModel) View() tea.View {
	u, t := m.ui, m.ui.theme
	w, h := max(m.width, 20), max(m.height, 6)
	u.zones.reset()
	// Wider than in the TUI when there is a link, which is easier to copy in one piece.
	inner := min(w-8, 72)
	if m.now.State == RouteApproving {
		inner = min(w-4, max(72, len(m.now.URL)+4))
	}
	failed, at := m.now.State == RouteFailed, tween{from: 1, to: 1}
	lines := m.steps(inner)
	// The steps matter more than the picture.
	if len(lines)+4 <= h-2 {
		lines = append([]string{u.route(inner, at, failed), u.names(inner, at, m.now.Gateway, m.now.Host), "", ""}, lines...)
	}
	for i, l := range lines {
		lines[i] = fit(l, inner)
	}
	bottom := u.hints(m.hints())
	frame := t.frame(w, h, u.logo(), t.Strong.Render(m.person), fit(bottom, min(ansiWidth(bottom), max(w-6, 1))), center(strings.Join(lines, "\n"), w-4, h-2))
	if m.question != nil {
		frame = u.overlay(frame, m.question.view(u, w, h), w)
	}
	v := tea.NewView(u.zones.scan(frame))
	v.AltScreen = true
	v.WindowTitle = "certifly"
	if m.question != nil {
		// Otherwise the mouse is left to the terminal, for the link.
		v.MouseMode = tea.MouseModeCellMotion
	}
	return v
}
