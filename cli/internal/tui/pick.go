package tui

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/app"
)

// Screen is a terminal that is not the one of this process.
type Screen struct {
	Input  io.Reader
	Output io.Writer
	// Env holds TERM and what else the terminal said about itself.
	Env           []string
	Width, Height int
	// Resized delivers new sizes until the program ends.
	Resized <-chan [2]int
}

// run shows a model on the screen until it quits. follow, if any, runs next to it and sends it news.
func (s Screen) run(ctx context.Context, m tea.Model, follow func(send func(tea.Msg), done <-chan struct{})) (tea.Model, error) {
	p := tea.NewProgram(m, tea.WithContext(ctx), tea.WithInput(s.Input), tea.WithOutput(s.Output), tea.WithEnvironment(s.Env),
		tea.WithColorProfile(colorprofile.Env(s.Env)), tea.WithWindowSize(s.Width, s.Height), tea.WithoutSignals())
	done := make(chan struct{})
	defer close(done)
	if follow != nil {
		go follow(p.Send, done)
	}
	go func() {
		for {
			select {
			case size := <-s.Resized:
				p.Send(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
			case <-done:
				return
			}
		}
	}()
	end, err := p.Run()
	if err != nil && errors.Is(err, tea.ErrProgramKilled) && ctx.Err() != nil {
		err = ctx.Err()
	}
	return end, err
}

// PickOptions are what the picker shows, and where.
type PickOptions struct {
	Screen
	Hosts []api.ReachableHost
	// Person is shown in the corner.
	Person string
}

// Pick shows the host picker and returns the chosen host and login, or ok false when the person
// left without choosing.
func Pick(ctx context.Context, o PickOptions) (host, login string, ok bool, err error) {
	end, err := o.run(ctx, newPickModel(o), nil)
	if err != nil {
		return "", "", false, err
	}
	if chosen := end.(pickModel).chosen; chosen != nil {
		return app.HostName(chosen.host), chosen.login, true, nil
	}
	return "", "", false, nil
}

// pickModel is the host list on its own, in the frame of the TUI. Every frame travels over the
// network, so nothing glides or fades here and the mouse reports only clicks and the wheel.
type pickModel struct {
	ui            *ui
	hosts         hostsModel
	person        string
	width, height int
	chosen        *connectTarget
	clicked       string
	clickedAt     time.Time
}

func newPickModel(o PickOptions) pickModel {
	u := &ui{theme: NewTheme(true), now: time.Now()}
	m := pickModel{ui: u, person: o.Person, width: o.Width, height: o.Height, hosts: newHostsModel(u)}
	m.hosts.setHosts(o.Hosts, app.History{})
	m.hosts.setRows(m.height - 2 - headRows)
	return m
}

func (m pickModel) Init() tea.Cmd { return tea.RequestBackgroundColor }

func (m pickModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	m.ui.now = time.Now()
	var cmd tea.Cmd
	var action hostAction
	switch msg := msg.(type) {
	case tea.BackgroundColorMsg:
		m.ui.theme = newTheme("certifly", msg.IsDark(), msg.Color)
		return m, nil
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.hosts.setRows(m.height - 2 - headRows)
		return m, nil
	case tea.MouseClickMsg:
		if msg.Button != tea.MouseLeft {
			return m, nil
		}
		id := m.ui.zones.hit(msg.X, msg.Y)
		if sign, ok := strings.CutPrefix(id, "key:"); ok {
			return m.Update(pressed(sign))
		}
		double := id != "" && id == m.clicked && m.ui.now.Sub(m.clickedAt) < doubleClick
		m.clicked, m.clickedAt = id, m.ui.now
		cmd, action = m.hosts.click(id, double)
	case tea.KeyPressMsg:
		if key := msg.String(); key == "ctrl+c" || key == "ctrl+d" || (key == "q" && !m.hosts.searching) {
			return m, tea.Quit
		}
		m.hosts, cmd, action = m.hosts.Update(msg)
	default:
		m.hosts, cmd, action = m.hosts.Update(msg)
	}
	if action.connect != nil {
		m.chosen = action.connect
		return m, tea.Quit
	}
	return m, cmd
}

func (m pickModel) View() tea.View {
	u, t := m.ui, m.ui.theme
	w, h := max(m.width, 20), max(m.height, 6)
	u.zones.reset()
	hints := m.hosts.help()
	if !m.hosts.searching {
		hints = append(hints, [2]string{"q", "quit"})
	}
	body := ""
	if list := w - 4; w >= wideFrom && len(m.hosts.shown) > 0 {
		list -= detailWidth + 1
		body = beside(h-2, t.panel("Hosts", list, h-2, true, m.hosts.View(list-4)), " ",
			t.panel("Details", detailWidth, h-2, false, m.hosts.detail(detailWidth-4, func(api.ReachableHost) [][2]string { return nil })))
	} else {
		body = m.hosts.View(w - 4)
	}
	bottom := u.hints(hints)
	v := tea.NewView(u.zones.scan(t.frame(w, h, u.logo(), t.Strong.Render(m.person), fit(bottom, min(ansiWidth(bottom), max(w-6, 1))), body)))
	v.AltScreen = true
	v.WindowTitle = "certifly"
	v.MouseMode = tea.MouseModeCellMotion
	return v
}
