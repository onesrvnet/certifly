package tui

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/app"
)

// command is one entry of the palette.
type command struct {
	kind, label string
	run         func(*Model) tea.Cmd
}

// paletteModel searches hosts and actions in one box.
type paletteModel struct {
	ui     *ui
	input  textinput.Model
	all    []command
	shown  []command
	cursor int
	sel    tween
}

const (
	paletteRows = 10
	// paletteRecent is how many recent hosts come before the actions.
	paletteRecent = 3
)

func newPalette(u *ui, all []command) (*paletteModel, tea.Cmd) {
	in := textinput.New()
	in.Prompt = ""
	in.Placeholder = "Search hosts and actions"
	in.SetWidth(48)
	p := &paletteModel{ui: u, input: in, all: all}
	p.find()
	return p, p.input.Focus()
}

func (p *paletteModel) find() {
	q := strings.ToLower(strings.TrimSpace(p.input.Value()))
	type scored struct {
		command
		score int
	}
	var found []scored
	for _, c := range p.all {
		if score, _, ok := fuzzy(q, strings.ToLower(c.label)); ok {
			found = append(found, scored{c, score})
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].score > found[j].score })
	p.shown = nil
	for _, f := range found[:min(len(found), paletteRows)] {
		p.shown = append(p.shown, f.command)
	}
	p.cursor, p.sel = 0, tween{}
}

func (p *paletteModel) setCursor(i int) {
	if n := len(p.shown); n > 0 {
		p.cursor = (i + n) % n
		p.ui.moveTo(&p.sel, float64(p.cursor), glide)
	}
}

// update returns the chosen command, if one was chosen.
func (p *paletteModel) update(msg tea.Msg) (*command, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.MouseWheelMsg:
		switch msg.Button {
		case tea.MouseWheelUp:
			p.setCursor(max(p.cursor-1, 0))
		case tea.MouseWheelDown:
			p.setCursor(min(p.cursor+1, len(p.shown)-1))
		}
		return nil, nil
	case tea.KeyPressMsg:
		switch msg.String() {
		case "up", "ctrl+p":
			p.setCursor(p.cursor - 1)
			return nil, nil
		case "down", "ctrl+n":
			p.setCursor(p.cursor + 1)
			return nil, nil
		case "enter":
			if p.cursor < len(p.shown) {
				return &p.shown[p.cursor], nil
			}
			return nil, nil
		}
	}
	before := p.input.Value()
	var cmd tea.Cmd
	p.input, cmd = p.input.Update(msg)
	if p.input.Value() != before {
		p.find()
	}
	return nil, cmd
}

func (p *paletteModel) click(id string) *command {
	rest, ok := strings.CutPrefix(id, "command:")
	if i, err := strconv.Atoi(rest); ok && err == nil && i < len(p.shown) {
		return &p.shown[i]
	}
	return nil
}

func (p *paletteModel) View(width int) string {
	u, t := p.ui, p.ui.theme
	w := min(width-4, 60)
	inner := w - 4
	lines := []string{t.Key.Render("⌕ ") + p.input.View(), ""}
	for i, c := range p.shown {
		k := u.highlight(p.sel, i)
		if k == 0 && u.hover == "command:"+strconv.Itoa(i) {
			k = 0.4
		}
		line := fit(t.Row.Render(truncate(c.label, inner-14)), inner-12) + t.Dim.Render(c.kind)
		lines = append(lines, u.zones.mark("command:"+strconv.Itoa(i), u.selectedRow(line, inner, k)))
	}
	if len(p.shown) == 0 {
		lines = append(lines, t.Dim.Render("Nothing found."))
	}
	// The box keeps its height while the results get fewer.
	for len(lines) < paletteRows+2 {
		lines = append(lines, "")
	}
	return t.panel("Go to", w, len(lines)+2, true, strings.Join(lines, "\n"))
}

// commands is everything the palette offers: recent hosts, actions, screens, then the other hosts.
func (m *Model) commands() []command {
	act := func(label string, run func(*Model) tea.Cmd) command { return command{"Action", label, run} }
	host := func(h api.ReachableHost) command {
		return command{"Host", app.HostName(h), func(m *Model) tea.Cmd {
			return m.connect(connectTarget{h, m.hosts.loginFor(h)})
		}}
	}
	list := []command{}
	recent := map[string]bool{}
	for _, v := range m.history.Recent {
		if len(recent) == paletteRecent {
			break
		}
		if i := slices.IndexFunc(m.overview.Hosts, func(h api.ReachableHost) bool { return h.ID == v.HostID }); i >= 0 && !recent[v.HostID] {
			recent[v.HostID] = true
			list = append(list, host(m.overview.Hosts[i]))
		}
	}
	for _, s := range m.overview.Sessions {
		if canEnd(s) {
			list = append(list, act("End session "+s.Login+"@"+s.Host.Name, func(m *Model) tea.Cmd {
				cmd := m.show(tabSessions)
				m.sessions.setCursor(slices.IndexFunc(m.sessions.list, func(o sessionRow) bool { return o.ID == s.ID }))
				m.sessions.askEnd()
				return cmd
			}))
		}
	}
	list = append(list,
		act("Register YubiKey", func(m *Model) tea.Cmd { return tea.Batch(m.show(tabKeys), m.keys.register()) }),
		act("Next colours", func(m *Model) tea.Cmd { return m.settings.byLabel("Colours") }),
		act("Next theme", func(m *Model) tea.Cmd { return m.settings.byLabel("Theme") }),
		act("Animations on or off", func(m *Model) tea.Cmd { return m.settings.byLabel("Animations") }),
		act("Refresh", func(m *Model) tea.Cmd { return m.refresh() }),
		act("Sign out", func(m *Model) tea.Cmd {
			cmd := m.show(tabSettings)
			m.settings.setCursor(0)
			m.settings.leaving = true
			return cmd
		}),
		act("Quit", func(*Model) tea.Cmd { return tea.Quit }),
	)
	for i, name := range tabNames {
		list = append(list, command{"Screen", name, func(m *Model) tea.Cmd { return m.show(tab(i)) }})
	}
	for _, h := range m.overview.Hosts {
		if !recent[h.ID] {
			list = append(list, host(h))
		}
	}
	return list
}
