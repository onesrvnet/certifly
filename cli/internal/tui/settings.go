package tui

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/app"
	"github.com/onesrvnet/certifly/cli/internal/config"
)

type (
	signedOutMsg     struct{}
	changeServerMsg  struct{}
	settingsSavedMsg struct{ err error }
)

// setting is one line in Settings: a value to step through, or something to do.
type setting struct {
	label, value string
	// section is the heading above the line.
	section string
	// step goes to the next (1) or previous (-1) value.
	step func(d int) tea.Cmd
	// do is for lines with a button.
	do     func() tea.Cmd
	button string
}

type settingsModel struct {
	ui     *ui
	app    *app.App
	groups []api.HostGroupAccess
	cursor int
	sel    tween
	since  time.Time
	// leaving asks before signing out.
	leaving bool
	// newVersion and updateCommand are set once a newer release was found.
	newVersion, updateCommand string
}

func next(list []string, now string, d int) string {
	return list[(max(slices.Index(list, now), 0)+d+len(list))%len(list)]
}

func (m *settingsModel) save() tea.Cmd {
	err := m.app.Config.Save()
	return func() tea.Msg { return settingsSavedMsg{err} }
}

var (
	themeNames = map[string]string{"auto": "Like the terminal", "light": "Light", "dark": "Dark"}
	colorNames = map[string]string{"certifly": "certifly", "catppuccin": "Catppuccin", "terminal": "Terminal"}
)

func onOff(v bool) string {
	if v {
		return "On"
	}
	return "Off"
}

func (m *settingsModel) list() []setting {
	a := m.app
	var out []setting
	if s := a.Session; s != nil {
		out = append(out, setting{section: "Account", label: "Signed in as", value: s.User.Name + ", " + shortDuration(time.Until(s.ExpiresAt)) + " left", button: "Sign out", do: func() tea.Cmd { m.leaving = true; return nil }})
	}
	out = append(out,
		setting{section: "Account", label: "Server", value: serverHost(a.Config.Server), button: "Change", do: func() tea.Cmd { return func() tea.Msg { return changeServerMsg{} } }},
		setting{section: "Appearance", label: "Theme", value: themeNames[a.Config.Theme], step: func(d int) tea.Cmd {
			a.Config.Theme = next(config.Themes, a.Config.Theme, d)
			return m.save()
		}},
		setting{section: "Appearance", label: "Colours", value: colorNames[a.Config.Colors], step: func(d int) tea.Cmd {
			a.Config.Colors = next(config.ColorSchemes, a.Config.Colors, d)
			return m.save()
		}},
		setting{section: "Appearance", label: "Animations", value: onOff(a.Config.Animations), step: func(int) tea.Cmd {
			a.Config.Animations = !a.Config.Animations
			return m.save()
		}},
		setting{section: "Appearance", label: "Mouse", value: onOff(a.Config.Mouse), step: func(int) tea.Cmd {
			a.Config.Mouse = !a.Config.Mouse
			return m.save()
		}},
	)
	for _, g := range m.groups {
		if len(g.Logins) < 2 {
			continue
		}
		value := a.Config.DefaultLogins[g.Slug]
		if !slices.Contains(g.Logins, value) {
			value = g.Logins[0]
		}
		out = append(out, setting{section: "First login on new hosts", label: g.Name, value: value, step: func(d int) tea.Cmd {
			if a.Config.DefaultLogins == nil {
				a.Config.DefaultLogins = map[string]string{}
			}
			a.Config.DefaultLogins[g.Slug] = next(g.Logins, value, d)
			return m.save()
		}})
	}
	if m.newVersion != "" {
		out = append(out, setting{section: "Update", label: m.newVersion, value: m.updateCommand, button: "Copy command", do: func() tea.Cmd { return tea.SetClipboard(m.updateCommand) }})
	}
	return out
}

func (m *settingsModel) setCursor(i int) {
	n := len(m.list())
	m.cursor = (i + n) % n
	m.ui.moveTo(&m.sel, float64(m.cursor), glide)
}

// change steps the selected line or does what its button says.
func (m *settingsModel) change(d int) tea.Cmd {
	list := m.list()
	s := list[min(m.cursor, len(list)-1)]
	if s.step != nil {
		return s.step(d)
	}
	return s.do()
}

// byLabel steps the line with this label, wherever the cursor is.
func (m *settingsModel) byLabel(label string) tea.Cmd {
	for _, s := range m.list() {
		if s.label == label && s.step != nil {
			return s.step(1)
		}
	}
	return nil
}

func (m *settingsModel) signOut() tea.Cmd {
	m.leaving = false
	a := m.app
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = a.Logout(ctx)
		return signedOutMsg{}
	}
}

func (m *settingsModel) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.MouseWheelMsg:
		switch msg.Button {
		case tea.MouseWheelUp:
			m.setCursor(max(m.cursor-1, 0))
		case tea.MouseWheelDown:
			m.setCursor(min(m.cursor+1, len(m.list())-1))
		}
	case tea.KeyPressMsg:
		if m.leaving {
			if msg.String() == "y" {
				return m.signOut()
			}
			m.leaving = false
			return nil
		}
		switch msg.String() {
		case "up", "k":
			m.setCursor(m.cursor - 1)
		case "down", "j":
			m.setCursor(m.cursor + 1)
		case "right", "l", "enter", "space":
			return m.change(1)
		case "left", "h":
			if s := m.list()[m.cursor]; s.step != nil {
				return s.step(-1)
			}
		}
	}
	return nil
}

func (m *settingsModel) click(id string) tea.Cmd {
	kind, rest, _ := strings.Cut(id, ":")
	i, err := strconv.Atoi(rest)
	if err != nil || i >= len(m.list()) {
		return nil
	}
	switch kind {
	case "setting":
		m.setCursor(i)
	case "next", "do":
		m.setCursor(i)
		return m.change(1)
	case "previous":
		m.setCursor(i)
		return m.change(-1)
	}
	return nil
}

func (m *settingsModel) moving() bool {
	return m.sel.moving(m.ui.now) || m.ui.appearing(14, m.since)
}

func (m *settingsModel) help() [][2]string {
	if m.leaving {
		return [][2]string{{"y", "sign out"}, {"n", "cancel"}}
	}
	return [][2]string{{"↵", "change"}, {"↑↓", "move"}, {"←→", "values"}}
}

func (m *settingsModel) View(width int) string {
	u, t := m.ui, m.ui.theme
	var lines []string
	section := ""
	list := m.list()
	labelW := 14
	for _, s := range list {
		labelW = min(max(labelW, ansiWidth(s.label)+2), 26)
	}
	for i, s := range list {
		if s.section != section {
			if section != "" {
				lines = append(lines, "")
			}
			section = s.section
			lines = append(lines, "  "+t.Section.Render(section))
		}
		n := strconv.Itoa(i)
		value := t.Row.Render(s.value)
		if s.step != nil {
			value = u.link("previous:"+n, t.Key, "‹") + " " + t.Row.Render(s.value) + " " + u.link("next:"+n, t.Key, "›")
		}
		line := fit(t.Dim.Render(truncate(s.label, labelW-1)), labelW) + value
		if s.button != "" {
			b := u.button("do:"+n, s.button, false)
			line = fit(line, width-3-ansiWidth(b)) + " " + b
		}
		if s.button == "Sign out" && m.leaving {
			ask := t.Warn.Render("Sign out? ") + u.button("key:y", "Yes", true) + " " + u.button("key:n", "No", false)
			line = fit(line, width-3-ansiWidth(ask)) + " " + ask
		}
		lines = append(lines, u.zones.mark("setting:"+n, u.selectedRow(line, width, u.highlight(m.sel, i))))
	}
	for i := range lines {
		lines[i] = u.appear(lines[i], i, m.since)
	}
	return strings.Join(lines, "\n")
}
