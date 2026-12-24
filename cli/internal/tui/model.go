// Package tui is the certifly terminal UI: setup, the list of hosts, connecting, sessions, keys and
// settings, and the host setup screens.
package tui

import (
	"context"
	"image/color"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/app"
	"github.com/onesrvnet/certifly/cli/internal/connect"
	"github.com/onesrvnet/certifly/cli/internal/update"
)

type tab int

const (
	tabHosts tab = iota
	tabSessions
	tabKeys
	tabSettings
)

var tabNames = []string{"Hosts", "Sessions", "Keys", "Settings"}

type sessionRow = api.SSHSession

// Messages between the commands and the model.
type (
	overviewMsg struct {
		ov  app.Overview
		err error
	}
	// tickMsg comes every second, for times on screen; frameMsg while something moves.
	tickMsg   time.Time
	frameMsg  time.Time
	updateMsg struct{ version, command string }
)

// flash is the short line at the bottom after something happened.
type flash struct {
	text string
	ok   bool
	at   time.Time
}

const flashTime = 5 * time.Second

// Model is the root of the person's TUI.
type Model struct {
	app           *app.App
	ui            *ui
	width, height int
	// dark and back are what the terminal said about its background.
	dark bool
	back color.Color

	setup *setupModel
	way   *connectModel
	find  *paletteModel

	tab      tab
	tabAt    tween
	hosts    hostsModel
	sessions sessionsModel
	keys     keysModel
	settings settingsModel

	overview app.Overview
	history  app.History
	loading  bool
	err      error
	flash    flash
	// framing is set while a frameMsg is on its way.
	framing bool
	// read is when the sessions were last asked for.
	read time.Time

	clicked   string
	clickedAt time.Time
}

// New builds the TUI; it opens on the setup unless the session is still valid.
func New(a *app.App) Model {
	now := time.Now()
	u := &ui{motion: a.Config.Animations, now: now, started: now}
	m := Model{app: a, ui: u, dark: true, history: app.LoadHistory()}
	m.setTheme()
	m.hosts = newHostsModel(u)
	m.hosts.pins, m.hosts.firstLogin = true, a.Login
	m.sessions = sessionsModel{ui: u, app: a}
	m.keys = keysModel{ui: u, app: a}
	m.settings = settingsModel{ui: u, app: a}
	if a.SignedIn() {
		m.loading = true
	} else {
		s := newSetup(u, a)
		m.setup = &s
	}
	return m
}

// Init asks the terminal for its background and starts loading.
func (m Model) Init() tea.Cmd {
	cmds := []tea.Cmd{tea.RequestBackgroundColor, tick(), checkUpdate(), func() tea.Msg { return frameMsg(time.Now()) }}
	if m.setup != nil {
		cmds = append(cmds, m.setup.Init())
	} else {
		cmds = append(cmds, fetch(m.app))
	}
	return tea.Batch(cmds...)
}

// checkUpdate looks for a newer release, at most once a day (update.Available remembers).
func checkUpdate() tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		version, ok := update.Available(ctx, app.Version, update.CachePath(), time.Now())
		if !ok {
			return nil
		}
		command := "certifly update"
		if exe, err := update.Executable(); err == nil {
			command = update.Command(exe)
		}
		return updateMsg{version: version, command: command}
	}
}

func tick() tea.Cmd { return tea.Tick(time.Second, func(t time.Time) tea.Msg { return tickMsg(t) }) }

func fetch(a *app.App) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		ov, err := a.Fetch(ctx)
		return overviewMsg{ov: ov, err: err}
	}
}

func (m *Model) refresh() tea.Cmd {
	m.loading, m.err = true, nil
	return fetch(m.app)
}

func (m *Model) setTheme() {
	dark := m.dark
	switch m.app.Config.Theme {
	case "light":
		dark = false
	case "dark":
		dark = true
	}
	back := m.back
	if dark != m.dark {
		back = nil
	}
	m.ui.theme = newTheme(m.app.Config.Colors, dark, back)
	m.ui.motion = m.app.Config.Animations
}

func (m *Model) say(text string, ok bool) { m.flash = flash{text, ok, m.ui.now} }

// show switches the screen.
func (m *Model) show(t tab) tea.Cmd {
	if t == m.tab {
		return nil
	}
	m.tab = t
	m.ui.moveTo(&m.tabAt, float64(t), 180*time.Millisecond)
	now := m.ui.now
	switch t {
	case tabHosts:
		m.hosts.since = now
	case tabSessions:
		m.sessions.since, m.read = now, now
		return m.sessions.load()
	case tabKeys:
		m.keys.since = now
	case tabSettings:
		m.settings.since = now
	}
	return nil
}

// connect opens the way to a host.
func (m *Model) connect(to connectTarget) tea.Cmd {
	way, cmd := startConnect(m.ui, m.app, m.overview, to)
	if noKey(way.err) {
		m.say("You need a registered key for this host", false)
		return m.show(tabKeys)
	}
	if way.err == nil && !connect.Supported() {
		way.close()
		return direct(m.ui, way.target, to)
	}
	m.way = way
	return cmd
}

// startSetup goes back to signing in.
func (m *Model) startSetup(server bool) tea.Cmd {
	m.overview, m.err, m.loading = app.Overview{}, nil, false
	s := newSetup(m.ui, m.app)
	if server {
		s.goTo(stepServer)
		m.setup = &s
		return s.server.Focus()
	}
	m.setup = &s
	return s.Init()
}

// Update handles a message and keeps frames coming while something moves.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if _, ok := msg.(frameMsg); ok {
		m.framing = false
	}
	m.ui.now = time.Now()
	cmd := (&m).handle(msg)
	if every := m.frames(); every > 0 && !m.framing {
		m.framing = true
		cmd = tea.Batch(cmd, tea.Tick(every, func(t time.Time) tea.Msg { return frameMsg(t) }))
	}
	return m, cmd
}

// frames is the time to the next frame, or 0 while everything stands still.
func (m *Model) frames() time.Duration {
	u := m.ui
	if !u.motion {
		return 0
	}
	fast := u.shining() || m.tabAt.moving(u.now) || m.flash.text != "" && u.now.Before(m.flash.at.Add(flashFade))
	slow := m.loading
	switch {
	case m.way != nil:
		// The light on the route needs the smooth pace too.
		fast = fast || m.way.err == nil
	case m.setup != nil:
		fast = fast || m.setup.bar.moving(u.now)
		slow = slow || m.setup.waiting()
	default:
		if m.find != nil {
			fast = fast || m.find.sel.moving(u.now)
		}
		switch m.tab {
		case tabHosts:
			fast = fast || m.hosts.moving()
		case tabSessions:
			fast = fast || m.sessions.moving()
		case tabKeys:
			fast = fast || m.keys.moving()
			slow = slow || m.keys.reg != nil && m.keys.reg.err == nil || m.keys.adding != nil || m.keys.removing != nil && m.keys.removing.waiting
		case tabSettings:
			fast = fast || m.settings.moving()
		}
	}
	switch {
	case fast:
		return fastFrame
	case slow:
		return slowFrame
	}
	return 0
}

func (m *Model) handle(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.BackgroundColorMsg:
		m.dark, m.back = msg.IsDark(), msg.Color
		m.setTheme()
		return nil
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.ui.height = msg.Height
		m.layout()
		return nil
	case frameMsg:
		return nil
	case tickMsg:
		cmd := tick()
		if m.flash.text != "" && m.ui.now.After(m.flash.at.Add(flashTime)) {
			m.flash = flash{}
		}
		if m.setup == nil && m.way == nil && m.tab == tabSessions && m.ui.now.After(m.read.Add(refreshSessions)) {
			m.read = m.ui.now
			return tea.Batch(cmd, m.sessions.load())
		}
		return cmd
	case updateMsg:
		m.settings.newVersion, m.settings.updateCommand = msg.version, msg.command
		return nil
	case tea.MouseMotionMsg:
		m.ui.hover = m.ui.zones.hit(msg.X, msg.Y)
		return nil
	case tea.MouseClickMsg:
		if msg.Button != tea.MouseLeft {
			return nil
		}
		return m.click(m.ui.zones.hit(msg.X, msg.Y))
	case tea.MouseReleaseMsg:
		return nil
	case setupDoneMsg:
		if m.setup == nil {
			return nil
		}
		m.setup = nil
		m.ui.started = m.ui.now
		return m.refresh()
	case signedOutMsg:
		return m.startSetup(false)
	case changeServerMsg:
		return m.startSetup(true)
	case settingsSavedMsg:
		m.setTheme()
		if msg.err != nil {
			m.say(msg.err.Error(), false)
		}
		return nil
	case openMsg:
		if m.way == nil || m.way.conn != msg.conn {
			return nil
		}
		m.history.Visited(m.way.to.host.ID, m.way.to.login, m.ui.now)
		_ = m.history.Save()
		return m.way.shell()
	case shellMsg:
		m.way = nil
		m.say(msg.ending())
		m.hosts.since = m.ui.now
		return m.refresh()
	case tea.KeyPressMsg:
		if msg.String() == "ctrl+c" {
			return m.quit()
		}
	}
	if m.setup != nil {
		s, cmd := m.setup.Update(msg)
		m.setup = &s
		return cmd
	}
	switch msg := msg.(type) {
	case overviewMsg:
		return m.loaded(msg)
	case sessionsMsg:
		if msg.err == nil {
			m.overview.Sessions = msg.list
			m.sessions.set(msg.list)
		} else if isAuthError(msg.err) {
			return m.startSetup(false)
		}
		return nil
	case sessionEndedMsg:
		if msg.err != nil {
			m.say(msg.err.Error(), false)
		} else {
			m.say("Ending the session on "+msg.name, true)
		}
		return m.sessions.load()
	case keyAddedMsg:
		m.keys.reg = nil
		m.say("Added the key "+msg.name, true)
		return m.refresh()
	case keyRemovedMsg:
		m.say("Removed the key "+msg.name, true)
		return m.refresh()
	case keyRevokedMsg:
		return m.keys.update(msg)
	case keyWatchMsg:
		return m.keys.update(msg)
	}
	if _, ok := regOf(msg); ok {
		return m.keys.update(msg)
	}
	if m.way != nil {
		if key, ok := msg.(tea.KeyPressMsg); ok && key.String() == "esc" {
			m.way.close()
			m.way = nil
			return nil
		}
		return m.way.update(msg)
	}
	if m.find != nil {
		if key, ok := msg.(tea.KeyPressMsg); ok && (key.String() == "esc" || key.String() == "ctrl+k") {
			m.find = nil
			return nil
		}
		chosen, cmd := m.find.update(msg)
		return m.run(chosen, cmd)
	}
	return m.main(msg)
}

func (m *Model) quit() tea.Cmd {
	if m.way != nil {
		// Give ssh its end before the process is gone.
		if c := m.way.conn; c != nil {
			return tea.Sequence(func() tea.Msg { c.Close(); return nil }, tea.Quit)
		}
	}
	if m.keys.reg != nil {
		m.keys.reg.stop()
	}
	if m.setup != nil && m.setup.keys.reg != nil {
		m.setup.keys.reg.stop()
	}
	return tea.Quit
}

func (m *Model) run(c *command, cmd tea.Cmd) tea.Cmd {
	if c == nil {
		return cmd
	}
	m.find = nil
	return tea.Batch(cmd, c.run(m))
}

func (m *Model) loaded(msg overviewMsg) tea.Cmd {
	m.loading, m.err = false, msg.err
	if msg.err != nil {
		if msg.err == app.ErrNotSignedIn || isAuthError(msg.err) {
			return m.startSetup(false)
		}
		return nil
	}
	m.overview = msg.ov
	m.keys.ov = msg.ov
	m.keys.setCursor(m.keys.cursor)
	m.settings.groups = msg.ov.Access.HostGroups
	m.sessions.set(msg.ov.Sessions)
	m.hosts.setHosts(msg.ov.Hosts, m.history)
	return nil
}

// typing reports whether letters go to an input or a question instead of the shortcuts.
func (m *Model) typing() bool {
	return m.tab == tabHosts && m.hosts.searching || m.tab == tabSessions && m.sessions.ending != "" ||
		m.tab == tabKeys && (m.keys.reg != nil || m.keys.removing != nil) || m.tab == tabSettings && m.settings.leaving
}

func (m *Model) main(msg tea.Msg) tea.Cmd {
	if key, ok := msg.(tea.KeyPressMsg); ok {
		if key.String() == "ctrl+k" {
			var cmd tea.Cmd
			m.find, cmd = newPalette(m.ui, m.commands())
			return cmd
		}
		if !m.typing() {
			switch k := key.String(); k {
			case "q":
				return m.quit()
			case "1", "2", "3", "4":
				return m.show(tab(k[0] - '1'))
			case "tab":
				if m.tab != tabHosts {
					return m.show((m.tab + 1) % tab(len(tabNames)))
				}
			case "shift+tab":
				return m.show((m.tab + tab(len(tabNames)) - 1) % tab(len(tabNames)))
			case "ctrl+r":
				return m.refresh()
			}
			if m.err != nil {
				if key.String() == "enter" {
					return m.refresh()
				}
				return nil
			}
		}
	}
	switch m.tab {
	case tabSessions:
		return m.sessions.update(msg)
	case tabKeys:
		return m.keys.update(msg)
	case tabSettings:
		return m.settings.update(msg)
	}
	var cmd tea.Cmd
	var action hostAction
	m.hosts, cmd, action = m.hosts.Update(msg)
	return m.hostAction(cmd, action)
}

func (m *Model) hostAction(cmd tea.Cmd, action hostAction) tea.Cmd {
	switch {
	case action.connect != nil:
		return tea.Batch(cmd, m.connect(*action.connect))
	case action.pin != "":
		if m.history.ToggleFavourite(action.pin) {
			m.say("Added to favourites", true)
		} else {
			m.say("Removed from favourites", true)
		}
		if err := m.history.Save(); err != nil {
			m.say(err.Error(), false)
		}
		m.hosts.history = m.history
		m.hosts.apply(true)
	}
	return cmd
}

const doubleClick = 400 * time.Millisecond

func (m *Model) click(id string) tea.Cmd {
	double := id != "" && id == m.clicked && m.ui.now.Sub(m.clickedAt) < doubleClick
	m.clicked, m.clickedAt = id, m.ui.now
	if double {
		m.clicked = ""
	}
	if sign, ok := strings.CutPrefix(id, "key:"); ok {
		return m.handle(pressed(sign))
	}
	switch {
	case m.setup != nil:
		return m.setup.click(id)
	case m.way != nil:
		return nil
	case m.find != nil:
		if id == "" {
			m.find = nil
			return nil
		}
		return m.run(m.find.click(id), nil)
	}
	if n, ok := strings.CutPrefix(id, "tab:"); ok {
		i, _ := strconv.Atoi(n)
		return m.show(tab(i))
	}
	switch m.tab {
	case tabSessions:
		return m.sessions.click(id, double)
	case tabKeys:
		return m.keys.click(id)
	case tabSettings:
		return m.settings.click(id)
	}
	cmd, action := m.hosts.click(id, double)
	return m.hostAction(cmd, action)
}

// --- drawing ---

const (
	sidebarWidth = 18
	// wideFrom is the window width from which there is a sidebar and details next to the list.
	wideFrom    = 100
	detailWidth = 34
	flashFade   = 600 * time.Millisecond
)

func (m *Model) wide() bool { return m.width >= wideFrom }

func (m *Model) layout() {
	rows := m.height - 2
	if m.wide() {
		rows -= 2
	} else {
		rows -= 3
	}
	m.hosts.setRows(rows - headRows)
	m.sessions.rows = rows - headRows
	m.sessions.scroll()
}

// View draws the frame and the screen in front.
func (m Model) View() tea.View {
	u, t := m.ui, m.ui.theme
	w, h := m.width, m.height
	if w == 0 {
		w, h = 100, 30
	}
	u.zones.reset()
	right := ""
	if m.app.Session != nil && m.setup == nil {
		right = t.Strong.Render(truncate(m.app.Session.User.Username, 20)) + t.Dim.Render("  "+truncate(serverHost(m.app.Config.Server), 40))
	}
	var body string
	var hints [][2]string
	switch {
	case m.setup != nil:
		body, hints = m.setup.View(w-4, h-2), m.setup.help()
	case m.way != nil:
		body, hints = m.way.View(w-4, h-2), m.way.hints()
	default:
		body, hints = m.viewMain(w-4, h-2), m.help()
	}
	bottom := u.hints(hints)
	if m.flash.text != "" && m.setup == nil && m.way == nil {
		bottom = m.viewFlash(w - 8)
	}
	frame := t.frame(w, h, u.logo(), right, fit(bottom, min(ansiWidth(bottom), w-6)), body)
	if m.find != nil {
		frame = u.overlay(frame, m.find.View(w), w)
	}
	v := tea.NewView(u.zones.scan(frame))
	v.AltScreen = true
	v.WindowTitle = "certifly"
	if m.app.Config.Mouse {
		v.MouseMode = tea.MouseModeAllMotion
	}
	return v
}

func (m Model) viewFlash(width int) string {
	t := m.ui.theme
	mark, c := "✓ ", t.Success
	if !m.flash.ok {
		mark, c = "✗ ", t.Danger
	}
	text := truncate(mark+m.flash.text, width-2)
	k := 1.0
	if m.ui.motion {
		k = progress(m.flash.at, flashFade, m.ui.now)
	}
	if k < 1 && !t.Flat {
		// A short light behind the text that fades away.
		return lipgloss.NewStyle().Background(t.blend(c, t.Back, k)).Foreground(t.blend(t.Back, c, k)).Bold(true).Render(" " + text + " ")
	}
	return lipgloss.NewStyle().Foreground(c).Bold(true).Render(" " + text + " ")
}

func (m Model) help() [][2]string {
	if m.err != nil {
		return [][2]string{{"↵", "try again"}, {"q", "quit"}}
	}
	var out [][2]string
	switch m.tab {
	case tabHosts:
		out = m.hosts.help()
	case tabSessions:
		out = m.sessions.help()
	case tabKeys:
		out = m.keys.help()
	case tabSettings:
		out = m.settings.help()
	}
	if (&m).typing() {
		return out
	}
	return append(out, [2]string{"ctrl+k", "go to"}, [2]string{"q", "quit"})
}

// content is the screen of the current tab.
func (m Model) content(width int) string {
	u, t := m.ui, m.ui.theme
	switch {
	case m.err != nil:
		return t.Bad.Width(width).Render("✗ "+m.err.Error()) + "\n\n" + u.button("key:↵", "Try again", true)
	case m.loading && m.overview.Access.User.ID == "":
		return u.spinner() + t.Dim.Render(" Loading")
	}
	switch m.tab {
	case tabSessions:
		return m.sessions.View(width)
	case tabKeys:
		return m.keys.View(width)
	case tabSettings:
		return m.settings.View(width)
	}
	return m.hosts.View(width)
}

func (m Model) viewMain(width, height int) string {
	t := m.ui.theme
	if !(&m).wide() {
		return m.tabs(width) + "\n" + m.content(width)
	}
	list := width - sidebarWidth - 1
	details := m.tab == tabHosts && m.err == nil && len(m.hosts.shown) > 0
	if details {
		list -= detailWidth + 1
	}
	panels := []string{m.sidebar(height), " ", t.panel(tabNames[m.tab], list, height, true, m.content(list-4))}
	if details {
		panels = append(panels, " ", t.panel("Details", detailWidth, height, false, m.hosts.detail(detailWidth-4, m.about)))
	}
	return beside(height, panels...)
}

// beside puts blocks next to each other. lipgloss would do it too, but would lose the click marks.
func beside(height int, blocks ...string) string {
	rows := make([]string, height)
	for _, b := range blocks {
		lines := strings.Split(b, "\n")
		wide := 0
		for _, l := range lines {
			wide = max(wide, ansiWidth(l))
		}
		for i := range rows {
			line := ""
			if i < len(lines) {
				line = lines[i]
			}
			rows[i] += fit(line, wide)
		}
	}
	return strings.Join(rows, "\n")
}

// about adds the gateway, the last visit and running sessions to a host's details.
func (m Model) about(h api.ReachableHost) [][2]string {
	var out [][2]string
	t := m.ui.theme
	if g, ok := m.overview.Group(h.HostGroup.ID); ok {
		if g.Gateway != nil {
			out = append(out, [2]string{"Through", g.Gateway.Name})
		} else {
			out = append(out, [2]string{"Through", t.Warn.Render("no gateway")})
		}
	}
	if i := slices.IndexFunc(m.history.Recent, func(v app.Visit) bool { return v.HostID == h.ID }); i >= 0 {
		out = append(out, [2]string{"Last used", ago(time.Since(m.history.Recent[i].At))})
	}
	running := 0
	for _, s := range m.overview.Sessions {
		if s.Status == "active" && s.Host.ID == h.ID {
			running++
		}
	}
	if running > 0 {
		out = append(out, [2]string{"Sessions", t.OK.Render(strconv.Itoa(running) + " running")})
	}
	return out
}

func (m Model) sidebar(height int) string {
	u, t := m.ui, m.ui.theme
	lines := []string{""}
	for i, name := range tabNames {
		k := u.highlight(m.tabAt, i)
		id := "tab:" + strconv.Itoa(i)
		st := t.Row
		if tab(i) == m.tab {
			st = t.Title
		}
		if k == 0 && u.hover == id {
			k = 0.4
		}
		lines = append(lines, u.zones.mark(id, u.selectedRow(t.Key.Render(strconv.Itoa(i+1))+" "+st.Render(name), sidebarWidth, k)))
	}
	if m.settings.newVersion != "" {
		for len(lines) < height-3 {
			lines = append(lines, "")
		}
		lines = append(lines, "  "+t.Warn.Render("Update"), "  "+t.Dim.Render(truncate(m.settings.newVersion, sidebarWidth-3)))
	}
	for i := range lines {
		lines[i] = fit(lines[i], sidebarWidth)
	}
	return strings.Join(lines, "\n")
}

// tabs is the row of names for narrow windows, with a line that slides to the current one.
func (m Model) tabs(width int) string {
	u, t := m.ui, m.ui.theme
	var names strings.Builder
	var from, wide [4]float64
	x := 1
	names.WriteByte(' ')
	for i, name := range tabNames {
		id := "tab:" + strconv.Itoa(i)
		st := t.Dim
		if tab(i) == m.tab {
			st = t.Title
		} else if u.hover == id {
			st = t.Row
		}
		from[i], wide[i] = float64(x), float64(len(name)+2)
		names.WriteString(u.zones.mark(id, t.Key.Render(strconv.Itoa(i+1))+" "+st.Render(name)) + "   ")
		x += len(name) + 5
	}
	at := m.tabAt.at(u.now)
	i := min(int(at), len(tabNames)-1)
	j := min(i+1, len(tabNames)-1)
	k := at - float64(i)
	start := int(from[i]+(from[j]-from[i])*k+0.5) - 0
	long := int(wide[i] + (wide[j]-wide[i])*k + 0.5)
	rest := max(width-start-long, 0)
	line := lipgloss.NewStyle().Foreground(t.Border)
	return names.String() + "\n" + line.Render(strings.Repeat("─", start)) + t.Key.Render(strings.Repeat("━", long)) + line.Render(strings.Repeat("─", rest))
}
