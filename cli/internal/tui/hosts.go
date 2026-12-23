package tui

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/app"
)

type connectTarget struct {
	host  api.ReachableHost
	login string
}

// hostAction is what the person asked for in the list.
type hostAction struct {
	connect *connectTarget
	// pin is the host to add to or take from the favourites.
	pin string
}

// shownHost is a host in the list, with the letters of its name that the search matched.
type shownHost struct {
	api.ReachableHost
	match []int
}

// listRow is a heading or, with an empty heading, the host at index host of shown.
type listRow struct {
	heading string
	host    int
}

// hostsModel is the list of hosts: favourites, recent ones and the rest, or the search result.
type hostsModel struct {
	ui        *ui
	search    textinput.Model
	searching bool
	all       []api.ReachableHost
	history   app.History
	// firstLogin picks the login a host starts with; login holds what was chosen since.
	firstLogin func(api.ReachableHost, app.History) string
	login      map[string]string
	// pins is off on the gateway, which has no place to keep favourites.
	pins bool

	shown  []shownHost
	list   []listRow
	cursor int
	offset int
	// rows is how many lines of the list fit; set from the window height.
	rows int
	sel  tween
	// since is when the list came up, for fading in.
	since time.Time
}

// shownRecent is how many recent hosts get a place of their own.
const shownRecent = 5

func newHostsModel(u *ui) hostsModel {
	in := textinput.New()
	in.Prompt = ""
	return hostsModel{ui: u, search: in, login: map[string]string{}, firstLogin: func(h api.ReachableHost, _ app.History) string {
		if len(h.Logins) > 0 {
			return h.Logins[0]
		}
		return ""
	}}
}

func (m *hostsModel) setHosts(hosts []api.ReachableHost, history app.History) {
	if len(m.all) == 0 {
		m.since = m.ui.now
	}
	m.all, m.history = hosts, history
	m.apply(true)
}

func (m *hostsModel) setRows(rows int) {
	m.rows = max(rows, 3)
	m.scroll()
}

// apply builds the list again. keep leaves the same host selected, for when the search did not change.
func (m *hostsModel) apply(keep bool) {
	selected, had := m.selected()
	m.shown, m.list = nil, nil
	if q := strings.ToLower(strings.TrimSpace(m.search.Value())); q != "" {
		m.find(q)
	} else {
		m.sections()
	}
	m.cursor = 0
	if keep && had {
		if i := slices.IndexFunc(m.shown, func(h shownHost) bool { return h.ID == selected.ID }); i >= 0 {
			m.cursor = i
		}
	}
	m.scroll()
	at := float64(m.line())
	m.sel = tween{from: at, to: at}
}

func (m *hostsModel) find(q string) {
	type scored struct {
		shownHost
		score int
	}
	var found []scored
	for _, h := range m.all {
		name := strings.ToLower(app.HostName(h))
		if score, at, ok := fuzzy(q, name); ok {
			// A match in the name beats one that needs the group or another name.
			found = append(found, scored{shownHost{h, at}, score + 1000})
			continue
		}
		rest := strings.ToLower(name + " " + h.HostGroup.Slug + " " + h.HostGroup.Name + " " + strings.Join(h.Hostnames, " "))
		if score, at, ok := fuzzy(q, rest); ok {
			at = slices.DeleteFunc(at, func(i int) bool { return i >= len(name) })
			found = append(found, scored{shownHost{h, at}, score})
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].score > found[j].score })
	for i, f := range found {
		m.shown = append(m.shown, f.shownHost)
		m.list = append(m.list, listRow{host: i})
	}
}

func (m *hostsModel) sections() {
	byID := map[string]api.ReachableHost{}
	for _, h := range m.all {
		byID[h.ID] = h
	}
	placed := map[string]bool{}
	section := func(title string, hosts []api.ReachableHost) {
		if len(hosts) == 0 {
			return
		}
		m.list = append(m.list, listRow{heading: title})
		for _, h := range hosts {
			placed[h.ID] = true
			m.list = append(m.list, listRow{host: len(m.shown)})
			m.shown = append(m.shown, shownHost{ReachableHost: h})
		}
	}
	var favourites, recent, rest []api.ReachableHost
	for _, id := range m.history.Favourites {
		if h, ok := byID[id]; ok {
			favourites = append(favourites, h)
		}
	}
	section("Favourites", favourites)
	for _, v := range m.history.Recent {
		if h, ok := byID[v.HostID]; ok && !placed[h.ID] && len(recent) < shownRecent {
			recent = append(recent, h)
		}
	}
	section("Recent", recent)
	for _, h := range m.all {
		if !placed[h.ID] {
			rest = append(rest, h)
		}
	}
	section("All hosts", rest)
	if len(rest) == len(m.all) && len(m.list) > 0 {
		// Nothing above it: the only heading says nothing.
		m.list = m.list[1:]
	}
}

// line is the row of the selected host in the list.
func (m hostsModel) line() int {
	return max(slices.IndexFunc(m.list, func(r listRow) bool { return r.heading == "" && r.host == m.cursor }), 0)
}

// scroll keeps the selected host, and a heading right above it, inside the visible rows.
func (m *hostsModel) scroll() {
	if m.rows == 0 {
		m.rows = 10
	}
	at := m.line()
	top := at
	if at > 0 && at < len(m.list) && m.list[at-1].heading != "" {
		top--
	}
	if top < m.offset {
		m.offset = top
	}
	if at >= m.offset+m.rows {
		m.offset = at - m.rows + 1
	}
	m.offset = max(min(m.offset, len(m.list)-m.rows), 0)
}

func (m *hostsModel) setCursor(i int) {
	if len(m.shown) == 0 {
		return
	}
	m.cursor = min(max(i, 0), len(m.shown)-1)
	m.scroll()
	m.ui.moveTo(&m.sel, float64(m.line()), glide)
}

func (m *hostsModel) move(d int) {
	if n := len(m.shown); n > 0 {
		m.setCursor((m.cursor + d + n) % n)
	}
}

func (m hostsModel) selected() (api.ReachableHost, bool) {
	if m.cursor < 0 || m.cursor >= len(m.shown) {
		return api.ReachableHost{}, false
	}
	return m.shown[m.cursor].ReachableHost, true
}

func (m hostsModel) loginFor(h api.ReachableHost) string {
	if l, ok := m.login[h.ID]; ok && slices.Contains(h.Logins, l) {
		return l
	}
	return m.firstLogin(h, m.history)
}

func (m *hostsModel) cycleLogin(d int) {
	h, ok := m.selected()
	if n := len(h.Logins); ok && n > 1 {
		m.login[h.ID] = h.Logins[(slices.Index(h.Logins, m.loginFor(h))+d+n)%n]
	}
}

func (m hostsModel) moving() bool {
	return m.sel.moving(m.ui.now) || len(m.all) > 0 && m.ui.appearing(m.rows, m.since)
}

func (m hostsModel) connect() hostAction {
	if h, ok := m.selected(); ok {
		return hostAction{connect: &connectTarget{h, m.loginFor(h)}}
	}
	return hostAction{}
}

func (m *hostsModel) stopSearch(clear bool) {
	m.searching = false
	m.search.Blur()
	if clear && m.search.Value() != "" {
		m.search.SetValue("")
		m.apply(true)
	}
}

func (m *hostsModel) startSearch() tea.Cmd {
	m.searching = true
	return m.search.Focus()
}

// click handles a click on one of the list's places; double connects.
func (m *hostsModel) click(id string, double bool) (tea.Cmd, hostAction) {
	kind, rest, _ := strings.Cut(id, ":")
	switch kind {
	case "host":
		if i := slices.IndexFunc(m.shown, func(h shownHost) bool { return h.ID == rest }); i >= 0 {
			m.setCursor(i)
			if double {
				return nil, m.connect()
			}
		}
	case "login":
		host, login, _ := strings.Cut(rest, "/")
		m.login[host] = login
	case "pin":
		return nil, hostAction{pin: rest}
	case "connect":
		return nil, m.connect()
	case "search":
		return m.startSearch(), hostAction{}
	}
	return nil, hostAction{}
}

func (m hostsModel) Update(msg tea.Msg) (hostsModel, tea.Cmd, hostAction) {
	switch msg := msg.(type) {
	case tea.MouseWheelMsg:
		switch msg.Button {
		case tea.MouseWheelUp:
			m.setCursor(m.cursor - 1)
		case tea.MouseWheelDown:
			m.setCursor(m.cursor + 1)
		}
		return m, nil, hostAction{}
	case tea.KeyPressMsg:
		return m.key(msg)
	}
	var cmd tea.Cmd
	if m.searching {
		m.search, cmd = m.search.Update(msg)
	}
	return m, cmd, hostAction{}
}

func (m hostsModel) key(key tea.KeyPressMsg) (hostsModel, tea.Cmd, hostAction) {
	switch key.String() {
	case "up", "ctrl+p":
		m.move(-1)
		return m, nil, hostAction{}
	case "down", "ctrl+n":
		m.move(1)
		return m, nil, hostAction{}
	case "pgup":
		m.setCursor(m.cursor - m.rows)
		return m, nil, hostAction{}
	case "pgdown":
		m.setCursor(m.cursor + m.rows)
		return m, nil, hostAction{}
	case "tab":
		m.cycleLogin(1)
		return m, nil, hostAction{}
	case "enter":
		return m, nil, m.connect()
	case "esc":
		m.stopSearch(true)
		return m, nil, hostAction{}
	}
	if m.searching {
		before := m.search.Value()
		var cmd tea.Cmd
		m.search, cmd = m.search.Update(key)
		if m.search.Value() != before {
			m.apply(false)
		}
		return m, cmd, hostAction{}
	}
	switch key.String() {
	case "/":
		return m, m.startSearch(), hostAction{}
	case "k":
		m.move(-1)
	case "j":
		m.move(1)
	case "g", "home":
		m.setCursor(0)
	case "G", "end":
		m.setCursor(len(m.shown) - 1)
	case "l", "right":
		m.cycleLogin(1)
	case "h", "left":
		m.cycleLogin(-1)
	case "f":
		if h, ok := m.selected(); ok && m.pins {
			return m, nil, hostAction{pin: h.ID}
		}
	}
	return m, nil, hostAction{}
}

func (m hostsModel) help() [][2]string {
	if m.searching {
		return [][2]string{{"↵", "connect"}, {"↑↓", "move"}, {"tab", "login"}, {"esc", "clear search"}}
	}
	out := [][2]string{{"↵", "connect"}, {"tab", "login"}, {"/", "search"}}
	if m.pins {
		pin := "favourite"
		if h, ok := m.selected(); ok && m.history.IsFavourite(h.ID) {
			pin = "remove favourite"
		}
		out = append(out, [2]string{"f", pin})
	}
	return out
}

// headRows is what the list has above its rows: the search line and an empty one.
const headRows = 2

// View draws the search line and the visible rows.
func (m hostsModel) View(width int) string {
	u, t := m.ui, m.ui.theme
	count := t.Dim.Render(fmt.Sprintf("%d hosts", len(m.all)))
	if len(m.all) == 1 {
		count = t.Dim.Render("1 host")
	}
	search := t.Dim.Render("Search")
	if m.searching || m.search.Value() != "" {
		m.search.SetWidth(max(width-20, 8))
		search = m.search.View()
		count = t.Dim.Render(fmt.Sprintf("%d of %d", len(m.shown), len(m.all)))
	}
	var b strings.Builder
	b.WriteString(u.zones.mark("search", fit(t.Key.Render("⌕ ")+search, width-ansiWidth(count)-1)) + " " + count + "\n\n")
	switch {
	case len(m.all) == 0:
		b.WriteString(t.Dim.Render("You cannot reach any hosts yet.") + "\n" + t.Dim.Render("Ask an admin to add you to a group."))
		return b.String()
	case len(m.shown) == 0:
		b.WriteString(t.Dim.Render("No host matches."))
		return b.String()
	}
	nameW, groupW := 12, 5
	for _, h := range m.shown {
		nameW, groupW = max(nameW, ansiWidth(app.HostName(h.ReachableHost))), max(groupW, ansiWidth(h.HostGroup.Slug))
	}
	groupW = min(groupW, 14)
	if width < 50 {
		// Too narrow for a column of its own; the name matters more.
		groupW = 0
	}
	nameW = min(nameW, max(width-groupW-20, 12))
	for i := m.offset; i < min(len(m.list), m.offset+m.rows); i++ {
		b.WriteString(u.appear(m.row(i, width, nameW, groupW), i-m.offset, m.since) + "\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func (m hostsModel) row(i, width, nameW, groupW int) string {
	u, t := m.ui, m.ui.theme
	r := m.list[i]
	if r.heading != "" {
		return "  " + t.Section.Render(r.heading)
	}
	h := m.shown[r.host]
	selected := r.host == m.cursor
	name := fit(m.name(h, selected, nameW), nameW)
	current := m.loginFor(h.ReachableHost)
	logins := t.Dim.Render(current)
	if selected {
		logins = m.logins(h.ReachableHost, lipgloss.NewStyle().Foreground(t.Brand).Bold(true))
	}
	line := name + "  "
	if groupW > 0 {
		line += fit(t.groupBadge(truncate(h.HostGroup.Slug, groupW)), groupW) + "  "
	}
	line += logins
	if m.pins && (selected || u.hover == "host:"+h.ID || u.hover == "pin:"+h.ID) {
		star := t.Dim.Render("☆")
		if m.history.IsFavourite(h.ID) {
			star = t.Warn.Render("★")
		}
		line = fit(line, width-5) + " " + u.zones.mark("pin:"+h.ID, star+" ")
	}
	k := u.highlight(m.sel, i)
	if k == 0 && u.hover == "host:"+h.ID {
		k = 0.4
	}
	return u.zones.mark("host:"+h.ID, u.selectedRow(line, width, k))
}

// name is the host's name with the matched letters marked.
func (m hostsModel) name(h shownHost, selected bool, width int) string {
	t := m.ui.theme
	st := t.Row
	if selected {
		st = t.Strong
	}
	name := truncate(app.HostName(h.ReachableHost), width)
	if len(h.match) == 0 {
		return st.Render(name)
	}
	var b strings.Builder
	for i, r := range name {
		if slices.Contains(h.match, i) {
			b.WriteString(lipgloss.NewStyle().Foreground(t.Accent).Bold(true).Underline(true).Render(string(r)))
		} else {
			b.WriteString(st.Render(string(r)))
		}
	}
	return b.String()
}

// logins lists a host's logins, the chosen one in the given style.
func (m hostsModel) logins(h api.ReachableHost, chosen lipgloss.Style) string {
	current := m.loginFor(h)
	var out []string
	for _, l := range h.Logins {
		if l == current {
			out = append(out, chosen.Render(l))
		} else {
			out = append(out, m.ui.link("login:"+h.ID+"/"+l, m.ui.theme.Dim, l))
		}
	}
	return strings.Join(out, " ")
}

// detail describes the selected host next to the list. extra is what the caller adds.
func (m hostsModel) detail(width int, extra func(api.ReachableHost) [][2]string) string {
	u, t := m.ui, m.ui.theme
	h, ok := m.selected()
	if !ok {
		return ""
	}
	lines := []string{t.Strong.Render(truncate(app.HostName(h), width)), ""}
	row := func(label, value string) { lines = append(lines, fit(t.Dim.Render(label), 12)+value) }
	group := h.HostGroup.Name
	if group == "" {
		group = h.HostGroup.Slug
	}
	row("Group", lipgloss.NewStyle().Foreground(t.groupColor(h.HostGroup.Slug)).Render(truncate(group, width-12)))
	if len(h.Hostnames) > 1 {
		row("Also", truncate(strings.Join(h.Hostnames[1:], ", "), width-12))
	}
	row("Log in as", m.logins(h, t.Selected.Foreground(t.Brand)))
	for _, e := range extra(h) {
		row(e[0], truncate(e[1], width-12))
	}
	lines = append(lines, "", u.button("connect", "Connect", true))
	return strings.Join(lines, "\n")
}
