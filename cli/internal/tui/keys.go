package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/app"
	"github.com/onesrvnet/certifly/cli/internal/connect"
	"github.com/onesrvnet/certifly/cli/internal/keys"
	"github.com/onesrvnet/certifly/cli/internal/session"
	"github.com/onesrvnet/certifly/cli/internal/sshbin"
)

type regStep int

const (
	regStarting regStep = iota
	regTouching
	regUploading
	regWaiting
)

// registering is a YubiKey registration in progress.
type registering struct {
	ui     *ui
	app    *app.App
	reg    *keys.Registration
	step   regStep
	opened bool
	ctx    context.Context
	cancel context.CancelFunc
	err    error

	// try counts the runs of ssh-keygen, and running is closed when the latest one is over.
	try     int
	running chan struct{}
	yubi    yubiState
	// asks brings ssh-keygen's questions for the PIN; ask is the open one.
	asks  chan *connect.Question
	ask   *connect.Question
	asked int
	input textinput.Model
}

// yubiState is what is known about the YubiKey while the key is made.
type yubiState int

const (
	yubiUnknown yubiState = iota
	yubiMissing
	yubiFound
)

const (
	// ssh-keygen gives up at once without a YubiKey; if it is still busy after this, there is one.
	yubiSettles = time.Second
	yubiRetry   = 2 * time.Second
)

// The steps of registering a YubiKey. Each names its registration, so a cancelled one is ignored.
type (
	regStartedMsg struct {
		r   *registering
		reg *keys.Registration
		err error
	}
	// regBusyMsg says that a run of ssh-keygen should have found the YubiKey by now.
	regBusyMsg struct {
		r   *registering
		try int
	}
	regAskMsg struct {
		r   *registering
		ask *connect.Question
	}
	regRetryMsg   struct{ r *registering }
	regKeyMadeMsg struct {
		r   *registering
		err error
	}
	regSubmittedMsg struct {
		r      *registering
		opened bool
		err    error
	}
	regDoneMsg struct {
		r    *registering
		key  api.SecurityKey
		path string
		err  error
	}
	// keyAddedMsg says that there is a new key to connect with.
	keyAddedMsg struct{ name string }
)

// startRegistration asks the server for a challenge; the key is made once it arrives.
func startRegistration(u *ui, a *app.App) (*registering, tea.Cmd) {
	r := &registering{ui: u, app: a, asks: make(chan *connect.Question), input: textinput.New()}
	r.input.Prompt = "❯ "
	r.input.EchoMode = textinput.EchoPassword
	client := a.Client()
	return r, func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		reg, _, err := keys.StartRegistration(ctx, client)
		return regStartedMsg{r, reg, err}
	}
}

// make runs ssh-keygen, which wants the touch and maybe the PIN of the YubiKey.
func (r *registering) make() tea.Cmd {
	r.try++
	r.asked = 0
	keygen := r.reg.Keygen()
	if !connect.Supported() {
		r.yubi = yubiFound
		r.reg.InTerminal(keygen)
		return tea.ExecProcess(keygen, func(err error) tea.Msg { return regKeyMadeMsg{r, err} })
	}
	over, try := make(chan struct{}), r.try
	r.running = over
	run := func() tea.Msg {
		defer close(over)
		return regKeyMadeMsg{r, connect.RunAsking(r.ctx, keygen, func(q *connect.Question) {
			select {
			case r.asks <- q:
			case <-r.ctx.Done():
			}
		})}
	}
	return tea.Batch(run, tea.Tick(yubiSettles, func(time.Time) tea.Msg { return regBusyMsg{r, try} }))
}

// listen waits for the next question from ssh-keygen.
func (r *registering) listen() tea.Cmd {
	return func() tea.Msg {
		select {
		case q := <-r.asks:
			return regAskMsg{r, q}
		case <-r.ctx.Done():
			return nil
		}
	}
}

// made goes on after a run of ssh-keygen: with the key, with another try, or not at all.
func (r *registering) made(err error) tea.Cmd {
	r.ask = nil
	if err == nil {
		r.step = regUploading
		reg, client := r.reg, r.app.Client()
		return func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := reg.Submit(ctx, client, ""); err != nil {
				return regSubmittedMsg{r: r, err: err}
			}
			return regSubmittedMsg{r: r, opened: session.OpenBrowser(reg.BrowserURL)}
		}
	}
	if r.ctx.Err() != nil {
		return r.fail(keys.ErrRegistrationExpired)
	}
	err = r.reg.KeygenError(err)
	if errors.Is(err, keys.ErrNoYubiKey) && connect.Supported() {
		r.yubi = yubiMissing
		return tea.Tick(yubiRetry, func(time.Time) tea.Msg { return regRetryMsg{r} })
	}
	return r.fail(err)
}

// stop cancels the waiting and removes the unfinished key.
func (r *registering) stop() {
	if r.cancel != nil {
		r.cancel()
	}
	if r.running != nil {
		// It was told to end; afterwards it cannot write the key any more.
		select {
		case <-r.running:
		case <-time.After(time.Second):
		}
	}
	if r.reg != nil {
		r.reg.Discard()
	}
}

func (r *registering) fail(err error) tea.Cmd {
	if r.cancel != nil {
		r.cancel()
	}
	if r.reg != nil {
		r.reg.Discard()
	}
	r.err = err
	return nil
}

// update runs the steps: make the key, upload it, wait for the approval.
func (r *registering) update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case regStartedMsg:
		if msg.err != nil {
			return r.fail(msg.err)
		}
		r.reg, r.step = msg.reg, regTouching
		r.ctx, r.cancel = context.WithDeadline(context.Background(), r.reg.ExpiresAt)
		return tea.Batch(r.make(), r.listen())
	case regBusyMsg:
		if msg.try == r.try && r.step == regTouching {
			r.yubi = yubiFound
		}
	case regRetryMsg:
		if r.ctx.Err() != nil {
			return r.fail(keys.ErrRegistrationExpired)
		}
		return r.make()
	case regAskMsg:
		r.ask, r.yubi = msg.ask, yubiFound
		r.asked++
		r.input.SetValue("")
		return tea.Batch(r.listen(), r.input.Focus())
	case regKeyMadeMsg:
		return r.made(msg.err)
	case regSubmittedMsg:
		if msg.err != nil {
			return r.fail(msg.err)
		}
		r.step, r.opened = regWaiting, msg.opened
		ctx, reg, client := r.ctx, r.reg, r.app.Client()
		return func() tea.Msg {
			key, path, err := reg.Wait(ctx, client)
			return regDoneMsg{r, key, path, err}
		}
	case regDoneMsg:
		if msg.err != nil {
			return r.fail(msg.err)
		}
		r.cancel()
		r.app.Config.SKKey = msg.path
		if err := r.app.Config.Save(); err != nil {
			r.err = err
			return nil
		}
		return func() tea.Msg { return keyAddedMsg{msg.key.Name} }
	case tea.KeyPressMsg:
		if r.ask != nil {
			if msg.String() == "enter" {
				r.ask.Answer(r.input.Value(), true)
				r.input.SetValue("")
				r.ask = nil
				return nil
			}
			var cmd tea.Cmd
			r.input, cmd = r.input.Update(msg)
			return cmd
		}
		if r.step == regWaiting && r.err == nil {
			switch msg.String() {
			case "c":
				return tea.SetClipboard(r.reg.BrowserURL)
			case "o":
				session.OpenBrowser(r.reg.BrowserURL)
			}
		}
	default:
		if r.ask != nil {
			var cmd tea.Cmd
			r.input, cmd = r.input.Update(msg)
			return cmd
		}
	}
	return nil
}

// regOf is the registration a message belongs to.
func regOf(msg tea.Msg) (*registering, bool) {
	switch msg := msg.(type) {
	case regStartedMsg:
		return msg.r, true
	case regBusyMsg:
		return msg.r, true
	case regRetryMsg:
		return msg.r, true
	case regAskMsg:
		return msg.r, true
	case regKeyMadeMsg:
		return msg.r, true
	case regSubmittedMsg:
		return msg.r, true
	case regDoneMsg:
		return msg.r, true
	}
	return nil, false
}

func (r *registering) help() [][2]string {
	switch {
	case r.err != nil:
		return [][2]string{{"↵", "try again"}, {"esc", "back"}}
	case r.ask != nil:
		return [][2]string{{"↵", "continue"}, {"esc", "cancel"}}
	case r.step == regWaiting:
		return [][2]string{{"o", "open again"}, {"c", "copy link"}, {"esc", "cancel"}}
	}
	return [][2]string{{"esc", "cancel"}}
}

func (r *registering) View(width int) string {
	u, t := r.ui, r.ui.theme
	lines := []string{t.Strong.Render("Register a YubiKey"), ""}
	if r.step >= regUploading {
		lines = append(lines, t.OK.Render("✓")+" Key created on the YubiKey")
	}
	if r.step == regWaiting {
		if model := r.reg.Model(); model != "" {
			lines = append(lines, t.OK.Render("✓")+" Genuine "+model)
		} else {
			lines = append(lines, t.Warn.Render("!")+" Not attested. Host groups that ask for a genuine YubiKey refuse it.")
		}
	}
	switch {
	case r.err != nil:
		lines = append(lines, strings.Split(t.Bad.Width(width).Render("✗ "+r.err.Error()), "\n")...)
	case r.step == regStarting:
		lines = append(lines, u.spinner()+t.Dim.Render(" Asking "+serverHost(r.app.Config.Server)))
	case r.ask != nil:
		if r.asked > 1 {
			lines = append(lines, t.Warn.Render("That PIN was wrong."))
		}
		r.input.SetWidth(width - 4)
		lines = append(lines, "Enter the PIN of your YubiKey", "", r.input.View())
	case r.step == regTouching && r.yubi == yubiUnknown:
		lines = append(lines, u.spinner()+t.Dim.Render(" Looking for your YubiKey"))
	case r.step == regTouching:
		found := r.yubi == yubiFound
		text := u.spinner() + " Touch the gold disc on your YubiKey"
		if !found {
			text = t.Warn.Render("!") + " No YubiKey found. Plug it in, it continues by itself."
		}
		if u.height >= 24 && width >= yubiWidth {
			lines = append(lines, u.yubiKey(found)...)
		} else {
			lines = append(lines, u.smallYubiKey(found))
		}
		lines = append(lines, "", text)
	case r.step == regUploading:
		lines = append(lines, u.spinner()+t.Dim.Render(" Uploading the key"))
	default:
		where := "Approve it in your browser:"
		if !r.opened {
			where = "Open this link on any device and approve this code:"
		}
		lines = append(lines, "", where, "")
		lines = append(lines, "   "+t.Key.Render(strings.Join(strings.Split(r.reg.UserCode, ""), " ")), "")
		if !r.opened {
			lines = append(lines, truncate(r.reg.BrowserURL, width), "")
		}
		lines = append(lines, u.button("key:o", "Open again", false)+" "+u.button("key:c", "Copy link", false), "", u.spinner()+" Waiting for approval  "+t.Dim.Render(left(r.reg.ExpiresAt)))
	}
	return strings.Join(lines, "\n")
}

func left(until time.Time) string {
	d := max(time.Until(until).Round(time.Second), 0)
	return fmt.Sprintf("%d:%02d left", int(d.Minutes()), int(d.Seconds())%60)
}

// keysModel shows the registered keys and those on this computer that are not registered yet.
type keysModel struct {
	ui  *ui
	app *app.App
	ov  app.Overview
	// cursor is the selected one of rows.
	cursor int
	sel    tween
	since  time.Time
	reg    *registering
	// adding is the key the person adds in the browser; its arrival is watched for.
	adding *keys.Key
	// removing is the key the person takes away.
	removing *removingKey
	err      error
}

type rowKind int

const (
	rowRegistered rowKind = iota
	rowRegister
	rowLocal
	// rowRevoked is a revoked key whose files are still on this computer.
	rowRevoked
)

// keyRow is a line of the page that can be selected: a key, or the button that registers a YubiKey.
type keyRow struct {
	kind                       rowKind
	id, name, fingerprint, tag string
	used                       *time.Time
	// local is the position in localKeys.
	local int
}

func (r keyRow) zone() string {
	if r.kind == rowRegister {
		return "register"
	}
	return r.fingerprint
}

func (m keysModel) rows() []keyRow {
	var out, revoked []keyRow
	made := keys.Made()
	for _, k := range m.ov.Registered.Security {
		row := keyRow{kind: rowRegistered, id: k.ID, name: k.Name, fingerprint: k.Fingerprint, tag: k.Model, used: k.LastUsedAt}
		if row.tag == "" {
			row.tag = "Security key"
		}
		if k.RevokedAt == nil {
			out = append(out, row)
		} else if k.Fingerprint == made {
			row.kind = rowRevoked
			revoked = append(revoked, row)
		}
	}
	for _, k := range m.ov.Registered.User {
		if k.RevokedAt == nil {
			out = append(out, keyRow{kind: rowRegistered, id: k.ID, name: k.Name, fingerprint: k.Fingerprint, tag: "SSH key", used: k.LastUsedAt})
		}
	}
	out = append(out, keyRow{kind: rowRegister})
	for i, k := range m.localKeys() {
		out = append(out, keyRow{kind: rowLocal, name: k.Label(), fingerprint: k.Fingerprint, local: i})
	}
	return append(out, revoked...)
}

func (m keysModel) selected() keyRow {
	rows := m.rows()
	return rows[min(m.cursor, len(rows)-1)]
}

// act does what enter does on the selected row.
func (m *keysModel) act() tea.Cmd {
	switch row := m.selected(); row.kind {
	case rowRegister:
		return m.register()
	case rowLocal:
		return m.add(row.local)
	default:
		return m.remove()
	}
}

func (m *keysModel) remove() tea.Cmd {
	if row := m.selected(); row.kind == rowRegistered || row.kind == rowRevoked {
		m.err = nil
		m.removing = &removingKey{ui: m.ui, app: m.app, row: row, files: keys.Made() == row.fingerprint, server: m.app.Config.Server}
	}
	return nil
}

// localKeys are the unregistered keys on this computer.
func (m keysModel) localKeys() []keys.Key {
	var out []keys.Key
	for _, k := range m.ov.Keys {
		if !k.Registered && !k.SK {
			out = append(out, k)
		}
	}
	return out
}

func (m *keysModel) register() tea.Cmd {
	m.err = nil
	if !sshbin.FIDOCapable() {
		m.err = sshbin.ErrNoFIDO
		return nil
	}
	var cmd tea.Cmd
	m.reg, cmd = startRegistration(m.ui, m.app)
	return cmd
}

// add copies a key and opens the page that takes it.
func (m *keysModel) add(i int) tea.Cmd {
	list := m.localKeys()
	if i < 0 || i >= len(list) {
		return nil
	}
	m.adding = &list[i]
	session.OpenBrowser(m.app.Config.Server + "/ssh/access")
	return tea.Batch(tea.SetClipboard(list[i].Public), watchKey(m.app, list[i]))
}

type keyWatchMsg struct {
	fingerprint string
	name        string
	found       bool
}

// watchKey looks after a moment whether the key was registered.
func watchKey(a *app.App, k keys.Key) tea.Cmd {
	return tea.Tick(3*time.Second, func(time.Time) tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		list, err := a.Client().UserKeys(ctx)
		if err == nil {
			for _, r := range list {
				if r.Fingerprint == k.Fingerprint && r.RevokedAt == nil {
					return keyWatchMsg{k.Fingerprint, r.Name, true}
				}
			}
		}
		return keyWatchMsg{fingerprint: k.Fingerprint}
	})
}

func (m *keysModel) setCursor(i int) {
	m.cursor = min(max(i, 0), len(m.rows())-1)
	m.ui.moveTo(&m.sel, float64(m.cursor), glide)
}

func (m *keysModel) update(msg tea.Msg) tea.Cmd {
	if r, ok := regOf(msg); ok {
		if r == m.reg {
			return m.reg.update(msg)
		}
		return nil
	}
	if w, ok := msg.(keyWatchMsg); ok {
		if m.adding == nil || m.adding.Fingerprint != w.fingerprint {
			return nil
		}
		if !w.found {
			return watchKey(m.app, *m.adding)
		}
		m.adding = nil
		return func() tea.Msg { return keyAddedMsg{w.name} }
	}
	if w, ok := msg.(keyRevokedMsg); ok {
		if w.r != m.removing || w.r == nil {
			return nil
		}
		cmd, over := m.removing.revoked(w)
		if over {
			m.removing = nil
		}
		return cmd
	}
	if wheel, ok := msg.(tea.MouseWheelMsg); ok && m.reg == nil && m.removing == nil {
		switch wheel.Button {
		case tea.MouseWheelUp:
			m.setCursor(m.cursor - 1)
		case tea.MouseWheelDown:
			m.setCursor(m.cursor + 1)
		}
		return nil
	}
	key, ok := msg.(tea.KeyPressMsg)
	if !ok {
		if m.reg != nil {
			return m.reg.update(msg)
		}
		return nil
	}
	if m.reg != nil {
		switch {
		case key.String() == "esc":
			m.reg.stop()
			m.reg = nil
			return nil
		case key.String() == "enter" && m.reg.err != nil:
			return m.register()
		}
		return m.reg.update(msg)
	}
	if m.removing != nil {
		cmd, over := m.removing.press(key.String())
		if over {
			m.removing = nil
		}
		return cmd
	}
	switch key.String() {
	case "up", "k":
		m.setCursor(m.cursor - 1)
	case "down", "j":
		m.setCursor(m.cursor + 1)
	case "y":
		return m.register()
	case "enter":
		return m.act()
	case "a":
		if row := m.selected(); row.kind == rowLocal {
			return m.add(row.local)
		}
	case "x":
		return m.remove()
	case "o":
		session.OpenBrowser(m.app.Config.Server + "/ssh/access")
	case "esc":
		m.adding, m.err = nil, nil
	}
	return nil
}

func (m *keysModel) click(id string) tea.Cmd {
	if m.reg != nil || m.removing != nil {
		return nil
	}
	kind, rest, _ := strings.Cut(id, ":")
	for i, row := range m.rows() {
		if row.zone() != rest {
			continue
		}
		m.setCursor(i)
		if kind == "act" {
			return m.act()
		}
	}
	return nil
}

func (m keysModel) moving() bool {
	return m.sel.moving(m.ui.now) || m.ui.appearing(12, m.since)
}

func (m keysModel) help() [][2]string {
	if m.reg != nil {
		return m.reg.help()
	}
	if m.removing != nil {
		return m.removing.help()
	}
	out := [][2]string{{"↑↓", "choose"}}
	switch m.selected().kind {
	case rowRegistered, rowRevoked:
		out = append(out, [2]string{"x", "remove"})
	case rowLocal:
		out = append(out, [2]string{"a", "add"})
	}
	return append(out, [2]string{"y", "register YubiKey"}, [2]string{"o", "manage in browser"})
}

func (m keysModel) View(width int) string {
	u, t := m.ui, m.ui.theme
	if m.reg != nil {
		return m.reg.View(width)
	}
	if m.removing != nil {
		return m.removing.View(width)
	}
	here := map[string]bool{}
	for _, k := range m.ov.Keys {
		here[k.Fingerprint] = true
	}
	rows := m.rows()
	cursor := min(m.cursor, len(rows)-1)
	lines := []string{t.Section.Render("Registered")}
	if rows[0].kind == rowRegister {
		lines = append(lines, t.Dim.Render("  None yet. You need one to connect."))
	}
	local := false
	for i, row := range rows {
		var line, action string
		switch row.kind {
		case rowRegister:
			k := u.highlight(m.sel, i)
			button := u.button("act:register", "Register YubiKey", rows[0].kind == rowRegister || i == cursor)
			lines = append(lines, "", ansi.Truncate(u.selectedRow("", 3, k), 2, "")+button)
			continue
		case rowRegistered:
			mark, where := t.Dim.Render("○"), "not on this computer"
			if here[row.fingerprint] {
				mark, where = t.OK.Render("●"), "on this computer"
			}
			if row.used != nil {
				where += ", used " + ago(time.Since(*row.used))
			}
			line = mark + " " + fit(t.Row.Render(truncate(row.name, 22)), 23) + " " + fit(t.Dim.Render(truncate(row.tag, 18)), 19) + " " + t.Dim.Render(where)
			action = "Remove"
		case rowLocal:
			line, action = t.Row.Render(row.name), "Add"
		case rowRevoked:
			line, action = t.Row.Render(truncate(row.name, 22))+t.Dim.Render("  revoked, its files are still here"), "Remove"
		}
		if row.kind != rowRegistered && !local {
			local = true
			lines = append(lines, "", t.Section.Render("On this computer, not registered"))
		}
		if i == cursor {
			line = fit(line, width-5-len(action)) + " " + u.button("act:"+row.fingerprint, action, false)
		}
		k := u.highlight(m.sel, i)
		if k == 0 && u.hover == "row:"+row.fingerprint {
			k = 0.4
		}
		lines = append(lines, u.zones.mark("row:"+row.fingerprint, u.selectedRow(line, width, k)))
	}
	if m.adding != nil {
		lines = append(lines, "", u.spinner()+" Copied "+t.Strong.Render(m.adding.Label())+". Paste it under Add key in your browser.")
	}
	if m.err != nil {
		lines = append(lines, "", t.Bad.Width(width).Render("✗ "+m.err.Error()))
	}
	for i := range lines {
		lines[i] = u.appear(lines[i], i, m.since)
	}
	return strings.Join(lines, "\n")
}

// noKey reports a problem that a new key solves.
func noKey(err error) bool { return errors.Is(err, keys.ErrNoKey) || errors.Is(err, keys.ErrNeedsYubi) }
