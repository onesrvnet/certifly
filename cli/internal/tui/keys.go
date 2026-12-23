package tui

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/onesrvnet/certifly/cli/internal/api"
	"github.com/onesrvnet/certifly/cli/internal/app"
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
	cancel context.CancelFunc
	err    error
}

// The steps of registering a YubiKey. Each names its registration, so a cancelled one is ignored.
type (
	regStartedMsg struct {
		r      *registering
		reg    *keys.Registration
		keygen *exec.Cmd
		err    error
	}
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
	r := &registering{ui: u, app: a}
	client := a.Client()
	return r, func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		reg, keygen, err := keys.StartRegistration(ctx, client)
		return regStartedMsg{r, reg, keygen, err}
	}
}

// stop cancels the waiting and removes the unfinished key.
func (r *registering) stop() {
	if r.cancel != nil {
		r.cancel()
	}
	if r.reg != nil {
		r.reg.Discard()
	}
}

func (r *registering) fail(err error) tea.Cmd {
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
		// ssh-keygen asks for the PIN and the touch in the terminal.
		return tea.ExecProcess(msg.keygen, func(err error) tea.Msg {
			if err != nil {
				err = fmt.Errorf("ssh-keygen: %w", err)
			}
			return regKeyMadeMsg{r, err}
		})
	case regKeyMadeMsg:
		if msg.err != nil {
			return r.fail(msg.err)
		}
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
	case regSubmittedMsg:
		if msg.err != nil {
			return r.fail(msg.err)
		}
		r.step, r.opened = regWaiting, msg.opened
		ctx, cancel := context.WithDeadline(context.Background(), r.reg.ExpiresAt)
		r.cancel = cancel
		reg, client := r.reg, r.app.Client()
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
		if r.step == regWaiting && r.err == nil {
			switch msg.String() {
			case "c":
				return tea.SetClipboard(r.reg.BrowserURL)
			case "o":
				session.OpenBrowser(r.reg.BrowserURL)
			}
		}
	}
	return nil
}

// regOf is the registration a message belongs to.
func regOf(msg tea.Msg) (*registering, bool) {
	switch msg := msg.(type) {
	case regStartedMsg:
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
	case r.step == regTouching:
		lines = append(lines, u.spinner()+" Touch your YubiKey when it blinks")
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
	ui     *ui
	app    *app.App
	ov     app.Overview
	cursor int
	sel    tween
	since  time.Time
	reg    *registering
	// adding is the key the person adds in the browser; its arrival is watched for.
	adding *keys.Key
	err    error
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
	if n := len(m.localKeys()); n > 0 {
		m.cursor = min(max(i, 0), n-1)
		m.ui.moveTo(&m.sel, float64(m.cursor), glide)
	}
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
	key, ok := msg.(tea.KeyPressMsg)
	if !ok {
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
	switch key.String() {
	case "up", "k":
		m.setCursor(m.cursor - 1)
	case "down", "j":
		m.setCursor(m.cursor + 1)
	case "y":
		return m.register()
	case "a", "enter":
		return m.add(m.cursor)
	case "o":
		session.OpenBrowser(m.app.Config.Server + "/ssh/access")
	case "esc":
		m.adding, m.err = nil, nil
	}
	return nil
}

func (m *keysModel) click(id string) tea.Cmd {
	kind, rest, _ := strings.Cut(id, ":")
	for i, k := range m.localKeys() {
		if k.Fingerprint != rest {
			continue
		}
		m.setCursor(i)
		if kind == "add" {
			return m.add(i)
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
	out := [][2]string{{"y", "register YubiKey"}}
	if len(m.localKeys()) > 0 {
		out = append(out, [2]string{"a", "add selected key"})
	}
	return append(out, [2]string{"o", "manage in browser"})
}

func (m keysModel) View(width int) string {
	u, t := m.ui, m.ui.theme
	if m.reg != nil {
		return m.reg.View(width)
	}
	here := map[string]bool{}
	for _, k := range m.ov.Keys {
		here[k.Fingerprint] = true
	}
	lines := []string{t.Section.Render("Registered")}
	row := func(name, kind, fingerprint string, used *time.Time) {
		mark, where := t.Dim.Render("○"), "not on this computer"
		if here[fingerprint] {
			mark, where = t.OK.Render("●"), "on this computer"
		}
		if used != nil {
			where += ", used " + ago(time.Since(*used))
		}
		lines = append(lines, "  "+mark+" "+fit(t.Row.Render(truncate(name, 22)), 23)+" "+fit(t.Dim.Render(truncate(kind, 18)), 19)+" "+t.Dim.Render(where))
	}
	count := 0
	for _, k := range m.ov.Registered.Security {
		if k.RevokedAt == nil {
			kind := k.Model
			if kind == "" {
				kind = "Security key"
			}
			row(k.Name, kind, k.Fingerprint, k.LastUsedAt)
			count++
		}
	}
	for _, k := range m.ov.Registered.User {
		if k.RevokedAt == nil {
			row(k.Name, "SSH key", k.Fingerprint, k.LastUsedAt)
			count++
		}
	}
	if count == 0 {
		lines = append(lines, t.Dim.Render("  None yet. You need one to connect."))
	}
	lines = append(lines, "", u.button("key:y", "Register YubiKey", count == 0))
	if list := m.localKeys(); len(list) > 0 {
		lines = append(lines, "", t.Section.Render("On this computer, not registered"))
		for i, k := range list {
			line := t.Row.Render(k.Label())
			if i == m.cursor {
				line = fit(line, width-9) + " " + u.button("add:"+k.Fingerprint, "Add", false)
			}
			lines = append(lines, u.zones.mark("local:"+k.Fingerprint, u.selectedRow(line, width, u.highlight(m.sel, i))))
		}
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
