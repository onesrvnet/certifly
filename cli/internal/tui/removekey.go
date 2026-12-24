package tui

import (
	"context"
	"net/url"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/onesrvnet/certifly/cli/internal/app"
	"github.com/onesrvnet/certifly/cli/internal/keys"
	"github.com/onesrvnet/certifly/cli/internal/session"
)

// removingKey takes a key away: a question here, the revocation in the browser, where the person
// proves who they are, and then the files that certifly made for the key.
type removingKey struct {
	ui     *ui
	app    *app.App
	row    keyRow
	server string
	// files is set when certifly made the key's files on this computer.
	files bool
	// yes is set while the button that removes is selected.
	yes             bool
	waiting, opened bool
	copied          bool
	err             error
}

type (
	// keyRevokedMsg is what the server said about the key, or how deleting its files went.
	keyRevokedMsg struct {
		r    *removingKey
		done bool
		err  error
	}
	keyRemovedMsg struct{ name string }
)

func (r *removingKey) link() string {
	return r.server + "/ssh/access?revoke=" + url.QueryEscape(r.row.id)
}

// watch looks after a moment whether the key was revoked.
func (r *removingKey) watch() tea.Cmd {
	client, id := r.app.Client(), r.row.id
	return tea.Tick(2*time.Second, func(time.Time) tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		list, err := keys.Load(ctx, client)
		if err != nil {
			if isAuthError(err) {
				return keyRevokedMsg{r: r, err: err}
			}
			return keyRevokedMsg{r: r}
		}
		for _, k := range list.Security {
			if k.ID == id && k.RevokedAt != nil {
				return keyRevokedMsg{r: r, done: true}
			}
		}
		for _, k := range list.User {
			if k.ID == id && k.RevokedAt != nil {
				return keyRevokedMsg{r: r, done: true}
			}
		}
		return keyRevokedMsg{r: r}
	})
}

// revoked goes on after a look at the server; over means the page is done.
func (r *removingKey) revoked(msg keyRevokedMsg) (cmd tea.Cmd, over bool) {
	switch {
	case msg.err != nil:
		r.err = msg.err
		return nil, false
	case !msg.done:
		return r.watch(), false
	}
	return r.finish()
}

// finish deletes the files of a key that is revoked.
func (r *removingKey) finish() (tea.Cmd, bool) {
	if r.err = keys.Forget(r.row.fingerprint); r.err != nil {
		return nil, false
	}
	if r.files && r.app.Config.SKKey != "" {
		r.app.Config.SKKey = ""
		if r.err = r.app.Config.Save(); r.err != nil {
			return nil, false
		}
	}
	name := r.row.name
	return func() tea.Msg { return keyRemovedMsg{name} }, true
}

func (r *removingKey) confirm() (tea.Cmd, bool) {
	r.err = nil
	if r.row.kind == rowRevoked {
		return r.finish()
	}
	r.waiting = true
	r.opened = session.OpenBrowser(r.link())
	return r.watch(), false
}

func (r *removingKey) press(key string) (cmd tea.Cmd, over bool) {
	switch {
	case key == "esc":
		return nil, true
	case r.err != nil:
		if key == "enter" {
			return r.confirm()
		}
	case r.waiting:
		switch key {
		case "o":
			r.opened = session.OpenBrowser(r.link())
		case "c":
			r.copied = true
			return tea.SetClipboard(r.link()), false
		}
	default:
		switch key {
		case "left", "right", "h", "l", "tab", "shift+tab":
			r.yes = !r.yes
		case "y":
			return r.confirm()
		case "n":
			return nil, true
		case "enter":
			if r.yes {
				return r.confirm()
			}
			return nil, true
		}
	}
	return nil, false
}

func (r *removingKey) help() [][2]string {
	switch {
	case r.err != nil:
		return [][2]string{{"↵", "try again"}, {"esc", "back"}}
	case r.waiting:
		return [][2]string{{"o", "open again"}, {"c", "copy link"}, {"esc", "cancel"}}
	}
	return [][2]string{{"←→", "choose"}, {"↵", "confirm"}, {"esc", "cancel"}}
}

func (r *removingKey) View(width int) string {
	u, t := r.ui, r.ui.theme
	text := func(s string) []string { return strings.Split(t.Row.Width(min(width, 60)).Render(s), "\n") }
	lines := []string{t.Strong.Render(truncate("Remove "+r.row.name+"?", width)), ""}
	switch {
	case r.err != nil:
		lines = append(lines, strings.Split(t.Bad.Width(width).Render("✗ "+r.err.Error()), "\n")...)
	case r.waiting:
		where := "Revoke the key in your browser."
		if !r.opened {
			where = "Open this link and revoke the key there."
		}
		if r.files {
			where += " Its files on this computer are deleted after that."
		}
		lines = append(lines, text(where)...)
		lines = append(lines, "")
		if !r.opened {
			lines = append(lines, truncate(r.link(), width), "")
		}
		label := "Copy link"
		if r.copied {
			label = "Copied"
		}
		lines = append(lines, u.button("key:o", "Open again", false)+" "+u.button("key:c", label, false), "", u.spinner()+" Waiting for your browser")
	default:
		var parts []string
		if r.row.kind == rowRegistered {
			parts = append(parts, "You can no longer connect with it.")
		}
		if r.files {
			parts = append(parts, "Its files on this computer are deleted. This cannot be undone. To use the YubiKey again, register it again.")
		}
		lines = append(lines, text(strings.Join(parts, " "))...)
		lines = append(lines, "", u.button("key:y", "Remove", r.yes)+" "+u.button("key:n", "Cancel", !r.yes))
	}
	return strings.Join(lines, "\n")
}
