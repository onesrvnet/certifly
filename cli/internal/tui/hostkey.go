package tui

import (
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
)

// typedAhead is how long key presses are ignored at first: they were meant for the shell.
const typedAhead = 500 * time.Millisecond

// hostKeyQuestion asks whether to accept and save the new key of a host.
type hostKeyQuestion struct {
	host string
	// key is the kind and fingerprint of the key the host showed.
	key   string
	shown time.Time
	// yes is set while the button that accepts is selected.
	yes bool
}

// press handles a key; over means that the person decided.
func (q *hostKeyQuestion) press(key string, now time.Time) (accepted, over bool) {
	if now.Sub(q.shown) < typedAhead {
		return false, false
	}
	switch key {
	case "left", "right", "up", "down", "tab", "shift+tab":
		q.yes = !q.yes
	case "esc":
		return false, true
	case "enter":
		return q.yes, true
	}
	return false, false
}

func (q *hostKeyQuestion) click(m tea.MouseClickMsg, u *ui) (accepted, over bool) {
	if m.Button != tea.MouseLeft {
		return false, false
	}
	id := u.zones.hit(m.X, m.Y)
	return id == "yes", id == "yes" || id == "no"
}

func (q *hostKeyQuestion) view(u *ui, width, height int) string {
	t := u.theme
	w := min(width, 66)
	wrap := func(s string) []string { return strings.Split(t.Row.Width(w-4).Render(s), "\n") }
	lines := wrap(q.host + " shows a new host key:")
	lines = append(lines, wrap(q.key)...)
	lines = append(lines, "")
	lines = append(lines, wrap("Accept and save it?")...)
	lines = append(lines, "", u.button("no", "No", !q.yes)+" "+u.button("yes", "Yes", q.yes))
	// On a very small terminal the buttons matter more than the text above them.
	if over := len(lines) + 2 - height; over > 0 {
		lines = lines[over:]
	}
	return t.panel(truncate("Host key changed", w-6), w, len(lines)+2, true, strings.Join(lines, "\n"))
}
