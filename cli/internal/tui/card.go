package tui

import (
	"io"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/onesrvnet/certifly/cli/internal/safetext"
)

// narrowest is the least width that a session card is readable at.
const narrowest = 24

// SessionCard says where a shell runs. It is shown once, above what the host prints.
type SessionCard struct {
	Host, Login, Gateway, ID string
	Recorded                 bool
}

// Write prints the card as ordinary lines, so that it scrolls away with the rest. env holds TERM
// and what else the terminal said about itself.
func (c SessionCard) Write(w io.Writer, env []string, width int) error {
	text := c.view(width)
	if text == "" {
		return nil
	}
	// The terminal is in raw mode: a line feed alone would not go back to the left edge. All of
	// it goes out in one piece.
	var out strings.Builder
	colors := colorprofile.Writer{Forward: &out, Profile: colorprofile.Env(env)}
	if _, err := colors.WriteString(strings.ReplaceAll(text, "\n", "\r\n") + "\r\n\r\n"); err != nil {
		return err
	}
	_, err := io.WriteString(w, out.String())
	return err
}

func (c SessionCard) view(width int) string {
	t := cardTheme()
	var lines []string
	add := func(label, value string) {
		if value != "" {
			lines = append(lines, t.Dim.Render(label+strings.Repeat(" ", 11-len(label)))+safetext.Clean(value))
		}
	}
	add("Login", c.Login)
	add("Through", c.Gateway)
	add("Session", c.ID[:min(len(c.ID), 8)])
	if c.Recorded {
		lines = append(lines, t.dot("bad")+" Recorded")
	}
	if width < narrowest {
		if c.Recorded {
			return lines[len(lines)-1]
		}
		return ""
	}
	title := safetext.Clean(c.Host)
	w := max(36, ansi.StringWidth(title)+6)
	for _, line := range lines {
		w = max(w, ansi.StringWidth(line)+4)
	}
	w = min(w, width)
	return t.panel(truncate(title, w-6), w, len(lines)+2, true, strings.Join(lines, "\n"))
}

// cardTheme has colours that can be read on light and dark. Asking the terminal which one it is
// would mix its answer into what the person types.
func cardTheme() Theme {
	t := NewTheme(true)
	t.Brand = lipgloss.Color("#7a68e0")
	t.Title = t.Title.Foreground(t.Brand)
	t.Dim = t.Dim.Foreground(lipgloss.Color("#80808c"))
	t.Bad = t.Bad.Foreground(lipgloss.Color("#d9485c"))
	return t
}
