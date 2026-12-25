package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func TestSessionCard(t *testing.T) {
	card := SessionCard{Host: "web1.prod.corp", Login: "root", Gateway: "Jump host", ID: "7f3a91c2-0000-4000-8000-000000000000", Recorded: true}
	write := func(c SessionCard, width int, env ...string) string {
		var out strings.Builder
		if err := c.Write(&out, env, width); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	colored := write(card, 80, "TERM=xterm-256color")
	want := strings.Join([]string{
		"╭─ web1.prod.corp ─────────────────╮",
		"│ Login      root                  │",
		"│ Through    Jump host             │",
		"│ Session    7f3a91c2              │",
		"│ ● Recorded                       │",
		"╰──────────────────────────────────╯",
		"", "",
	}, "\r\n")
	if got := ansi.Strip(colored); got != want || got == colored {
		t.Errorf("got\n%s", got)
	}
	if got := write(card, 80, "TERM=dumb"); got != want {
		t.Errorf("a terminal without colours got %q", got)
	}

	card.Host = strings.Repeat("long.", 30) + "\x1b[2Jcorp"
	for _, width := range []int{10, 24, 40, 80} {
		got := write(card, width, "TERM=dumb")
		if strings.Contains(got, "\x1b") || !strings.Contains(got, "● Recorded") {
			t.Errorf("width %d: %q", width, got)
		}
		for line := range strings.SplitSeq(got, "\r\n") {
			if ansi.StringWidth(line) > max(width, 10) {
				t.Errorf("width %d: line too wide: %q", width, line)
			}
		}
	}

	card.Recorded = false
	if got := write(card, 80); strings.Contains(got, "Recorded") {
		t.Errorf("not recorded, but says so: %q", got)
	}
	if got := write(card, 10); got != "" {
		t.Errorf("no room, but got %q", got)
	}
}
