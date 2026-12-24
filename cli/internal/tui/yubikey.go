package tui

import (
	"image/color"
	"math"
	"strings"
	"time"

	"charm.land/lipgloss/v2"
)

// The YubiKey as it lies next to a USB port. In the drawings, letters pick the colour of the sign
// at the same place: b the body, d the gold disc, c the contacts.
var (
	yubiHere = [][2]string{
		{"╭─────────────────╮", "bbbbbbbbbbbbbbbbbbb"},
		{"│        ╭───╮    ├─────╮", "b        ddddd    bbbbbbb"},
		{"│  ○     │ ◉ │    │ ▤▤▤ │", "b  b     d d d    b ccc b"},
		{"│        ╰───╯    ├─────╯", "b        ddddd    bbbbbbb"},
		{"╰─────────────────╯", "bbbbbbbbbbbbbbbbbbb"},
	}
	yubiGone = []string{
		"╭╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╮",
		"╎        ╭╌╌╌╮    ├╌╌╌╌╌╮",
		"╎  ○     ╎   ╎    ╎     ╎",
		"╎        ╰╌╌╌╯    ├╌╌╌╌╌╯",
		"╰╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╯",
	}
	usbPort = []string{"┌───", "│", "▯ USB", "│", "└───"}
)

const (
	// The port is this far from the left, and the drawing with it this wide.
	yubiPort  = 34
	yubiWidth = yubiPort + 5
	// The missing key slides this many places towards the port.
	yubiSlide = 6
)

// turn goes from 0 to 1 again and again, and stands still without animations.
func (u *ui) turn(took time.Duration) float64 {
	if !u.motion {
		return 0
	}
	return math.Mod(u.now.Sub(u.started).Seconds()/took.Seconds(), 1)
}

// gold is the colour of the disc, which glows up and down while it waits for the touch.
func (u *ui) gold() color.Color {
	if !u.motion {
		return u.theme.Warning
	}
	return u.theme.blend(u.theme.Border, u.theme.Warning, 0.5+0.5*math.Cos(2*math.Pi*u.turn(1200*time.Millisecond)))
}

// slide is how far the missing key is on its way to the port: it moves, waits and starts over.
func (u *ui) slide() float64 {
	k := min(u.turn(2*time.Second)/0.6, 1)
	return k * k * (3 - 2*k)
}

// yubiKey draws the key: waiting for a touch, or missing.
func (u *ui) yubiKey(here bool) []string {
	t := u.theme
	in := func(c color.Color, s string) string { return lipgloss.NewStyle().Foreground(c).Render(s) }
	var out []string
	if here {
		colors := map[byte]color.Color{'b': t.Muted, 'c': t.Warning, 'd': u.gold()}
		for _, row := range yubiHere {
			var b strings.Builder
			for i, sign := range []rune(row[0]) {
				if sign == ' ' {
					b.WriteByte(' ')
				} else {
					b.WriteString(in(colors[row[1][i]], string(sign)))
				}
			}
			out = append(out, b.String())
		}
		return out
	}
	moved := strings.Repeat(" ", int(u.slide()*yubiSlide+0.5))
	for i, line := range yubiGone {
		line = moved + line
		gap := strings.Repeat(" ", yubiPort-ansiWidth(line))
		if i == 2 && len(gap) >= 5 {
			gap = "  › ›" + gap[5:]
		}
		out = append(out, in(t.Muted, line)+t.Warn.Render(gap)+in(t.Muted, usbPort[i]))
	}
	return out
}

// smallYubiKey is the same in one line.
func (u *ui) smallYubiKey(here bool) string {
	t := u.theme
	if here {
		return t.Dim.Render("[ ○  ") + lipgloss.NewStyle().Foreground(u.gold()).Render("◉") + t.Dim.Render(" ]═") + t.Warn.Render("▤")
	}
	moved := int(u.slide()*3 + 0.5)
	return strings.Repeat(" ", moved) + t.Dim.Render("[ ○    ]═▤") + t.Warn.Render(strings.Repeat(" ", 4-moved)+"›  ") + t.Dim.Render("▯")
}
