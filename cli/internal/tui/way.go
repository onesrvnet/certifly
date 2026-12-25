package tui

import (
	"math"
	"strings"

	"charm.land/lipgloss/v2"
)

// The way to a host looks the same in the TUI and on the gateway, which shows its last part.

// stops are the columns of the person, the gateway and the host on the route.
func stops(w int) [3]int { return [3]int{w / 8, w / 2, w - 1 - w/8} }

// route draws the way from the person to the host. way is the position on it: 0 the person, 1 the
// gateway, 2 the host.
func (u *ui) route(w int, position tween, failed bool) string {
	t := u.theme
	at := stops(w)
	way := position.at(u.now)
	reached := float64(at[0])
	if way <= 1 {
		reached += way * float64(at[1]-at[0])
	} else {
		reached = float64(at[1]) + (way-1)*float64(at[2]-at[1])
	}
	// While waiting at a stop, a light runs along the part that is ahead or already done.
	light := -1.0
	if u.motion && !failed && !position.moving(u.now) {
		k := math.Mod(u.now.Sub(u.started).Seconds()/1.4, 1)
		switch {
		case way < 1:
			light = float64(at[0]) + k*float64(at[1]-at[0])
		case way < 2:
			light = float64(at[1]) + k*float64(at[2]-at[1])
		}
	}
	var b strings.Builder
	for x := range w {
		fx := float64(x)
		stop := -1
		for i, s := range at {
			if x == s {
				stop = i
			}
		}
		k := (fx - float64(at[0])) / float64(at[2]-at[0])
		done := t.blend(t.Brand, t.Accent, k)
		switch {
		case stop >= 0 && fx <= reached+0.5:
			b.WriteString(lipgloss.NewStyle().Foreground(done).Bold(true).Render("◆"))
		case stop >= 0:
			c := t.Muted
			if failed {
				c = t.Border
			}
			b.WriteString(lipgloss.NewStyle().Foreground(c).Render("◇"))
		case x < at[0] || x > at[2]:
			b.WriteByte(' ')
		case position.moving(u.now) && math.Abs(fx-reached) < 0.5:
			b.WriteString(t.Strong.Render("●"))
		case fx < reached:
			b.WriteString(lipgloss.NewStyle().Foreground(done).Render("━"))
		case light >= 0 && math.Abs(fx-light) < 3:
			c := t.blend(t.Brand, t.Border, math.Abs(fx-light)/3)
			b.WriteString(lipgloss.NewStyle().Foreground(c).Render("┄"))
		default:
			b.WriteString(lipgloss.NewStyle().Foreground(t.Border).Render("┄"))
		}
	}
	return b.String()
}

// names labels the stops of the route.
func (u *ui) names(w int, position tween, gateway, host string) string {
	t := u.theme
	at := stops(w)
	line := ""
	for i, name := range []string{"You", gateway, host} {
		name = truncate(name, w/3-1)
		start := min(max(at[i]-ansiWidth(name)/2, ansiWidth(line)+min(i, 1)), w-ansiWidth(name))
		st := t.Dim
		if position.at(u.now) >= float64(i) {
			st = t.Strong
		}
		line = fit(line, start) + st.Render(name)
	}
	return line
}

// step is one line of what happens on the way, with details below it.
type step struct {
	text string
	more []string
}

// steps draws the steps; those before current are done. problem says why the current one failed.
func (u *ui) steps(w int, list []step, current int, problem string) []string {
	t := u.theme
	current = min(current, len(list)-1)
	var out []string
	for i, s := range list {
		mark, st := t.Dim.Render("○"), t.Dim
		switch {
		case i < current:
			mark, st = t.OK.Render("✓"), t.Row
		case i == current && problem != "":
			mark, st = t.Bad.Render("✗"), t.Strong
			s.more = strings.Split(t.Bad.Width(w-4).Render(problem), "\n")
		case i == current:
			mark, st = u.spinner(), t.Strong
		}
		out = append(out, "  "+mark+" "+st.Render(s.text))
		for _, line := range s.more {
			out = append(out, "    "+line)
		}
	}
	return out
}
