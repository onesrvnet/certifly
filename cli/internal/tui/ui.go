package tui

import (
	"image/color"
	"regexp"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// ui is what all screens share: colours, the clock of the animations and the places to click.
type ui struct {
	theme Theme
	// motion is off when the person turned animations off.
	motion bool
	now    time.Time
	// started is when the logo shines.
	started time.Time
	zones   zones
	// hover is the place under the mouse pointer.
	hover string
	// height is the terminal's, for what only fits a large one.
	height int
}

// --- animation ---

const (
	glide   = 130 * time.Millisecond
	reveal  = 180 * time.Millisecond
	stagger = 16 * time.Millisecond
	shine   = 1100 * time.Millisecond
	// A frame while something moves, and while only a spinner turns.
	fastFrame = 33 * time.Millisecond
	slowFrame = 100 * time.Millisecond
)

// tween is a value on its way to another one.
type tween struct {
	from, to float64
	start    time.Time
	took     time.Duration
}

func (t tween) at(now time.Time) float64 {
	k := progress(t.start, t.took, now)
	k = 1 - (1-k)*(1-k)*(1-k)
	return t.from + (t.to-t.from)*k
}

func (t tween) moving(now time.Time) bool { return t.from != t.to && now.Before(t.start.Add(t.took)) }

// moveTo sends the value on from wherever it is now.
func (u *ui) moveTo(t *tween, to float64, took time.Duration) {
	if t.to == to {
		return
	}
	*t = tween{from: t.at(u.now), to: to, start: u.now, took: took}
	if !u.motion {
		t.from = to
	}
}

// progress goes from 0 to 1 while took passes after start.
func progress(start time.Time, took time.Duration, now time.Time) float64 {
	if took <= 0 {
		return 1
	}
	return min(max(float64(now.Sub(start))/float64(took), 0), 1)
}

// blend mixes two colours; k 0 is a and 1 is b.
func (t Theme) blend(a, b color.Color, k float64) color.Color {
	k = min(max(k, 0), 1)
	if t.Flat {
		if k < 0.5 {
			return a
		}
		return b
	}
	ar, ag, ab, _ := a.RGBA()
	br, bg, bb, _ := b.RGBA()
	mix := func(x, y uint32) uint8 { return uint8((float64(x)*(1-k) + float64(y)*k) / 257) }
	return color.RGBA{mix(ar, br), mix(ag, bg), mix(ab, bb), 255}
}

// appear fades line number i of a list in, a little after the one before it.
func (u *ui) appear(line string, i int, since time.Time) string {
	k := 1.0
	if u.motion && !u.theme.Flat {
		k = progress(since.Add(time.Duration(min(i, 30))*stagger), reveal, u.now)
	}
	if k >= 1 {
		return line
	}
	marks, text := splitMarks(line)
	return marks + lipgloss.NewStyle().Foreground(u.theme.blend(u.theme.Back, u.theme.Muted, k)).Render(ansi.Strip(text))
}

func (u *ui) appearing(rows int, since time.Time) bool {
	return u.motion && u.now.Before(since.Add(time.Duration(min(rows, 30))*stagger+reveal))
}

// highlight is how strongly row i is marked while the selection glides past.
func (u *ui) highlight(sel tween, i int) float64 {
	d := sel.at(u.now) - float64(i)
	return max(1-max(d, -d), 0)
}

var spinnerFrames = []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")

func (u *ui) spinner() string {
	if !u.motion {
		return u.theme.Key.Render("•")
	}
	return u.theme.Key.Render(string(spinnerFrames[int(u.now.UnixMilli()/100)%len(spinnerFrames)]))
}

// shiny colours text in the brand gradient, with one bright spot running over it at the start.
func (u *ui) shiny(s string, bold bool) string {
	t := u.theme
	runes := []rune(s)
	colors := lipgloss.Blend1D(max(len(runes), 2), t.Brand, t.Accent)
	spot := -1.0
	if u.motion && !t.Flat && !u.started.IsZero() {
		if k := progress(u.started, shine, u.now); k < 1 {
			spot = -0.2 + 1.4*k
		}
	}
	bright := lipgloss.Color("#ffffff")
	if !t.IsDark {
		bright = t.blend(t.Accent, t.Back, 0.55)
	}
	var b strings.Builder
	for i, r := range runes {
		c := colors[i]
		if spot > -1 {
			d := float64(i)/float64(max(len(runes)-1, 1)) - spot
			c = t.blend(c, bright, 1-6*max(d, -d))
		}
		b.WriteString(lipgloss.NewStyle().Foreground(c).Bold(bold).Render(string(r)))
	}
	return b.String()
}

func (u *ui) shining() bool { return u.motion && u.now.Before(u.started.Add(shine)) }

func (u *ui) logo() string { return u.shiny("◆ certifly", true) }

var bigLogo = []string{
	"█▀▀ █▀▀ █▀▄ ▀█▀ █ █▀▀ █   █ █",
	"█   █▀  █▀▄  █  █ █▀  █   ▀▄▀",
	"▀▀▀ ▀▀▀ ▀ ▀  ▀  ▀ ▀   ▀▀▀  ▀ ",
}

func (u *ui) largeLogo() []string {
	out := make([]string, len(bigLogo))
	for i, line := range bigLogo {
		out[i] = u.shiny(line, false)
	}
	return out
}

// --- places to click ---

// zones remembers where clickable text ended up. Text is wrapped in escape sequences that have
// no width and that terminals ignore; scan finds and removes them in the finished frame.
type zones struct {
	ids []string
	at  []rect
}

type rect struct {
	id         string
	x, y, wide int
}

var markPattern = regexp.MustCompile("\x1b\\[([0-9]+)z")

func (z *zones) reset() { z.ids = z.ids[:0] }

func (z *zones) mark(id, s string) string {
	z.ids = append(z.ids, id)
	m := "\x1b[" + strconv.Itoa(len(z.ids)-1) + "z"
	return m + s + m
}

func (z *zones) scan(frame string) string {
	z.at = z.at[:0]
	open := map[string]int{}
	lines := strings.Split(frame, "\n")
	for y, line := range lines {
		if !strings.Contains(line, "z") {
			continue
		}
		found := markPattern.FindAllStringSubmatchIndex(line, -1)
		if found == nil {
			continue
		}
		var clean strings.Builder
		x, last := 0, 0
		for _, f := range found {
			part := line[last:f[0]]
			clean.WriteString(part)
			x += ansi.StringWidth(part)
			last = f[1]
			n := line[f[2]:f[3]]
			i, _ := strconv.Atoi(n)
			if from, ok := open[n]; ok && i < len(z.ids) {
				z.at = append(z.at, rect{z.ids[i], from, y, x - from})
				delete(open, n)
			} else {
				open[n] = x
			}
		}
		clean.WriteString(line[last:])
		lines[y] = clean.String()
		clear(open)
	}
	return strings.Join(lines, "\n")
}

// hit is the smallest place at a position, or "".
func (z *zones) hit(x, y int) string {
	id, wide := "", 0
	for _, r := range z.at {
		if r.y == y && x >= r.x && x < r.x+r.wide && (id == "" || r.wide < wide) {
			id, wide = r.id, r.wide
		}
	}
	return id
}

// splitMarks takes the marks out of a line, so that it can be drawn again without its colours.
// A place loses its exact position for the moment the line fades in.
func splitMarks(line string) (string, string) { return "", markPattern.ReplaceAllString(line, "") }

// button is a clickable label.
func (u *ui) button(id, label string, primary bool) string {
	t := u.theme
	back, front := t.Subtle, t.Fg
	if primary {
		back, front = t.Brand, t.OnBrand
	}
	st := lipgloss.NewStyle().Background(back).Foreground(front).Bold(primary)
	if u.hover == id {
		if t.Flat {
			st = st.Underline(true)
		} else {
			st = st.Background(t.blend(back, t.Fg, 0.22))
		}
	}
	return u.zones.mark(id, st.Render(" "+label+" "))
}

// link underlines text while the mouse is on it.
func (u *ui) link(id string, st lipgloss.Style, label string) string {
	return u.zones.mark(id, st.Underline(u.hover == id).Render(label))
}

// hintKeys are the keys behind the signs used in hints.
var hintKeys = map[string]string{"↵": "enter", "space": " "}

// hints renders key hints; a click on one presses its key.
func (u *ui) hints(pairs [][2]string) string {
	var out []string
	for _, p := range pairs {
		text := u.theme.Key.Render(p[0]) + " " + u.theme.Hint.Underline(u.hover != "" && u.hover == "key:"+p[0]).Render(p[1])
		if !strings.ContainsAny(p[0], "↑←-") {
			text = u.zones.mark("key:"+p[0], text)
		}
		out = append(out, text)
	}
	return strings.Join(out, "   ")
}

// pressed is the key press behind a clicked hint.
func pressed(sign string) tea.KeyPressMsg {
	if k, ok := hintKeys[sign]; ok {
		sign = k
	}
	switch sign {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case " ":
		return tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
	}
	if rest, ok := strings.CutPrefix(sign, "ctrl+"); ok {
		return tea.KeyPressMsg{Code: rune(rest[0]), Mod: tea.ModCtrl}
	}
	return tea.KeyPressMsg{Code: rune(sign[0]), Text: sign}
}

// --- layout helpers ---

// selectedRow draws a list row with the bar and background of the selection at strength k.
func (u *ui) selectedRow(line string, width int, k float64) string {
	t := u.theme
	line = fit(line, width-2)
	if k <= 0 {
		return "  " + line
	}
	bar := lipgloss.NewStyle().Foreground(t.blend(t.Back, t.Brand, k)).Render("▌")
	if t.Flat {
		if k < 0.5 {
			return "  " + line
		}
		return bar + " " + line
	}
	return bar + " " + paint(line, t.blend(t.Back, t.Subtle, k))
}

// paint puts a background behind a styled line, also behind the parts with styles of their own.
func paint(line string, back color.Color) string {
	r, g, b, _ := back.RGBA()
	on := "\x1b[48;2;" + strconv.Itoa(int(r>>8)) + ";" + strconv.Itoa(int(g>>8)) + ";" + strconv.Itoa(int(b>>8)) + "m"
	line = strings.ReplaceAll(line, "\x1b[m", "\x1b[m"+on)
	return on + strings.ReplaceAll(line, "\x1b[0m", "\x1b[0m"+on) + "\x1b[m"
}

// overlay draws a box over the middle of a frame, which turns grey behind it.
func (u *ui) overlay(frame, box string, width int) string {
	t := u.theme
	lines := strings.Split(frame, "\n")
	boxLines := strings.Split(box, "\n")
	boxW := ansi.StringWidth(boxLines[0])
	x, y := max((width-boxW)/2, 0), max((len(lines)-len(boxLines))/4, 0)
	grey := lipgloss.NewStyle().Foreground(t.blend(t.Back, t.Muted, 0.6))
	for i, line := range lines {
		plain := ansi.Strip(markPattern.ReplaceAllString(line, ""))
		if i < y || i >= y+len(boxLines) {
			lines[i] = grey.Render(plain)
			continue
		}
		lines[i] = grey.Render(ansi.Truncate(plain, x, "")) + boxLines[i-y] + grey.Render(ansi.TruncateLeft(plain, x+boxW, ""))
	}
	return strings.Join(lines, "\n")
}

// center puts a block in the middle of the area, a little above half height.
func center(block string, width, height int) string {
	lines := strings.Split(strings.TrimRight(block, "\n"), "\n")
	wide := 0
	for _, l := range lines {
		wide = max(wide, ansi.StringWidth(l))
	}
	pad := strings.Repeat(" ", max((width-wide)/2, 0))
	for i, l := range lines {
		lines[i] = pad + l
	}
	return strings.Repeat("\n", max((height-len(lines))/3, 0)) + strings.Join(lines, "\n")
}
