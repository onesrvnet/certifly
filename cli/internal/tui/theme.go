package tui

import (
	"image/color"

	"charm.land/lipgloss/v2"
)

// Theme holds the colours and styles, picked for a light or dark terminal.
type Theme struct {
	IsDark bool
	// Flat is set for the terminal's own colours, whose values are unknown: nothing blends.
	Flat bool

	Back, Brand, Accent, Muted, Fg, Subtle, Success, Warning, Danger, Border, OnBrand color.Color
	// Palette colours host group badges.
	Palette []color.Color

	App, Header, Title, Tab, TabActive, Dim, Strong, Key, Hint, Code, Selected, Row, OK, Warn, Bad, Box, Badge, Nav, NavActive, Section lipgloss.Style
}

// scheme is a set of colours: back, brand, accent, muted, text, subtle, success, warning, danger,
// border, text on brand, then the palette.
type scheme [17]string

var schemes = map[string][2]scheme{
	// The web app's colours.
	"certifly": {
		{"#ffffff", "#5b47c9", "#b0459b", "#6b6b76", "#1c1c22", "#ececf3", "#1d7f55", "#a35f00", "#c23a4b", "#d6d6e0", "#ffffff", "#2c6bc4", "#1d7f55", "#a35f00", "#b0459b", "#0e7f86", "#5b47c9"},
		{"#121217", "#8f7ff0", "#e58fd6", "#9a9aa6", "#ececf1", "#24232d", "#4cc38a", "#f0a742", "#f0707d", "#3a3946", "#ffffff", "#7aa8f0", "#5fd0a0", "#f0b35e", "#e58fd6", "#5fd3d8", "#a597f5"},
	},
	// Catppuccin Latte and Mocha.
	"catppuccin": {
		{"#eff1f5", "#8839ef", "#ea76cb", "#6c6f85", "#4c4f69", "#dce0e8", "#40a02b", "#df8e1d", "#d20f39", "#bcc0cc", "#eff1f5", "#1e66f5", "#40a02b", "#fe640b", "#ea76cb", "#179299", "#8839ef"},
		{"#1e1e2e", "#cba6f7", "#f5c2e7", "#a6adc8", "#cdd6f4", "#313244", "#a6e3a1", "#f9e2af", "#f38ba8", "#45475a", "#1e1e2e", "#89b4fa", "#a6e3a1", "#fab387", "#f5c2e7", "#94e2d5", "#cba6f7"},
	},
	// The 16 colours of the terminal's own theme.
	"terminal": {
		{"15", "4", "5", "8", "0", "7", "2", "3", "1", "7", "15", "4", "2", "3", "5", "6", "12"},
		{"0", "12", "13", "7", "15", "8", "10", "11", "9", "8", "0", "12", "10", "11", "13", "14", "4"},
	},
}

// NewTheme builds the styles in certifly's own colours.
func NewTheme(isDark bool) Theme { return newTheme("certifly", isDark, nil) }

// newTheme builds the styles for a colour scheme. back is the terminal's background if it said so.
func newTheme(name string, isDark bool, back color.Color) Theme {
	pair, ok := schemes[name]
	if !ok {
		pair = schemes["certifly"]
	}
	hex := pair[0]
	if isDark {
		hex = pair[1]
	}
	c := func(i int) color.Color { return lipgloss.Color(hex[i]) }
	t := Theme{IsDark: isDark, Flat: name == "terminal", Back: c(0), Brand: c(1), Accent: c(2), Muted: c(3), Fg: c(4), Subtle: c(5), Success: c(6), Warning: c(7), Danger: c(8), Border: c(9), OnBrand: c(10)}
	for i := 11; i < len(hex); i++ {
		t.Palette = append(t.Palette, c(i))
	}
	if back != nil && !t.Flat {
		t.Back = back
	}
	t.App = lipgloss.NewStyle().Padding(0, 1)
	t.Box = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(t.Border).Padding(0, 1)
	t.Header = lipgloss.NewStyle().Foreground(t.Muted)
	t.Title = lipgloss.NewStyle().Foreground(t.Brand).Bold(true)
	t.Tab = lipgloss.NewStyle().Foreground(t.Muted).Padding(0, 1)
	t.TabActive = lipgloss.NewStyle().Foreground(t.Brand).Bold(true).Padding(0, 1).Underline(true)
	t.Dim = lipgloss.NewStyle().Foreground(t.Muted)
	t.Strong = lipgloss.NewStyle().Foreground(t.Fg).Bold(true)
	t.Key = lipgloss.NewStyle().Foreground(t.Brand).Bold(true)
	t.Hint = lipgloss.NewStyle().Foreground(t.Muted)
	t.Code = lipgloss.NewStyle().Foreground(t.Brand).Bold(true).Padding(0, 2).Border(lipgloss.RoundedBorder()).BorderForeground(t.Brand)
	t.Selected = lipgloss.NewStyle().Background(t.Subtle).Foreground(t.Fg).Bold(true)
	t.NavActive = lipgloss.NewStyle().Background(t.Brand).Foreground(t.OnBrand).Bold(true).Padding(0, 1)
	t.Nav = lipgloss.NewStyle().Foreground(t.Fg).Padding(0, 1)
	t.Section = lipgloss.NewStyle().Foreground(t.Muted).Bold(true)
	t.Row = lipgloss.NewStyle().Foreground(t.Fg)
	t.OK = lipgloss.NewStyle().Foreground(t.Success)
	t.Warn = lipgloss.NewStyle().Foreground(t.Warning)
	t.Bad = lipgloss.NewStyle().Foreground(t.Danger)
	t.Badge = lipgloss.NewStyle().Foreground(t.Brand).Border(lipgloss.RoundedBorder()).BorderForeground(t.Border).Padding(0, 1)
	return t
}
