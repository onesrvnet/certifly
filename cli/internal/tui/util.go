package tui

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/onesrvnet/certifly/cli/internal/api"
)

// fuzzy matches q as a subsequence of s, both in lower case. Consecutive letters and starts of
// words score higher. It returns the matched positions of the best way to match.
func fuzzy(q, s string) (score int, at []int, ok bool) {
	if q == "" {
		return 0, nil, true
	}
	for start := range len(s) {
		if s[start] != q[0] {
			continue
		}
		points, places, si := 0, []int(nil), start
		for qi := range len(q) {
			for si < len(s) && s[si] != q[qi] {
				si++
			}
			if si == len(s) {
				// Starting later cannot match either.
				return score, at, ok
			}
			points++
			if si == 0 || strings.IndexByte(" .-_:", s[si-1]) >= 0 {
				points += 4
			}
			if qi > 0 && places[qi-1] == si-1 {
				points += 3
			}
			places = append(places, si)
			si++
		}
		if !ok || points > score {
			score, at, ok = points, places, true
		}
	}
	return score, at, ok
}

// shortDuration prints 3h12m, 45m, 7d.
func shortDuration(d time.Duration) string {
	switch {
	case d <= 0:
		return "expired"
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%dm", max(int(d.Minutes()), 1))
	}
}

// ago prints how long something is over.
func ago(d time.Duration) string {
	if d < time.Minute {
		return "just now"
	}
	return shortDuration(d) + " ago"
}

// lasted prints the length of a session: 40 s, 12 min, 3 h 12 min.
func lasted(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", max(int(d.Seconds()), 0))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	default:
		return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
	}
}

func truncate(s string, n int) string { return ansi.Truncate(s, max(n, 0), "…") }

func isAuthError(err error) bool {
	var apiErr *api.Error
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized
}

func ansiWidth(s string) int { return ansi.StringWidth(s) }

func serverHost(server string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(server, "https://"), "http://")
	return strings.TrimSuffix(s, "/")
}
