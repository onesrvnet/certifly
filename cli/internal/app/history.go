package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/onesrvnet/certifly/cli/internal/config"
)

// History is what the person used on this computer: favourites and recent hosts.
type History struct {
	// Favourites are host ids, the oldest favourite first.
	Favourites []string `json:"favourites"`
	// Recent is the last visit to each host, the newest first.
	Recent []Visit `json:"recent"`
}

// Visit is the last connection to a host.
type Visit struct {
	HostID string    `json:"host_id"`
	Login  string    `json:"login"`
	At     time.Time `json:"at"`
}

const keptVisits = 100

func historyPath() string { return filepath.Join(config.Dir(), "history.json") }

// LoadHistory reads the history; a missing or broken file is an empty one.
func LoadHistory() History {
	var h History
	if data, err := os.ReadFile(historyPath()); err == nil && json.Unmarshal(data, &h) != nil {
		return History{}
	}
	return h
}

// Save writes the history, readable only by its owner.
func (h History) Save() error {
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(config.Dir(), 0o700); err != nil {
		return err
	}
	return config.WriteFileAtomic(historyPath(), append(data, '\n'), 0o600)
}

// IsFavourite reports whether the host is pinned.
func (h History) IsFavourite(hostID string) bool { return slices.Contains(h.Favourites, hostID) }

// ToggleFavourite pins or unpins a host and reports whether it is pinned now.
func (h *History) ToggleFavourite(hostID string) bool {
	if i := slices.Index(h.Favourites, hostID); i >= 0 {
		h.Favourites = slices.Delete(slices.Clone(h.Favourites), i, i+1)
		return false
	}
	h.Favourites = append(slices.Clone(h.Favourites), hostID)
	return true
}

// Visited notes a connection.
func (h *History) Visited(hostID, login string, at time.Time) {
	rest := slices.DeleteFunc(slices.Clone(h.Recent), func(v Visit) bool { return v.HostID == hostID })
	h.Recent = append([]Visit{{hostID, login, at}}, rest...)
	h.Recent = h.Recent[:min(len(h.Recent), keptVisits)]
}
