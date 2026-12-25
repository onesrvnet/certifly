package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/onesrvnet/certifly/cli/internal/api"
)

// TestPick renders the picker people see on the gateway; run with -v to see it.
func TestPick(t *testing.T) {
	var hosts []api.ReachableHost
	for _, h := range [][3]string{{"db1.prod.corp", "prod", "lucas root"}, {"web1.prod.corp", "prod", "lucas root"}, {"web1.staging.corp", "staging", "deploy"}} {
		hosts = append(hosts, api.ReachableHost{ID: h[0], Name: h[0], Hostnames: []string{h[0]}, HostGroup: api.HostGroupRef{ID: h[1], Slug: h[1], Name: h[1]}, Logins: strings.Fields(h[2])})
	}
	var m tea.Model = newPickModel(PickOptions{Hosts: hosts, Person: "Lucas", Screen: Screen{Width: 90, Height: 14}})
	m, _ = m.Update(key("down"))
	m, _ = m.Update(key("tab"))
	out := frame(m)
	t.Log("\n" + out)
	if h := m.(pickModel).hosts; h.loginFor(h.shown[1].ReachableHost) != "root" {
		t.Fatal("the login did not change")
	}
	m, _ = m.Update(tea.WindowSizeMsg{Width: 50, Height: 10})
	for _, line := range strings.Split(frame(m), "\n") {
		if ansiWidth(line) != 50 {
			t.Fatalf("%q is %d wide", line, ansiWidth(line))
		}
	}
	// While filtering, letters go into the filter, also q.
	m, _ = m.Update(key("/"))
	m, cmd := m.Update(key("q"))
	if cmd != nil {
		if _, quit := cmd().(tea.QuitMsg); quit {
			t.Fatal("typing q into the filter closed the list")
		}
	}
	// Clearing the search puts the cursor back at the top.
	m, _ = m.Update(key("esc"))
	m, _ = m.Update(key("enter"))
	if c := m.(pickModel).chosen; c == nil || c.host.Name != "db1.prod.corp" || c.login != "lucas" {
		t.Fatalf("chose %+v", c)
	}
}
