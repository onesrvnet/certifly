package tui

import (
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

// TestRoute renders what people see while the gateway connects; run with -v to see it.
func TestRoute(t *testing.T) {
	const link = "https://pki.corp.example/ssh/sessions/0b0f3c1e-7a51-4a55-9d0c-3f1f6f1b2a11/approve"
	const hostKey = "ED25519 SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"
	var answers []bool
	open := func(width, height int, first RouteUpdate) tea.Model {
		first.Gateway, first.Host, first.Login = "Jump host", "web1.prod.corp", "root"
		answers = nil
		return newRouteModel(RouteOptions{Person: "Lucas", First: first, Answer: func(yes bool) { answers = append(answers, yes) }, Screen: Screen{Width: width, Height: height}})
	}
	// settled makes the question old enough to answer.
	settled := func(m tea.Model) tea.Model {
		m.(routeModel).question.shown = time.Now().Add(-time.Second)
		return m
	}
	press := func(m tea.Model, keys ...string) (tea.Model, tea.Cmd) {
		var cmd tea.Cmd
		for _, k := range keys {
			m, cmd = m.Update(key(k))
		}
		return m, cmd
	}

	m := open(100, 24, RouteUpdate{State: RouteApproving, URL: link, Code: "BCDF-GHJK"})
	want(t, m, "Jump host", "✓ Sign in to Jump host", "Approve in your browser", link, "B C D F - G H J K", "○ Connect to web1.prod.corp as root", "c copy link")
	m, _ = m.Update(RouteUpdate{State: RouteConnecting})
	want(t, m, "✓ Approved", "Connect to web1.prod.corp as root", "esc cancel")

	m, _ = m.Update(RouteUpdate{State: RouteFailed, Problem: "The host web1.prod.corp cannot be reached."})
	want(t, m, "✗ Connect to web1.prod.corp as root", "cannot be reached.", "↵ try again", "esc close")
	again, _ := press(m, "enter")
	if again.(routeModel).now.State != RouteConnecting || !slices.Equal(answers, []bool{true}) {
		t.Fatalf("trying again: %+v, %v", again.(routeModel).now, answers)
	}
	if left, cmd := press(m, "esc"); cmd == nil || !left.(routeModel).left {
		t.Fatal("esc did not leave")
	}

	// A denied approval fails that step, and another try asks for a new one.
	m, _ = open(100, 24, RouteUpdate{State: RouteApproving}).Update(RouteUpdate{State: RouteFailed, Problem: "The connection was denied."})
	want(t, m, "✗ Approve in your browser", "○ Connect to")
	if m, _ = press(m, "enter"); m.(routeModel).now.State != RouteApproving {
		t.Fatal("does not wait for the approval again")
	}

	question := RouteUpdate{State: RouteHostKey, Key: hostKey}
	want(t, open(80, 24, question), "Host key changed", "web1.prod.corp shows a new host key:", hostKey, "Accept and save it?")
	for keys, yes := range map[string]bool{"enter": false, "esc": false, "tab enter": true, "right enter": true, "tab tab enter": false, "tab esc": false} {
		m, _ := press(settled(open(80, 24, question)), strings.Fields(keys)...)
		if m.(routeModel).question != nil || !slices.Equal(answers, []bool{yes}) {
			t.Errorf("%s: answered %v", keys, answers)
		}
	}
	for text, yes := range map[string]bool{"Yes": true, " No ": false} {
		answers = nil
		click(t, settled(open(80, 24, question)), text)
		if !slices.Equal(answers, []bool{yes}) {
			t.Errorf("a click on %q answered %v", text, answers)
		}
	}
	// Letters decide nothing, nor do keys typed for the shell before the question showed.
	if press(settled(open(80, 24, question)), "y"); answers != nil {
		t.Error("a letter decided")
	}
	if press(open(80, 24, question), "tab", "enter"); answers != nil {
		t.Error("keys typed ahead decided")
	}

	for _, size := range [][2]int{{80, 24}, {40, 12}, {30, 8}, {20, 6}} {
		for _, state := range []RouteUpdate{{State: RouteApproving, URL: link, Code: "BCDF-GHJK"}, {State: RouteConnecting}, question, {State: RouteFailed, Problem: strings.Repeat("problem ", 9)}} {
			lines := strings.Split(frame(open(size[0], size[1], state)), "\n")
			if len(lines) != size[1] {
				t.Errorf("%v, state %d: %d lines", size, state.State, len(lines))
			}
			for _, line := range lines {
				if ansiWidth(line) != size[0] {
					t.Errorf("%v, state %d: %q is %d wide", size, state.State, line, ansiWidth(line))
				}
			}
		}
	}
}
