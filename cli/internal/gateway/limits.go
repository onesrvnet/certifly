package gateway

import (
	"net/netip"
	"time"
)

const (
	// maxFailures sign-ins with unknown keys within failureWindow block an address for blockTime.
	// Keys cannot be guessed; this keeps scanners from keeping certifly busy.
	maxFailures   = 20
	failureWindow = 10 * time.Minute
	blockTime     = 10 * time.Minute
	// maxTracked bounds the memory for this.
	maxTracked = 50_000
)

type failures struct {
	count   int
	since   time.Time
	blocked time.Time
}

// network is what counts as one address: a whole /64 for IPv6, which is what one customer gets.
func network(source string) string {
	addr, err := netip.ParseAddr(source)
	if err != nil {
		return source
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return addr.String()
}

// blocked reports whether a network has to wait. The caller holds g.mu.
func (g *Gateway) blocked(network string, now time.Time) bool {
	f := g.failures[network]
	return f != nil && now.Before(f.blocked)
}

func (g *Gateway) countFailure(source string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now, key := time.Now(), network(source)
	if len(g.failures) >= maxTracked {
		for k, f := range g.failures {
			if now.Sub(f.since) > failureWindow && now.After(f.blocked) {
				delete(g.failures, k)
			}
		}
	}
	f := g.failures[key]
	if f == nil {
		if len(g.failures) >= maxTracked {
			return
		}
		f = &failures{since: now}
		g.failures[key] = f
	}
	if now.Sub(f.since) > failureWindow {
		f.count, f.since = 0, now
	}
	if f.count++; f.count >= maxFailures {
		f.count, f.since, f.blocked = 0, now, now.Add(blockTime)
		g.log.Warn("too many failed sign-ins, address blocked", "address", key, "until", f.blocked.Format(time.RFC3339))
	}
}

// forgive forgets the failures of an address someone signed in from.
func (g *Gateway) forgive(source string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.failures, network(source))
}
