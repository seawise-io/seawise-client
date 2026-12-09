package targetpolicy

import (
	"net"
	"net/netip"
	"sync"
)

// Guard holds the ports the Agent itself listens on. A target that reaches
// one of them on this machine is refused, so the admin UI and the loopback
// forwarders are never published. The zero value and a nil Guard protect
// nothing.
type Guard struct {
	mu    sync.RWMutex
	ports map[int]int
	local func() []netip.Addr
}

func NewGuard(ports ...int) *Guard {
	g := &Guard{ports: map[int]int{}, local: interfaceAddrs}
	for _, p := range ports {
		g.Add(p)
	}
	return g
}

// Add protects port; each Add needs a matching Remove.
func (g *Guard) Add(port int) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ports == nil {
		g.ports = map[int]int{}
	}
	g.ports[port]++
}

func (g *Guard) Remove(port int) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ports[port] <= 1 {
		delete(g.ports, port)
		return
	}
	g.ports[port]--
}

// Reaches reports whether addr:port is one of the Agent's own listeners:
// a protected port on a loopback, unspecified or local interface address.
func (g *Guard) Reaches(addr netip.Addr, port int) bool {
	if g == nil {
		return false
	}
	g.mu.RLock()
	_, guarded := g.ports[port]
	g.mu.RUnlock()
	if !guarded {
		return false
	}
	addr = addr.WithZone("").Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() {
		return true
	}
	local := g.local
	if local == nil {
		local = interfaceAddrs
	}
	for _, a := range local() {
		if a.WithZone("").Unmap() == addr {
			return true
		}
	}
	return false
}

func interfaceAddrs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}
