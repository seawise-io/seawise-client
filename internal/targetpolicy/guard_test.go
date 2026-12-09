package targetpolicy

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/seawise/client/internal/store"
)

func testGuard(ports ...int) *Guard {
	g := NewGuard(ports...)
	g.local = func() []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("192.168.1.50"), netip.MustParseAddr("fd00::5")}
	}
	return g
}

func TestGuardRefusesOwnPorts(t *testing.T) {
	g := testGuard(8082, 41234)
	tests := []struct {
		name    string
		host    string
		port    int
		refused bool
	}{
		{"loopback admin port", "127.0.0.1", 8082, true},
		{"loopback other 127 address", "127.0.0.5", 8082, true},
		{"IPv6 loopback admin port", "::1", 8082, true},
		{"mapped loopback", "::ffff:127.0.0.1", 8082, true},
		{"loopback forwarder port", "127.0.0.1", 41234, true},
		{"own LAN address", "192.168.1.50", 8082, true},
		{"own IPv6 address", "fd00::5", 41234, true},
		{"loopback other port", "127.0.0.1", 8096, false},
		{"other LAN host same port", "192.168.1.20", 8082, false},
		{"public host same port", "93.184.216.34", 8082, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ap := netip.AddrPortFrom(netip.MustParseAddr(tc.host), uint16(tc.port))
			err := Check(Rule{Host: tc.host, Guard: g}, ap, nil)
			if tc.refused != errors.Is(err, ErrRefused) {
				t.Fatalf("Check: %v", err)
			}
			as := Assess(tc.host, tc.port, []netip.Addr{ap.Addr()}, nil, g)
			if (as.Refused != "") != tc.refused {
				t.Fatalf("Assess refused %q", as.Refused)
			}
			if err := Check(Rule{Host: tc.host}, ap, nil); err != nil {
				t.Fatalf("nil guard refused: %v", err)
			}
		})
	}
}

func TestGuardAddRemove(t *testing.T) {
	g := testGuard()
	lo := netip.MustParseAddr("127.0.0.1")
	g.Add(9000)
	g.Add(9000)
	g.Remove(9000)
	if !g.Reaches(lo, 9000) {
		t.Fatal("released while still held")
	}
	g.Remove(9000)
	if g.Reaches(lo, 9000) {
		t.Fatal("still guarded after the last Remove")
	}
	var nilGuard *Guard
	nilGuard.Add(1)
	nilGuard.Remove(1)
	if nilGuard.Reaches(lo, 1) {
		t.Fatal("nil guard protects")
	}
}

func TestGuardReview(t *testing.T) {
	g := testGuard(8082)
	targets := []store.Target{{LocalID: "a", Name: "ui", Host: "127.0.0.1", Port: 8082, Source: store.SourceV1Machine, Grandfathered: true}}
	items := BuildReview(t.Context(), targets, nil, nil, g)
	if len(items) != 1 || items[0].Refused == "" {
		t.Fatalf("%+v", items)
	}
}
