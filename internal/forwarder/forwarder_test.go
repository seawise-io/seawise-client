package forwarder

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seawise/client/internal/accesslog"
	"github.com/seawise/client/internal/targetpolicy"
)

// echoServer replies to each line with "echo:<line>" and counts accepts.
func echoServer(t *testing.T) (port int, accepts *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepts = &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if _, err := io.WriteString(c, "echo:"+line); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, accepts
}

func newFwd(t *testing.T, cfg Config) *Forwarder {
	t.Helper()
	if cfg.Resolve == nil {
		cfg.Resolve = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no DNS in tests") }
	}
	f := New(cfg)
	t.Cleanup(f.Close)
	return f
}

func dialApp(t *testing.T, port int) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

func roundTrip(c net.Conn, msg string) (string, error) {
	if _, err := io.WriteString(c, msg+"\n"); err != nil {
		return "", err
	}
	return bufio.NewReader(c).ReadString('\n')
}

// refused asserts the proxy closes the connection without forwarding.
func refused(t *testing.T, f *Forwarder, app App) {
	t.Helper()
	ports := f.Sync([]App{app})
	port, ok := ports[app.ID]
	if !ok {
		t.Fatalf("%s: no listener", app.ID)
	}
	c := dialApp(t, port)
	defer c.Close()
	if got, err := roundTrip(c, "hi"); err == nil {
		t.Fatalf("%s: forwarded, got %q", app.ID, got)
	}
}

func TestForwardsAllowedTarget(t *testing.T) {
	port, accepts := echoServer(t)
	f := newFwd(t, Config{})
	app := App{ID: "a", Host: "127.0.0.1", Port: port, Rule: targetpolicy.Rule{Host: "127.0.0.1"}}
	ports := f.Sync([]App{app})
	c := dialApp(t, ports["a"])
	defer c.Close()
	got, err := roundTrip(c, "hello")
	if err != nil || got != "echo:hello\n" || accepts.Load() != 1 {
		t.Fatalf("forward: %q %v", got, err)
	}
	if again := f.Sync([]App{app}); again["a"] != ports["a"] {
		t.Fatal("unchanged app got a new listener")
	}
}

func TestRefusesForbidden(t *testing.T) {
	f := newFwd(t, Config{DialTimeout: time.Second})
	refused(t, f, App{ID: "meta", Host: "169.254.169.254", Port: 80, Rule: targetpolicy.Rule{Host: "169.254.169.254"}})
	refused(t, f, App{ID: "ll", Host: "169.254.10.10", Port: 80, Rule: targetpolicy.Rule{Host: "169.254.10.10"}})
	refused(t, f, App{ID: "nat64", Host: "64:ff9b::a9fe:a9fe", Port: 80, Rule: targetpolicy.Rule{Host: "64:ff9b::a9fe:a9fe"}})
}

// A name that resolves to this machine is forwarded, as with 1.x.
func TestNameToLoopbackForwarded(t *testing.T) {
	port, accepts := echoServer(t)
	resolve := func(_ context.Context, h string) ([]netip.Addr, error) {
		if h == "rebind.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	f := newFwd(t, Config{Resolve: resolve})
	ports := f.Sync([]App{{ID: "r", Host: "rebind.test", Port: port, Rule: targetpolicy.Rule{Host: "rebind.test"}}})
	c := dialApp(t, ports["r"])
	defer c.Close()
	if got, err := roundTrip(c, "hi"); err != nil || got != "echo:hi\n" || accepts.Load() != 1 {
		t.Fatalf("forward: %q %v", got, err)
	}
}

func TestRevocationClosesListenerAndConnections(t *testing.T) {
	port, _ := echoServer(t)
	f := newFwd(t, Config{})
	granted := App{ID: "a", Host: "127.0.0.1", Port: port, Rule: targetpolicy.Rule{Host: "127.0.0.1"}}
	ports := f.Sync([]App{granted})
	c := dialApp(t, ports["a"])
	defer c.Close()
	if _, err := roundTrip(c, "one"); err != nil {
		t.Fatal(err)
	}
	revoked := granted
	revoked.Host, revoked.Rule = "localhost", targetpolicy.Rule{Host: "localhost"}
	newPorts := f.Sync([]App{revoked})
	if newPorts["a"] == ports["a"] {
		t.Fatal("listener kept after a target change")
	}
	if _, err := roundTrip(c, "two"); err == nil {
		t.Fatal("open connection survived revocation")
	}
	if _, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ports["a"]), time.Second); err == nil {
		t.Fatal("old listener still accepting")
	}
	f.Sync(nil)
	if _, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(newPorts["a"]), time.Second); err == nil {
		t.Fatal("removed app still listening")
	}
}

func TestConnectionCap(t *testing.T) {
	port, _ := echoServer(t)
	f := newFwd(t, Config{MaxConns: 1})
	ports := f.Sync([]App{{ID: "a", Host: "127.0.0.1", Port: port, Rule: targetpolicy.Rule{Host: "127.0.0.1"}}})
	first := dialApp(t, ports["a"])
	defer first.Close()
	if _, err := roundTrip(first, "x"); err != nil {
		t.Fatal(err)
	}
	second := dialApp(t, ports["a"])
	defer second.Close()
	if _, err := roundTrip(second, "y"); err == nil {
		t.Fatal("connection over the cap forwarded")
	}
}

func TestIdleTimeout(t *testing.T) {
	port, _ := echoServer(t)
	f := newFwd(t, Config{IdleTimeout: 150 * time.Millisecond})
	ports := f.Sync([]App{{ID: "a", Host: "127.0.0.1", Port: port, Rule: targetpolicy.Rule{Host: "127.0.0.1"}}})
	c := dialApp(t, ports["a"])
	defer c.Close()
	if _, err := roundTrip(c, "x"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if _, err := roundTrip(c, "y"); err == nil {
		t.Fatal("idle connection not closed")
	}
}

func TestListenersOnLoopbackOnly(t *testing.T) {
	port, _ := echoServer(t)
	f := newFwd(t, Config{})
	f.Sync([]App{{ID: "a", Host: "127.0.0.1", Port: port, Rule: targetpolicy.Rule{Host: "127.0.0.1"}}})
	for _, l := range f.listeners() {
		if !l.ln.Addr().(*net.TCPAddr).IP.IsLoopback() {
			t.Fatalf("listener on %v", l.ln.Addr())
		}
	}
}

func loopApp(port int) App {
	return App{ID: "a", Host: "127.0.0.1", Port: port, Rule: targetpolicy.Rule{Host: "127.0.0.1"}}
}

func TestMaxLifetime(t *testing.T) {
	port, _ := echoServer(t)
	f := newFwd(t, Config{MaxLifetime: 300 * time.Millisecond, CheckEvery: 50 * time.Millisecond})
	c := dialApp(t, f.Sync([]App{loopApp(port)})["a"])
	defer c.Close()
	r := bufio.NewReader(c)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := io.WriteString(c, "x\n"); err != nil {
			return
		}
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("busy connection outlived the maximum lifetime")
}

func TestSlowDripClosed(t *testing.T) {
	port, _ := echoServer(t)
	f := newFwd(t, Config{MinBytes: 100, CheckEvery: 100 * time.Millisecond})
	c := dialApp(t, f.Sync([]App{loopApp(port)})["a"])
	defer c.Close()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := c.Write([]byte("x")); err != nil {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("slow-drip connection kept its slot")
}

func TestTargetResetClosesClient(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.(*net.TCPConn).SetLinger(0)
		time.Sleep(50 * time.Millisecond)
		c.Close() // RST
	}()
	f := newFwd(t, Config{})
	c := dialApp(t, f.Sync([]App{loopApp(ln.Addr().(*net.TCPAddr).Port)})["a"])
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("client not closed after target reset")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("client left open after target reset")
	}
}

type recorder struct {
	mu      sync.Mutex
	entries []accesslog.Entry
}

func (r *recorder) record(e accesslog.Entry) {
	r.mu.Lock()
	r.entries = append(r.entries, e)
	r.mu.Unlock()
}

func (r *recorder) wait(t *testing.T, n int) []accesslog.Entry {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		if len(r.entries) >= n {
			out := append([]accesslog.Entry(nil), r.entries...)
			r.mu.Unlock()
			return out
		}
		r.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected %d access log entries", n)
	return nil
}

func TestRecordsEachConnection(t *testing.T) {
	port, _ := echoServer(t)
	rec := &recorder{}
	f := newFwd(t, Config{Record: rec.record})
	ports := f.Sync([]App{{ID: "a", Host: "127.0.0.1", Port: port, Rule: targetpolicy.Rule{Host: "127.0.0.1"}}})
	c := dialApp(t, ports["a"])
	if _, err := roundTrip(c, "hello"); err != nil {
		t.Fatal(err)
	}
	local := c.LocalAddr().String()
	c.Close()
	e := rec.wait(t, 1)[0]
	if e.App != "a" || e.Result != accesslog.ResultOK || e.Peer != local || e.Target != "127.0.0.1:"+strconv.Itoa(port) {
		t.Fatalf("entry = %+v", e)
	}
	if e.BytesIn != int64(len("hello\n")) || e.BytesOut != int64(len("echo:hello\n")) || e.Time.IsZero() || e.DurationMS < 0 {
		t.Fatalf("counts = %+v", e)
	}
}

func TestRecordsRefusalsAndBusy(t *testing.T) {
	port, _ := echoServer(t)
	rec := &recorder{}
	f := newFwd(t, Config{Record: rec.record, MaxConns: 1, DialTimeout: time.Second})
	ports := f.Sync([]App{
		{ID: "meta", Host: "169.254.169.254", Port: 80, Rule: targetpolicy.Rule{Host: "169.254.169.254"}},
		{ID: "a", Host: "127.0.0.1", Port: port, Rule: targetpolicy.Rule{Host: "127.0.0.1"}},
	})
	m := dialApp(t, ports["meta"])
	_, _ = roundTrip(m, "x")
	m.Close()
	first := dialApp(t, ports["a"])
	defer first.Close()
	if _, err := roundTrip(first, "x"); err != nil {
		t.Fatal(err)
	}
	second := dialApp(t, ports["a"])
	_, _ = roundTrip(second, "y")
	second.Close()
	got := map[string]string{}
	for _, e := range rec.wait(t, 2) {
		got[e.App+"/"+e.Result] = e.Target
	}
	if _, ok := got["meta/"+accesslog.ResultRefused]; !ok {
		t.Fatalf("refusal not recorded: %v", got)
	}
	if _, ok := got["a/"+accesslog.ResultBusy]; !ok {
		t.Fatalf("busy not recorded: %v", got)
	}
}

func TestRecordsUnreachable(t *testing.T) {
	rec := &recorder{}
	f := newFwd(t, Config{Record: rec.record, DialTimeout: time.Second})
	port := freePort(t)
	ports := f.Sync([]App{{ID: "a", Host: "127.0.0.1", Port: port, Rule: targetpolicy.Rule{Host: "127.0.0.1"}}})
	c := dialApp(t, ports["a"])
	_, _ = roundTrip(c, "x")
	c.Close()
	e := rec.wait(t, 1)[0]
	if e.Result != accesslog.ResultUnreachable || e.Target != "127.0.0.1:"+strconv.Itoa(port) {
		t.Fatalf("entry = %+v", e)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestNameToForbiddenRefused(t *testing.T) {
	resolve := func(_ context.Context, h string) ([]netip.Addr, error) {
		switch h {
		case "metadata.google.internal":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		case "ll.test":
			return []netip.Addr{netip.MustParseAddr("fe80::1")}, nil
		case "aws6.test":
			return []netip.Addr{netip.MustParseAddr("fd00:ec2::254")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	f := newFwd(t, Config{Resolve: resolve, DialTimeout: time.Second})
	for _, h := range []string{"metadata.google.internal", "ll.test", "aws6.test"} {
		refused(t, f, App{ID: h, Host: h, Port: 80, Rule: targetpolicy.Rule{Host: h}})
	}
}

func TestRefusesOwnPorts(t *testing.T) {
	adminPort, accepts := echoServer(t)
	g := targetpolicy.NewGuard(adminPort)
	resolve := func(_ context.Context, h string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	f := newFwd(t, Config{Resolve: resolve, Guard: g, DialTimeout: time.Second})
	rule := func(h string) targetpolicy.Rule { return targetpolicy.Rule{Host: h, Guard: g} }
	refused(t, f, App{ID: "ip", Host: "127.0.0.1", Port: adminPort, Rule: rule("127.0.0.1")})
	refused(t, f, App{ID: "name", Host: "rebind.test", Port: adminPort, Rule: rule("rebind.test")})
	if accepts.Load() != 0 {
		t.Fatalf("connected to a guarded port %d times", accepts.Load())
	}

	// An app aimed at another app's forwarder port is refused, and the port is released on close.
	other, _ := echoServer(t)
	ports := f.Sync([]App{{ID: "a", Host: "127.0.0.1", Port: other, Rule: rule("127.0.0.1")}})
	refused(t, f, App{ID: "b", Host: "127.0.0.1", Port: ports["a"], Rule: rule("127.0.0.1")})
	f.Close()
	if g.Reaches(netip.MustParseAddr("127.0.0.1"), ports["a"]) {
		t.Fatal("forwarder port still guarded after Close")
	}
}
