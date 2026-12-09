// Package forwarder runs one loopback listener per app and dials apps for
// data streams (Dial). Every connection is dialled to the real target
// through the target policy, which checks the address actually connected to.
// It passes bytes through unchanged and never logs or inspects payloads;
// each connection is reported to Config.Record with addresses, byte counts,
// duration and result only.
package forwarder

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/seawise/client/internal/accesslog"
	"github.com/seawise/client/internal/targetpolicy"
)

const (
	DefaultMaxConns    = 64
	DefaultIdleTimeout = 5 * time.Minute
	DefaultDialTimeout = 10 * time.Second
	DefaultMaxLifetime = 24 * time.Hour
	// A connection must move DefaultMinBytes in each DefaultCheckEvery
	// window. Low enough for WebSocket and SSE keepalives, high enough that
	// a one-byte drip cannot hold a slot.
	DefaultMinBytes   = 64
	DefaultCheckEvery = 5 * time.Minute
	refusalLogEvery   = time.Minute
)

type App struct {
	ID   string
	Host string
	Port int
	Rule targetpolicy.Rule
}

func (a App) same(b App) bool {
	return a.ID == b.ID && a.Host == b.Host && a.Port == b.Port && a.Rule == b.Rule
}

type Config struct {
	Gateways []netip.Addr
	// Guard, if set, is told each listener's port so no app can target it.
	Guard       *targetpolicy.Guard
	Resolve     targetpolicy.Resolver
	MaxConns    int
	IdleTimeout time.Duration
	DialTimeout time.Duration
	MaxLifetime time.Duration
	MinBytes    int64
	CheckEvery  time.Duration
	Logger      *slog.Logger
	// OnListen, if set, is called with each new listener's port.
	OnListen func(port int)
	// Record, if set, receives one entry per connection when it ends. It
	// must not block.
	Record func(accesslog.Entry)
}

type Forwarder struct {
	cfg  Config
	log  *slog.Logger
	mu   sync.Mutex
	apps map[string]*listener
}

func New(cfg Config) *Forwarder {
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = DefaultMaxConns
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.MaxLifetime <= 0 {
		cfg.MaxLifetime = DefaultMaxLifetime
	}
	if cfg.MinBytes <= 0 {
		cfg.MinBytes = DefaultMinBytes
	}
	if cfg.CheckEvery <= 0 {
		cfg.CheckEvery = DefaultCheckEvery
	}
	if cfg.Resolve == nil {
		cfg.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Forwarder{cfg: cfg, log: cfg.Logger.With("component", "forwarder"), apps: map[string]*listener{}}
}

// Sync makes the running listeners match apps and returns each app's
// loopback port. An app whose target or grants changed gets a new listener;
// the old one and all its connections are closed. Apps that cannot listen
// are left out of the result, so they are not tunnelled.
func (f *Forwarder) Sync(apps []App) map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := map[string]App{}
	for _, a := range apps {
		want[a.ID] = a
	}
	for id, l := range f.apps {
		if a, ok := want[id]; !ok || !a.same(l.app) {
			l.close()
			delete(f.apps, id)
		}
	}
	out := map[string]int{}
	for _, a := range apps {
		l, ok := f.apps[a.ID]
		if !ok {
			var err error
			if l, err = f.start(a); err != nil {
				f.log.Warn("app listener failed", "local_id", a.ID, "error", err)
				continue
			}
			f.apps[a.ID] = l
		}
		out[a.ID] = l.port
	}
	return out
}

// Close stops every listener and connection.
func (f *Forwarder) Close() { f.Sync(nil) }

func (f *Forwarder) listeners() []*listener {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []*listener{}
	for _, l := range f.apps {
		out = append(out, l)
	}
	return out
}

type listener struct {
	f     *Forwarder
	app   App
	ln    net.Listener
	port  int
	sem   chan struct{}
	ctx   context.Context
	stop  context.CancelFunc
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	// lastRefusal throttles refusal logs.
	lastRefusal time.Time
}

func (f *Forwarder) start(a App) (*listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &listener{f: f, app: a, ln: ln, port: ln.Addr().(*net.TCPAddr).Port, sem: make(chan struct{}, f.cfg.MaxConns),
		ctx: ctx, stop: cancel, conns: map[net.Conn]struct{}{}}
	f.cfg.Guard.Add(l.port)
	if f.cfg.OnListen != nil {
		f.cfg.OnListen(l.port)
	}
	go l.serve()
	return l, nil
}

func (l *listener) close() {
	l.stop()
	_ = l.ln.Close()
	l.f.cfg.Guard.Remove(l.port)
	l.mu.Lock()
	defer l.mu.Unlock()
	for c := range l.conns {
		_ = c.Close()
	}
}

func (l *listener) track(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ctx.Err() != nil {
		return false
	}
	l.conns[c] = struct{}{}
	return true
}

func (l *listener) untrack(c net.Conn) {
	l.mu.Lock()
	delete(l.conns, c)
	l.mu.Unlock()
	_ = c.Close()
}

func (l *listener) serve() {
	delay := 5 * time.Millisecond
	for {
		c, err := l.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || l.ctx.Err() != nil {
				return
			}
			time.Sleep(delay)
			delay = min(delay*2, time.Second)
			continue
		}
		delay = 5 * time.Millisecond
		select {
		case l.sem <- struct{}{}:
		default:
			l.record(time.Now(), c, l.configured(), 0, 0, accesslog.ResultBusy)
			_ = c.Close()
			continue
		}
		go func() {
			defer func() { <-l.sem }()
			l.handle(c)
		}()
	}
}

func (l *listener) handle(in net.Conn) {
	if !l.track(in) {
		_ = in.Close()
		return
	}
	defer l.untrack(in)
	start := time.Now()
	out, err := l.dial(context.Background())
	if err != nil {
		l.refusal(err)
		result := accesslog.ResultUnreachable
		if errors.Is(err, targetpolicy.ErrRefused) {
			result = accesslog.ResultRefused
		}
		l.record(start, in, l.configured(), 0, 0, result)
		return
	}
	if !l.track(out) {
		_ = out.Close()
		return
	}
	defer l.untrack(out)
	idle := l.f.cfg.IdleTimeout
	var up, down atomic.Int64
	closeBoth := func() { _ = in.Close(); _ = out.Close() }
	done := make(chan struct{})
	go l.watch(func() int64 { return up.Load() + down.Load() }, closeBoth, done)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); pipe(out, in, idle, &up, closeBoth) }()
	go func() { defer wg.Done(); pipe(in, out, idle, &down, closeBoth) }()
	wg.Wait()
	close(done)
	l.record(start, in, out.RemoteAddr().String(), up.Load(), down.Load(), accesslog.ResultOK)
}

func (l *listener) configured() string {
	return net.JoinHostPort(l.app.Host, strconv.Itoa(l.app.Port))
}

func (l *listener) record(start time.Time, in net.Conn, target string, up, down int64, result string) {
	if l.f.cfg.Record == nil {
		return
	}
	l.f.cfg.Record(accesslog.Entry{
		Time: start, App: l.app.ID, Peer: in.RemoteAddr().String(), Target: target,
		BytesIn: up, BytesOut: down, DurationMS: time.Since(start).Milliseconds(), Result: result,
	})
}

// watch closes a connection that outlives MaxLifetime or moves fewer than
// MinBytes in a CheckEvery window.
func (l *listener) watch(moved func() int64, closeBoth func(), done <-chan struct{}) {
	cfg := l.f.cfg
	life := time.NewTimer(cfg.MaxLifetime)
	defer life.Stop()
	tick := time.NewTicker(cfg.CheckEvery)
	defer tick.Stop()
	var last int64
	for {
		select {
		case <-done:
			return
		case <-life.C:
			closeBoth()
			return
		case <-tick.C:
			now := moved()
			if now-last < cfg.MinBytes {
				closeBoth()
				return
			}
			last = now
		}
	}
}

// dial resolves the target and connects to the first address the policy
// accepts. The policy check runs in the dialer's Control hook.
func (l *listener) dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, l.f.cfg.DialTimeout)
	defer cancel()
	defer context.AfterFunc(l.ctx, cancel)()
	addrs, err := targetpolicy.ResolveHost(ctx, l.f.cfg.Resolve, l.app.Host)
	if err != nil {
		return nil, err
	}
	d := targetpolicy.Dialer(&net.Dialer{Timeout: l.f.cfg.DialTimeout, KeepAlive: 30 * time.Second}, l.app.Rule, l.f.cfg.Gateways)
	var firstErr error
	for _, a := range addrs {
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.Unmap().String(), strconv.Itoa(l.app.Port)))
		if err == nil {
			return c, nil
		}
		if firstErr == nil || errors.Is(err, targetpolicy.ErrRefused) {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("host did not resolve")
	}
	return nil, firstErr
}

func (l *listener) refusal(err error) {
	l.mu.Lock()
	now := time.Now()
	logIt := now.Sub(l.lastRefusal) >= refusalLogEvery
	if logIt {
		l.lastRefusal = now
	}
	l.mu.Unlock()
	if !logIt {
		return
	}
	if errors.Is(err, targetpolicy.ErrRefused) {
		l.f.log.Warn("connection to app refused by target policy", "local_id", l.app.ID, "reason", err.Error())
	} else {
		l.f.log.Info("app unreachable", "local_id", l.app.ID, "error", err.Error())
	}
}

// pipe copies src to dst. A clean EOF half-closes dst; any other error,
// including an idle timeout, closes both sides.
func pipe(dst, src net.Conn, idle time.Duration, moved *atomic.Int64, closeBoth func()) {
	buf := make([]byte, 32<<10)
	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		n, err := src.Read(buf)
		if n > 0 {
			moved.Add(int64(n))
			_ = dst.SetWriteDeadline(time.Now().Add(idle))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				closeBoth()
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if cw, ok := dst.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
					return
				}
			}
			closeBoth()
			return
		}
	}
}

var (
	// ErrNoApp means the app has no listener: not admitted, or every
	// tunnel is dropped.
	ErrNoApp = errors.New("app not served")
	// ErrBusy means the app's connection limit is reached.
	ErrBusy = errors.New("app connection limit reached")
)

// Upstream is a connection to an app's target, counted in the app's
// connection limit and closed with the app's listener.
type Upstream struct {
	net.Conn
	l    *listener
	once sync.Once
}

// Dial connects to the app's target through the target policy.
func (f *Forwarder) Dial(ctx context.Context, id string) (*Upstream, error) {
	f.mu.Lock()
	l := f.apps[id]
	f.mu.Unlock()
	if l == nil {
		return nil, ErrNoApp
	}
	select {
	case l.sem <- struct{}{}:
	default:
		return nil, ErrBusy
	}
	c, err := l.dial(ctx)
	if err != nil {
		<-l.sem
		l.refusal(err)
		return nil, err
	}
	if !l.track(c) {
		_ = c.Close()
		<-l.sem
		return nil, ErrNoApp
	}
	return &Upstream{Conn: c, l: l}, nil
}

// Close closes the connection and frees its slot, once.
func (u *Upstream) Close() error {
	u.once.Do(func() {
		u.l.untrack(u.Conn)
		<-u.l.sem
	})
	return nil
}

// CloseWrite half-closes the connection where the transport allows it.
func (u *Upstream) CloseWrite() error {
	if cw, ok := u.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Target is the address connected to.
func (u *Upstream) Target() string { return u.RemoteAddr().String() }

// Configured is the app's configured host:port.
func (u *Upstream) Configured() string { return u.l.configured() }
