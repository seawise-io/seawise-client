// Package caps holds the seawise-tunnel/1 resource limits: the yamux
// configuration, stream caps derived from buffer budgets, the byte budgets
// themselves, liveness timing and session lifetime.
//
// Streams are multiplexed with libp2p/go-yamux. A stream starts with a
// 256 KiB receive window and grows it, doubling per round trip while the
// reader keeps up, to at most 16 MiB. Every reservation goes through a Gate
// that charges it to the session's byte budget (and at the edge to the
// global budget), so growth comes only from what idle streams leave unused.
package caps

import (
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/libp2p/go-yamux/v5"
)

// Limits and defaults.
const (
	InitialWindow      = 256 << 10   // initial stream window, fixed by yamux
	AgentInitialBudget = 32 << 20    // initial windows of the agent's data streams
	AgentBudget        = 48 << 20    // agent session buffer budget: initial windows plus growth
	EdgeSessionBudget  = AgentBudget // edge buffer budget per agent session
	PreHelloBudget     = 16 << 20    // edge-wide budget for sessions that have not sent Hello
	EdgeBudget         = 256 << 20   // edge-wide buffer budget
	// MaxWindow is the largest window one stream may grow to. go-yamux
	// doubles windows and stalls a stream when the cap is not a power of two.
	MaxWindow              = 16 << 20
	MeasureRTTInterval     = 10 * time.Minute
	DefaultAgentMaxStreams = AgentInitialBudget / InitialWindow
	MaxStreamsLimit        = 4096
	AccountStreamsFree     = 256
	AccountStreamsPaid     = 1024
	PreHelloPerIP          = 20
	PreHelloPerEdge        = 512
	DeviceCallsInFlight    = 16
	ControlRatePerSec      = 50
	ControlBurst           = 200
	RateViolations         = 3
	RateViolationWindow    = 60 * time.Second
	HelloDeadline          = 10 * time.Second
	PingInterval           = 20 * time.Second
	PingTimeout            = 15 * time.Second
	EdgeSilenceLimit       = 50 * time.Second
	StreamIdleTimeout      = 3600 * time.Second
	StreamOpenTimeout      = 10 * time.Second
	StreamCloseTimeout     = 60 * time.Second
	MinSessionLifetime     = 12 * time.Hour
	MaxSessionLifetime     = 24 * time.Hour
)

// MaxStreams returns how many streams fit in budget when each may buffer a
// full window, capped at MaxStreamsLimit. It is 0 when not even one fits.
func MaxStreams(budget int64, window uint32) uint32 {
	if budget <= 0 || window == 0 {
		return 0
	}
	n := budget / int64(window)
	if n > MaxStreamsLimit {
		return MaxStreamsLimit
	}
	return uint32(n) // #nosec G115 -- 0..MaxStreamsLimit
}

// SessionStreams returns HelloAck.max_streams: the least of the agent's
// offer, the edge's per-session cap and the account's remaining streams.
func SessionStreams(agentOffer, sessionCap, accountHeadroom uint32) uint32 {
	return min(agentOffer, sessionCap, accountHeadroom)
}

// ErrConfig reports an unusable stream count.
var ErrConfig = errors.New("tunnelwire: max streams must be 1..4096")

// YamuxConfig returns the session configuration for both sides: yamux
// keepalive off (stream 0 Ping is the only liveness probe), windows from
// 256 KiB up to 16 MiB, at most maxStreams incoming streams and an equal
// accept backlog. go-yamux still pings once at session start and then every
// MeasureRTTInterval to measure the RTT that window growth needs.
func YamuxConfig(maxStreams uint32) (*yamux.Config, error) {
	if maxStreams == 0 || maxStreams > MaxStreamsLimit {
		return nil, ErrConfig
	}
	c := yamux.DefaultConfig()
	c.EnableKeepAlive = false
	c.MeasureRTTInterval = MeasureRTTInterval
	c.InitialStreamWindowSize = InitialWindow
	c.MaxStreamWindowSize = MaxWindow
	c.MaxIncomingStreams = maxStreams
	c.AcceptBacklog = int(maxStreams)
	c.LogOutput = io.Discard
	if err := yamux.VerifyConfig(c); err != nil {
		return nil, err
	}
	return c, nil
}

// EdgeYamuxConfig returns the edge side's session configuration: as the
// agent's, except that the agent may open only stream 0, so at most one
// incoming stream and an accept backlog of one.
func EdgeYamuxConfig() *yamux.Config {
	c, err := YamuxConfig(1)
	if err != nil {
		panic(err)
	}
	return c
}

// Outbound counts the data streams an edge has open on one session and
// refuses more than the session's max_streams.
type Outbound struct {
	mu   sync.Mutex
	max  uint32
	open uint32
}

// NewOutbound allows max open streams.
func NewOutbound(max uint32) *Outbound { return &Outbound{max: max} }

// TryOpen claims a stream slot.
func (o *Outbound) TryOpen() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.open >= o.max {
		return false
	}
	o.open++
	return true
}

// Done frees a slot claimed by TryOpen; freeing more than were claimed
// panics.
func (o *Outbound) Done() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.open == 0 {
		panic("tunnelwire: outbound stream released twice")
	}
	o.open--
}

// Open returns the number of claimed slots.
func (o *Outbound) Open() uint32 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.open
}

// Budget is a byte budget. It never blocks: a reservation that does not fit
// is refused, so overload turns into backpressure, not memory growth.
type Budget struct {
	mu    sync.Mutex
	limit int64
	used  int64
	peak  int64
}

// NewBudget returns a budget of limit bytes.
func NewBudget(limit int64) *Budget { return &Budget{limit: limit} }

// TryAcquire reserves n bytes if they fit.
func (b *Budget) TryAcquire(n int64) bool {
	if n <= 0 {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.limit {
		return false
	}
	b.add(n)
	return true
}

// force reserves n bytes even past the limit.
func (b *Budget) force(n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.add(n)
}

func (b *Budget) add(n int64) {
	b.used += n
	b.peak = max(b.peak, b.used)
}

// Release returns n bytes. Releasing more than was acquired panics.
func (b *Budget) Release(n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n <= 0 || n > b.used {
		panic("tunnelwire: budget released more than acquired")
	}
	b.used -= n
}

// Used returns the bytes reserved.
func (b *Budget) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// Peak returns the most bytes ever reserved at once.
func (b *Budget) Peak() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.peak
}

// ErrBudget refuses a window reservation.
var ErrBudget = errors.New("tunnelwire: stream buffer budget exhausted")

// Gate is a session's go-yamux memory manager: one span per stream. Its
// budget is split into initial windows for max_streams data streams plus
// stream 0, and a growth pool for the rest, so every stream can open while
// one busy stream grows to MaxWindow. An initial window beyond that count
// (a peer exceeding max_streams, or a new stream racing an old one's
// cleanup) is taken from the growth pool. A refused initial window makes
// go-yamux close the session at the agent and fails the open at the edge.
//
// An edge gate also charges a shared budget: the pre-Hello pool until
// Promote, then the edge's global budget.
type Gate struct {
	mu      sync.Mutex
	session *Budget
	initial *Budget
	growth  *Budget
	shared  *Budget
	spans   map[*span]struct{}
	peak    int64
	promote bool
}

// AgentGrowth is the growth pool of a session: budget less the initial
// windows of maxStreams data streams and stream 0.
func AgentGrowth(budget int64, maxStreams uint32) int64 {
	return max(0, budget-int64(maxStreams+1)*InitialWindow)
}

func newGate(budget int64, maxStreams uint32, shared *Budget) *Gate {
	initial := min(budget, int64(maxStreams+1)*InitialWindow)
	return &Gate{session: NewBudget(budget), initial: NewBudget(initial), growth: NewBudget(budget - initial), shared: shared, spans: map[*span]struct{}{}}
}

// NewAgentGate returns the agent's gate for a session budget of budget
// bytes and maxStreams data streams.
func NewAgentGate(budget int64, maxStreams uint32) *Gate { return newGate(budget, maxStreams, nil) }

// NewEdgeGate returns an edge gate for one agent session, charging shared
// as well: the pre-Hello pool for a new connection, then (after Promote)
// the global budget.
func NewEdgeGate(budget int64, maxStreams uint32, shared *Budget) *Gate {
	return newGate(budget, maxStreams, shared)
}

// Promote moves the session's charge from the pre-Hello pool to global,
// once, when Hello is accepted. It fails without moving anything when
// global cannot take it.
func (g *Gate) Promote(global *Budget) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.promote {
		return errors.New("tunnelwire: session already promoted")
	}
	if n := g.session.Used(); n > 0 {
		if !global.TryAcquire(n) {
			return ErrBudget
		}
		g.shared.Release(n)
	}
	g.shared, g.promote = global, true
	return nil
}

// NewSpan is the go-yamux memory manager constructor.
func (g *Gate) NewSpan() (yamux.MemoryManager, error) {
	s := &span{g: g}
	g.mu.Lock()
	g.spans[s] = struct{}{}
	g.mu.Unlock()
	return s, nil
}

// Used returns the session's reserved bytes.
func (g *Gate) Used() int64 { return g.session.Used() }

// Peak returns the session's highest reservation.
func (g *Gate) Peak() int64 { return g.session.Peak() }

// PeakStream returns the largest reservation any one stream reached.
func (g *Gate) PeakStream() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.peak
}

// SmallSpans counts live streams holding at most n bytes.
func (g *Gate) SmallSpans(n int64) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	c := 0
	for s := range g.spans {
		if s.held > 0 && s.held <= n {
			c++
		}
	}
	return c
}

const initialPriority = 255

type span struct {
	g     *Gate
	held  int64
	grown int64
	done  bool
}

func (s *span) ReserveMemory(size int, prio uint8) error {
	n := int64(size)
	if n <= 0 {
		return nil
	}
	g := s.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if s.done {
		return ErrBudget
	}
	var pool *Budget
	switch {
	case prio == initialPriority && g.initial.TryAcquire(n):
		pool = g.initial
	case g.growth.TryAcquire(n):
		pool = g.growth
	default:
		s.dropLocked()
		return ErrBudget
	}
	if g.shared != nil && !g.shared.TryAcquire(n) {
		pool.Release(n)
		s.dropLocked()
		return ErrBudget
	}
	g.session.force(n)
	s.held += n
	if pool == g.growth {
		s.grown += n
	}
	g.peak = max(g.peak, s.held)
	return nil
}

// dropLocked forgets a span that a refused reservation left empty:
// go-yamux does not call Done for a stream whose initial window was
// refused.
func (s *span) dropLocked() {
	if s.held == 0 {
		s.done = true
		delete(s.g.spans, s)
	}
}

func (s *span) ReleaseMemory(size int) {
	g := s.g
	g.mu.Lock()
	defer g.mu.Unlock()
	s.releaseLocked(int64(size))
}

func (s *span) Done() {
	g := s.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if s.done {
		return
	}
	s.releaseLocked(s.held)
	s.done = true
	delete(g.spans, s)
}

// releaseLocked returns up to n bytes of the span, growth first.
func (s *span) releaseLocked(n int64) {
	g := s.g
	n = min(n, s.held)
	if n <= 0 {
		return
	}
	fromGrowth := min(n, s.grown)
	s.held -= n
	s.grown -= fromGrowth
	g.session.Release(n)
	if g.shared != nil {
		g.shared.Release(n)
	}
	if fromGrowth > 0 {
		g.growth.Release(fromGrowth)
	}
	if n > fromGrowth {
		g.initial.Release(n - fromGrowth)
	}
}

// Liveness tracks the time since the last received byte on a session. A
// ping is due after interval of silence; the session is dead when timeout
// more passes after the ping with still nothing received.
type Liveness struct {
	mu       sync.Mutex
	interval time.Duration
	timeout  time.Duration
	lastRx   time.Time
	pinged   bool
	pingAt   time.Time
}

// NewLiveness starts tracking at now.
func NewLiveness(interval, timeout time.Duration, now time.Time) *Liveness {
	return &Liveness{interval: interval, timeout: timeout, lastRx: now}
}

// Received records that a byte arrived at now.
func (l *Liveness) Received(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.After(l.lastRx) {
		l.lastRx = now
	}
	l.pinged = false
}

// Check returns whether to send a ping now and whether the session is dead.
// It reports a ping once per silent period.
func (l *Liveness) Check(now time.Time) (ping, dead bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastRx) < l.interval {
		return false, false
	}
	if !l.pinged {
		l.pinged, l.pingAt = true, now
		return true, false
	}
	return false, now.Sub(l.pingAt) >= l.timeout
}

// Silence returns how long nothing has been received.
func (l *Liveness) Silence(now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return now.Sub(l.lastRx)
}

// LivenessConn records every byte read from the underlying connection, on
// any stream and in any frame, as liveness. Put it under the yamux session.
type LivenessConn struct {
	net.Conn
	L   *Liveness
	Now func() time.Time
}

func (c *LivenessConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.L.Received(c.Now())
	}
	return n, err
}

// SessionLifetime picks a lifetime in [12 h, 24 h], whole seconds. rnd
// returns a value in [0, n); nil uses math/rand/v2.
func SessionLifetime(rnd func(n int64) int64) time.Duration {
	if rnd == nil {
		rnd = rand.Int64N
	}
	span := int64((MaxSessionLifetime - MinSessionLifetime) / time.Second)
	return MinSessionLifetime + time.Duration(rnd(span+1))*time.Second
}
