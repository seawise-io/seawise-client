package appsync

import (
	"fmt"
	"slices"
	"testing"

	pb "github.com/seawise-io/seawise-client/tunnelwire/tunnelpb"

	"github.com/seawise/client/internal/store"
)

func unregistered(h *harness) []string {
	var out []string
	for _, t := range h.targets() {
		if t.ServerServiceID == "" {
			out = append(out, t.LocalID)
		}
	}
	return out
}

// A batch that crosses the plan's app limit registers the apps that fit;
// the rest are shown over the limit, later calls still go and nothing is
// retried forever.
func TestBatchOverLimitRegistersWhatFits(t *testing.T) {
	for name, c := range map[string]struct {
		answer Response
		reason string
	}{
		"limit refusal": {jsonResp(403, map[string]string{"error": "limit_reached"}), ReasonLimit},
		"server error":  {jsonResp(500, map[string]string{"error": "Internal Server Error"}), "status 500"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			for i := range 5 {
				if _, err := h.e.Add(fmt.Sprintf("App %d", i), "10.0.0.1", 1000+i); err != nil {
					t.Fatal(err)
				}
			}
			h.settle(20)
			registeredOn(t, h.api, 5)
			h.api.mu.Lock()
			h.api.limit, h.api.overLimit = 30, c.answer
			h.api.mu.Unlock()
			for i := 5; i < 32; i++ {
				if _, err := h.e.Add(fmt.Sprintf("App %d", i), "10.0.0.1", 1000+i); err != nil {
					t.Fatal(err)
				}
			}
			h.settle(200)
			registeredOn(t, h.api, 30)
			over := unregistered(h)
			p := h.e.Problems()
			if len(over) != 2 || len(p) != 2 || p[over[0]] != c.reason || p[over[1]] != c.reason {
				t.Fatalf("unregistered %v problems %v", over, p)
			}
			if n := len(h.api.requests(pb.DeviceMethod_REGISTER_APPS)); n > 5+maxServerErrors*3+27 {
				t.Fatalf("%d register calls", n)
			}
			if s := h.e.Status(); s.OutboxDepth != 0 {
				t.Fatalf("outbox not drained: %+v", s)
			}

			gone := h.api.live()[0].LocalID
			if err := h.e.Remove(gone); err != nil {
				t.Fatal(err)
			}
			h.settle(50)
			if !h.api.tombstoned(gone) {
				t.Fatal("delete not synced")
			}
			if c.reason != ReasonLimit {
				h.clk.Add(DefaultListEvery)
				h.settle(50)
			}
			registeredOn(t, h.api, 30)
			if over := unregistered(h); len(over) != 1 || h.e.Problems()[over[0]] != c.reason {
				t.Fatalf("unregistered %v problems %v", over, h.e.Problems())
			}
		})
	}
}

// A register the server keeps failing is not replayed after one of its
// apps is removed here: the others are registered without it.
func TestStuckRegisterDerivedAgainAfterRemove(t *testing.T) {
	h := newHarness(t)
	h.settle(20)
	var ids []string
	for i := range 3 {
		id, err := h.e.Add(fmt.Sprintf("App %d", i), "10.0.0.1", 80+i)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	b := ids[1]
	h.api.push(passList())
	for range 3 {
		h.api.push(status(500, map[string]string{"error": "Internal Server Error"}))
	}
	h.steps(4)
	if s := h.e.Status(); s.OutboxDepth != 1 || s.HeadAttempts != 3 {
		t.Fatalf("%+v", s)
	}
	if err := h.e.Remove(b); err != nil {
		t.Fatal(err)
	}
	n := len(h.api.requests(pb.DeviceMethod_REGISTER_APPS))
	h.settle(20)
	apps := registeredOn(t, h.api, 2)
	for _, r := range h.api.requests(pb.DeviceMethod_REGISTER_APPS)[n:] {
		sent, _ := bodyIDs(OpRegister, r.Body)
		if slices.Contains(sent, b) {
			t.Fatal("removed app sent again")
		}
	}
	if apps[0].LocalID == b || apps[1].LocalID == b {
		t.Fatal("removed app registered")
	}
}

// 5xx answers to the head call end after maxServerErrors; a single app
// then waits a list period and the calls behind it go.
func TestServerErrorsDoNotBlockTheQueue(t *testing.T) {
	a := app("A", "10.0.0.1", 80)
	h := newHarness(t, a)
	h.api.push(passList())
	for range maxServerErrors {
		h.api.push(only(pb.DeviceMethod_REGISTER_APPS, status(502, map[string]string{})))
	}
	h.steps(1 + maxServerErrors)
	s := h.e.Status()
	if s.OutboxDepth != 0 || h.e.Problems()[a.LocalID] != "status 502" {
		t.Fatalf("%+v %v", s, h.e.Problems())
	}
	b, err := h.e.Add("B", "10.0.0.2", 81)
	if err != nil {
		t.Fatal(err)
	}
	h.settle(20)
	if apps := registeredOn(t, h.api, 1); apps[0].LocalID != b {
		t.Fatalf("%+v", apps)
	}
	h.clk.Add(DefaultListEvery)
	h.settle(20)
	registeredOn(t, h.api, 2)
	if len(h.e.Problems()) != 0 {
		t.Fatalf("%v", h.e.Problems())
	}
}

func TestLimitRefusalCodes(t *testing.T) {
	for _, c := range []struct {
		code int
		body errorBody
		want bool
	}{
		{403, errorBody{Error: "limit_reached"}, true},
		{409, errorBody{Error: "conflict", Code: "LIMIT_REACHED"}, true},
		{429, errorBody{Error: "limit_reached"}, true},
		{429, errorBody{Error: "rate_limited"}, false},
		{500, errorBody{Error: "limit_reached"}, false},
		{403, errorBody{Error: "account_suspended"}, false},
	} {
		if got := limitRefusal(c.code, c.body); got != c.want {
			t.Errorf("%d %+v: %v", c.code, c.body, got)
		}
	}
}

// An app the owner deleted on the website while this Agent was offline is
// turned off here at the next list, with no stale link, and never sent
// again.
func TestOwnerDeleteWhileOfflineTurnsAppOff(t *testing.T) {
	for _, relayed := range []bool{false, true} {
		t.Run(fmt.Sprintf("relayed=%v", relayed), func(t *testing.T) {
			h, keep, gone := offlineDelete(t, relayed, (*fakeAPI).ownerDelete)
			if got := len(h.api.requests(pb.DeviceMethod_REGISTER_APPS)); got != 0 {
				t.Fatalf("%d registers after the delete", got)
			}
			registeredOn(t, h.api, 1)
			tg := byName(h, "Gone")
			if tg == nil || !tg.Disabled || !tg.RemovedFromAccount || tg.ServerServiceID != "" || tg.Subdomain != "" || tg.LocalID == gone {
				t.Fatalf("deleted app still linked: %+v", tg)
			}
			if h.target(keep).ServerServiceID == "" || len(h.e.Problems()) != 0 {
				t.Fatalf("targets %+v problems %v", h.targets(), h.e.Problems())
			}
		})
	}
}

// Without a tombstone naming the app, its stale link and address are
// dropped and the refusal of registering it again is kept for the app.
func TestServerAppGoneWithoutTombstone(t *testing.T) {
	for _, relayed := range []bool{false, true} {
		t.Run(fmt.Sprintf("relayed=%v", relayed), func(t *testing.T) {
			h, keep, gone := offlineDelete(t, relayed, (*fakeAPI).ownerDeleteUnrecorded)
			registeredOn(t, h.api, 1)
			tg := h.target(gone)
			if tg == nil || tg.Disabled || tg.ServerServiceID != "" || tg.Subdomain != "" {
				t.Fatalf("stale link kept: %+v", tg)
			}
			if p := h.e.Problems(); len(p) != 1 || p[gone] != "name_taken" || h.target(keep).ServerServiceID == "" {
				t.Fatalf("problems %v", p)
			}
		})
	}
}

// offlineDelete registers Keep and Gone, deletes Gone on the server while
// the Agent cannot reach it, then lets the Agent list again. Register calls
// before the delete are cleared from the fake's log.
func offlineDelete(t *testing.T, relayed bool, del func(*fakeAPI, string)) (*harness, string, string) {
	t.Helper()
	h := newHarness(t)
	h.settle(20)
	keep, err := h.e.Add("Keep", "10.0.0.1", 80)
	if err != nil {
		t.Fatal(err)
	}
	gone, err := h.e.Add("Gone", "10.0.0.2", 81)
	if err != nil {
		t.Fatal(err)
	}
	h.settle(20)
	registeredOn(t, h.api, 2)
	h.api.mu.Lock()
	h.api.relayed = relayed
	h.api.calls = nil
	h.api.mu.Unlock()
	h.clk.Add(DefaultListEvery)
	h.api.push(timeout(), timeout())
	h.steps(2)
	del(h.api, gone)
	h.clk.Add(DefaultListEvery)
	h.settle(40)
	return h, keep, gone
}

func byName(h *harness, name string) *store.Target {
	for _, t := range h.targets() {
		if t.Name == name {
			return &t
		}
	}
	return nil
}

// A refusal of an app already registered stays visible for that app.
func TestRegisteredAppRefusalShown(t *testing.T) {
	h := newHarness(t)
	h.settle(20)
	id, err := h.e.Add("A", "10.0.0.1", 80)
	if err != nil {
		t.Fatal(err)
	}
	h.settle(20)
	h.api.addV1App("B", "10.0.0.9", 90, "taken-b")
	if err := h.st.Update(func(s *store.State) error {
		s.Targets[0].Name = "B"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h.e.Kick()
	h.settle(40)
	if h.target(id).ServerServiceID == "" || h.e.Problems()[id] != "name_taken" {
		t.Fatalf("target %+v problems %v", h.target(id), h.e.Problems())
	}
}
