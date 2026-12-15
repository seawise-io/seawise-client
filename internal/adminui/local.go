package adminui

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/seawise/client/internal/accesslog"
)

// AccessLog is the reader behind the access log page.
type AccessLog interface {
	PageFiltered(cursor string, limit int, filter func(accesslog.Entry) accesslog.Verdict) (accesslog.Page, error)
}

type accessRow struct {
	accesslog.Entry
	Name string `json:"name"`
}

func (s *Server) handleAccessLog(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AccessLog == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "access log unavailable"})
		return
	}
	q := r.URL.Query()
	limit := 0
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid limit"})
			return
		}
		limit = n
	}
	names := map[string]string{}
	for _, t := range s.cfg.Store.State().Targets {
		names[t.LocalID] = t.Name
	}
	filter, ok := s.accessFilter(q.Get("app"), q.Get("result"), q.Get("period"), q.Get("q"), names)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid filter"})
		return
	}
	page, err := s.cfg.AccessLog.PageFiltered(q.Get("cursor"), limit, filter)
	if errors.Is(err, accesslog.ErrCursor) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid cursor"})
		return
	}
	if err != nil {
		s.log.Error("access log", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not read the access log"})
		return
	}
	rows := make([]accessRow, 0, len(page.Entries))
	for _, e := range page.Entries {
		name, ok := names[e.App]
		if !ok {
			name = "Deleted app"
		}
		rows = append(rows, accessRow{Entry: e, Name: name})
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": rows, "next": page.Next})
}

var accessResults = map[string]bool{
	accesslog.ResultOK: true, accesslog.ResultRefused: true, accesslog.ResultUnreachable: true,
	accesslog.ResultBusy: true, accesslog.ResultDenied: true, accesslog.ResultMalformed: true,
}

var accessPeriods = map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}

const maxAccessQuery = 100

// accessFilter builds the access log page filter: one app, one result, a
// recent period and a case-insensitive search over the app's name, its
// address and the visitor's address. Empty values match everything.
func (s *Server) accessFilter(app, result, period, query string, names map[string]string) (func(accesslog.Entry) accesslog.Verdict, bool) {
	query = strings.TrimSpace(query)
	if len(app) > 64 || (result != "" && !accessResults[result]) || utf8.RuneCountInString(query) > maxAccessQuery {
		return nil, false
	}
	var since time.Time
	if period != "" {
		d, ok := accessPeriods[period]
		if !ok {
			return nil, false
		}
		since = s.cfg.Now().Add(-d)
	}
	query = strings.ToLower(query)
	if app == "" && result == "" && since.IsZero() && query == "" {
		return nil, true
	}
	return func(e accesslog.Entry) accesslog.Verdict {
		// Entries are written when a visit ends, so the end time orders the log.
		if !since.IsZero() && e.Time.Add(time.Duration(e.DurationMS)*time.Millisecond).Before(since) {
			return accesslog.Stop
		}
		if (app != "" && e.App != app) || (result != "" && e.Result != result) {
			return accesslog.Skip
		}
		if query != "" && !strings.Contains(strings.ToLower(names[e.App]+"\n"+e.Target+"\n"+e.Peer), query) {
			return accesslog.Skip
		}
		return accesslog.Take
	}, true
}

func (s *Server) handleKillSwitch(w http.ResponseWriter, r *http.Request) {
	if s.cfg.KillSwitch == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "kill switch unavailable"})
		return
	}
	var body struct {
		On *bool `json:"on"`
	}
	if err := decodeBody(r, &body); err != nil || body.On == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	if err := s.cfg.KillSwitch(r.Context(), *body.On); err != nil {
		s.log.Error("kill switch", "on", *body.On, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "could not change the kill switch"})
		return
	}
	s.log.Info("kill switch changed", "on", *body.On)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "on": *body.On})
}

// KillSwitchFunc changes the kill switch.
type KillSwitchFunc func(ctx context.Context, on bool) error
