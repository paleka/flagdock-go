package flagdock

import (
	"math"
	"sync"
)

// usageCounter counts flag checks until they are sent. It keeps no personal data: flag key, value key and a number.
type usageCounter struct {
	mu     sync.Mutex
	counts map[[2]string]*countEntry
}

type countEntry struct {
	Flag  string `json:"flag"`
	Value string `json:"value,omitempty"`
	Count int64  `json:"count"`
}

func newUsageCounter() *usageCounter { return &usageCounter{counts: map[[2]string]*countEntry{}} }

func (u *usageCounter) record(flag, valueKey string) {
	key := [2]string{flag, valueKey}
	u.mu.Lock()
	defer u.mu.Unlock()
	if e, ok := u.counts[key]; ok {
		e.Count++
	} else if len(u.counts) < 5000 { // A cap, so endless made-up flag names cannot eat memory.
		u.counts[key] = &countEntry{Flag: flag, Value: valueKey, Count: 1}
	}
}

func (u *usageCounter) drain() []countEntry {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]countEntry, 0, len(u.counts))
	for _, e := range u.counts {
		out = append(out, *e)
	}
	u.counts = map[[2]string]*countEntry{}
	return out
}

func (u *usageCounter) restore(counts []countEntry) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, c := range counts {
		key := [2]string{c.Flag, c.Value}
		if e, ok := u.counts[key]; ok {
			e.Count += c.Count
		} else if len(u.counts) < 5000 {
			copied := c
			u.counts[key] = &copied
		}
	}
}

type exposure struct {
	Flag  string `json:"flag"`
	Value string `json:"value"`
	User  string `json:"user"`
}

type goalEvent struct {
	Event  string   `json:"event"`
	User   string   `json:"user"`
	Amount *float64 `json:"amount,omitempty"`
}

// activityLog records who got which value and what they did afterwards, between two reports.
type activityLog struct {
	mu        sync.Mutex
	seen      map[exposure]struct{}
	exposures []exposure
	events    []goalEvent
}

func newActivityLog() *activityLog { return &activityLog{seen: map[exposure]struct{}{}} }

func (a *activityLog) expose(flag, value, user string) {
	e := exposure{flag, value, user}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.seen[e]; ok {
		return
	}
	// A cap on memory. Starting over only means some people are reported twice, which the server ignores.
	if len(a.seen) >= 100_000 {
		a.seen = map[exposure]struct{}{}
	}
	a.seen[e] = struct{}{}
	if len(a.exposures) < 10_000 {
		a.exposures = append(a.exposures, e)
	}
}

func (a *activityLog) track(event, user string, amount float64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.events) >= 10_000 {
		return
	}
	e := goalEvent{Event: event, User: user}
	if amount != 0 && !math.IsNaN(amount) && !math.IsInf(amount, 0) {
		e.Amount = &amount
	}
	a.events = append(a.events, e)
}

func (a *activityLog) drain() ([]exposure, []goalEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ex, ev := a.exposures, a.events
	a.exposures, a.events = nil, nil
	return ex, ev
}

func (a *activityLog) restore(ex []exposure, ev []goalEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.exposures = append(ex, a.exposures...)
	if len(a.exposures) > 10_000 {
		a.exposures = a.exposures[:10_000]
	}
	a.events = append(ev, a.events...)
	if len(a.events) > 10_000 {
		a.events = a.events[:10_000]
	}
}
