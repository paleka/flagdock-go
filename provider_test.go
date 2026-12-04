package flagdock

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
)

const testKey = "hbf_srv_test_key_1234"

func demoRuleset(version int64) map[string]any {
	boolean := map[string]any{"on": true, "off": false}
	return map[string]any{
		"version":   version,
		"audiences": map[string]any{"staff": map[string]any{"key": "staff", "conditions": []any{map[string]any{"attribute": "email", "op": "ends_with", "values": []any{"@example.com"}}}}},
		"flags": map[string]any{
			"checkout-v2": map[string]any{"key": "checkout-v2", "kind": "boolean", "enabled": true, "values": boolean, "offValue": "off", "defaultValue": "off", "matchValue": "on",
				"rules": []any{map[string]any{"id": "vip", "type": "users", "users": []any{"u_vip"}}, map[string]any{"id": "staff", "type": "audience", "audiences": []any{"staff"}}}},
			"headline": map[string]any{"key": "headline", "kind": "string", "enabled": true, "values": map[string]any{"a": "One sentence", "b": "Online today"}, "offValue": "a", "defaultValue": "b", "matchValue": "a", "rules": []any{}},
			"deposit": map[string]any{"key": "deposit", "kind": "number", "enabled": true, "values": map[string]any{"low": 20, "high": 30.5}, "offValue": "low", "defaultValue": "low", "matchValue": "high",
				"rules": []any{map[string]any{"id": "r", "type": "everyone", "conditions": []any{map[string]any{"attribute": "plan", "op": "is_one_of", "values": []any{"pro"}}}}}},
			"images": map[string]any{"key": "images", "kind": "json", "enabled": true, "values": map[string]any{"off": map[string]any{"format": "webp"}, "on": map[string]any{"format": "avif"}}, "offValue": "off", "defaultValue": "on", "matchValue": "on", "rules": []any{}},
		},
	}
}

// fakeEdge stands in for the Flagdock edge: rules with ETags, a live stream and usage reports.
type fakeEdge struct {
	*httptest.Server
	mu           sync.Mutex
	ruleset      map[string]any
	changed      chan struct{}
	usage        []map[string]any
	rulesetCalls atomic.Int32
	redirectTo   string
	down         atomic.Bool
}

func newFakeEdge(t *testing.T) *fakeEdge {
	e := &fakeEdge{ruleset: demoRuleset(1), changed: make(chan struct{})}
	e.Server = httptest.NewServer(http.HandlerFunc(e.serve))
	t.Cleanup(e.Close)
	return e
}

func (e *fakeEdge) publish(rs map[string]any) {
	e.mu.Lock()
	e.ruleset = rs
	close(e.changed)
	e.changed = make(chan struct{})
	e.mu.Unlock()
}

func (e *fakeEdge) serve(w http.ResponseWriter, r *http.Request) {
	if e.down.Load() {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	if e.redirectTo != "" {
		http.Redirect(w, r, e.redirectTo+r.URL.Path, http.StatusFound)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+testKey {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	switch {
	case r.URL.Path == "/api/v1/sdk/ruleset":
		e.rulesetCalls.Add(1)
		e.mu.Lock()
		body, _ := json.Marshal(e.ruleset)
		etag := fmt.Sprintf(`"%d"`, e.ruleset["version"])
		e.mu.Unlock()
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	case r.URL.Path == "/api/v1/sdk/stream":
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		var sent int64 = -1
		for {
			e.mu.Lock()
			v, changed := e.ruleset["version"].(int64), e.changed
			e.mu.Unlock()
			if v != sent {
				fmt.Fprintf(w, "event: ruleset-changed\ndata: {\"version\":%d}\n\n", v)
				flusher.Flush()
				sent = v
			}
			select {
			case <-r.Context().Done():
				return
			case <-changed:
			case <-time.After(200 * time.Millisecond):
				fmt.Fprint(w, ": keep-alive\n\n")
				flusher.Flush()
			}
		}
	case r.URL.Path == "/api/v1/sdk/usage" && r.Method == http.MethodPost:
		var report map[string]any
		_ = json.NewDecoder(r.Body).Decode(&report)
		e.mu.Lock()
		e.usage = append(e.usage, report)
		e.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	default:
		http.NotFound(w, r)
	}
}

func deadURL(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return "http://" + addr
}

func waitUntil(t *testing.T, what string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func newTestProvider(t *testing.T, opts Options) *Provider {
	t.Helper()
	if opts.Key == "" {
		opts.Key = testKey
	}
	if opts.FallbackURLs == nil {
		opts.FallbackURLs = []string{}
	}
	if opts.UsageInterval == 0 {
		opts.UsageInterval = -1
	}
	p, err := NewProvider(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Shutdown)
	return p
}

func person(id string, attrs map[string]any) openfeature.FlattenedContext {
	ctx := openfeature.FlattenedContext{openfeature.TargetingKey: id}
	for k, v := range attrs {
		ctx[k] = v
	}
	return ctx
}

func TestThroughOpenFeature(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL, AppName: "shop-api"})
	if err := openfeature.SetNamedProviderAndWait("flagdock-test", p); err != nil {
		t.Fatal(err)
	}
	client := openfeature.NewClient("flagdock-test")
	ctx := context.Background()
	vip := openfeature.NewEvaluationContext("u_vip", nil)
	if v, _ := client.BooleanValue(ctx, "checkout-v2", false, vip); !v {
		t.Error("u_vip should get the new checkout")
	}
	if v, _ := client.BooleanValue(ctx, "checkout-v2", false, openfeature.NewEvaluationContext("x", map[string]any{"email": "ana@example.com"})); !v {
		t.Error("staff should get the new checkout")
	}
	if v, _ := client.StringValue(ctx, "headline", "fallback", openfeature.EvaluationContext{}); v != "Online today" {
		t.Errorf("headline = %q", v)
	}
	if v, _ := client.IntValue(ctx, "deposit", 0, openfeature.EvaluationContext{}); v != 20 {
		t.Errorf("deposit = %d", v)
	}
	if v, _ := client.FloatValue(ctx, "deposit", 0, openfeature.NewEvaluationContext("", map[string]any{"plan": "pro"})); v != 30.5 {
		t.Errorf("deposit for pro = %v", v)
	}
	if v, _ := client.ObjectValue(ctx, "images", nil, openfeature.EvaluationContext{}); fmt.Sprint(v) != "map[format:avif]" {
		t.Errorf("images = %v", v)
	}
	d, _ := client.BooleanValueDetails(ctx, "checkout-v2", false, vip)
	if d.Variant != "on" || d.Reason != openfeature.TargetingMatchReason || d.FlagMetadata["ruleId"] != "vip" {
		t.Errorf("details = %+v", d)
	}
	if v, err := client.BooleanValue(ctx, "nope", true, vip); !v || err == nil {
		t.Error("an unknown flag should give the default and an error")
	}
	if v, err := client.BooleanValue(ctx, "headline", true, vip); !v || err == nil {
		t.Error("the wrong kind should give the default and an error")
	}
}

func TestIntOfAFraction(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL})
	if err := p.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	r := p.IntEvaluation(context.Background(), "deposit", 7, person("", map[string]any{"plan": "pro"}))
	if r.Value != 7 || r.ResolutionError.Error() == "" {
		t.Errorf("30.5 as an int should be a type mismatch, got %+v", r)
	}
}

func TestFollowsTheLiveStream(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL, PollInterval: time.Minute})
	if err := p.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the stream", p.streamUp.Load)
	next := demoRuleset(2)
	next["flags"].(map[string]any)["headline"].(map[string]any)["defaultValue"] = "a"
	edge.publish(next)
	waitUntil(t, "version 2", func() bool { v, _ := p.RulesetVersion(); return v == 2 })
	if r := p.StringEvaluation(context.Background(), "headline", "x", nil); r.Value != "One sentence" {
		t.Errorf("headline = %q", r.Value)
	}
	select {
	case e := <-p.EventChannel():
		if e.EventType != openfeature.ProviderConfigChange || fmt.Sprint(e.FlagChanges) != "[headline]" {
			t.Errorf("event = %+v", e)
		}
	case <-time.After(time.Second):
		t.Error("no configuration-changed event")
	}
}

func TestPollsWithTheETag(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL, DisableStream: true, PollInterval: 50 * time.Millisecond})
	if err := p.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	edge.publish(demoRuleset(3))
	waitUntil(t, "version 3", func() bool { v, _ := p.RulesetVersion(); return v == 3 })
	calls := edge.rulesetCalls.Load()
	waitUntil(t, "more polls", func() bool { return edge.rulesetCalls.Load() >= calls+2 })
	if v, _ := p.RulesetVersion(); v != 3 || p.LastSyncedAt().IsZero() {
		t.Error("polling with 304 answers should keep version 3")
	}
}

func TestRestartsFromTheSnapshot(t *testing.T) {
	edge := newFakeEdge(t)
	file := filepath.Join(t.TempDir(), "flagdock.json")
	online := newTestProvider(t, Options{URL: edge.URL, SnapshotFile: file})
	if err := online.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	online.Shutdown()
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot: %v %v", info, err)
	}
	offline := newTestProvider(t, Options{URL: deadURL(t), SnapshotFile: file, StartTimeout: time.Second})
	if err := offline.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	if offline.RulesSource() != "snapshot" {
		t.Errorf("source = %q", offline.RulesSource())
	}
	if r := offline.BooleanEvaluation(context.Background(), "checkout-v2", false, person("u_vip", nil)); !r.Value {
		t.Error("the snapshot rules should apply")
	}
}

func TestBootstrapFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rules.json")
	data, _ := json.Marshal(demoRuleset(9))
	_ = os.WriteFile(file, data, 0o600)
	p := newTestProvider(t, Options{URL: deadURL(t), BootstrapFile: file, StartTimeout: time.Second})
	if err := p.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	if v, _ := p.RulesetVersion(); v != 9 || p.RulesSource() != "bootstrap" {
		t.Errorf("version %d from %q", v, p.RulesSource())
	}
	broken := newTestProvider(t, Options{URL: deadURL(t), BootstrapFile: file + ".missing", StartTimeout: time.Second})
	if err := broken.Init(openfeature.EvaluationContext{}); err == nil || !strings.Contains(err.Error(), "bootstrap") {
		t.Errorf("a missing bootstrap file should fail loudly, got %v", err)
	}
}

func TestNoRulesThenRecovers(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL, DisableStream: true, PollInterval: 50 * time.Millisecond, Key: "hbf_srv_not_yet"})
	if err := p.Init(openfeature.EvaluationContext{}); err == nil {
		t.Fatal("Init should fail with no rules")
	}
	r := p.BooleanEvaluation(context.Background(), "checkout-v2", true, nil)
	if !r.Value || r.ResolutionError.Error() == "" || !strings.Contains(r.ResolutionError.Error(), "PROVIDER_NOT_READY") {
		t.Errorf("before any rules: %+v", r)
	}
	p.key.Store(testKey) // The key starts working, as when it reaches the edge a moment later.
	waitUntil(t, "rules", func() bool { _, ok := p.RulesetVersion(); return ok })
}

func TestFallbackURL(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: deadURL(t), FallbackURLs: []string{edge.URL}, StartTimeout: 2 * time.Second})
	if err := p.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
}

func TestStaleThenReady(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL, DisableStream: true, PollInterval: 50 * time.Millisecond, StaleAfter: 200 * time.Millisecond})
	if err := p.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	edge.down.Store(true)
	waitUntil(t, "stale", p.stale.Load)
	if r := p.BooleanEvaluation(context.Background(), "checkout-v2", false, person("u_vip", nil)); r.Reason != "STALE" || !r.Value {
		t.Errorf("while stale: %+v", r)
	}
	edge.down.Store(false)
	waitUntil(t, "ready", func() bool { return !p.stale.Load() })
	var kinds []openfeature.EventType
	for len(p.events) > 0 {
		kinds = append(kinds, (<-p.events).EventType)
	}
	if fmt.Sprint(kinds) != fmt.Sprint([]openfeature.EventType{openfeature.ProviderStale, openfeature.ProviderReady}) {
		t.Errorf("events = %v", kinds)
	}
}

func TestUsageExposuresAndGoals(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL, UsageInterval: time.Hour, AppName: "shop-api"})
	if err := p.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		p.BooleanEvaluation(context.Background(), "checkout-v2", false, person("u_vip", nil))
	}
	p.BooleanEvaluation(context.Background(), "nope", false, nil)
	p.Track(context.Background(), "order-completed", openfeature.NewEvaluationContext("u_vip", nil), openfeature.NewTrackingEventDetails(42.5))
	p.Track(context.Background(), "dropped", openfeature.EvaluationContext{}, openfeature.NewTrackingEventDetails(1))
	p.FlushUsage(context.Background())
	edge.mu.Lock()
	report := edge.usage[len(edge.usage)-1]
	edge.mu.Unlock()
	got, _ := json.Marshal(report)
	for _, want := range []string{
		`"sdk":"go"`, `"sdkVersion":"` + Version + `"`, `"name":"shop-api"`, `"rulesetVersion":1`,
		`{"count":3,"flag":"checkout-v2","value":"on"}`, `{"count":1,"flag":"nope"}`,
		`"exposures":[{"flag":"checkout-v2","user":"u_vip","value":"on"}]`,
		`"events":[{"amount":42.5,"event":"order-completed","user":"u_vip"}]`,
	} {
		if !strings.Contains(string(got), want) {
			t.Errorf("report %s\nlacks %s", got, want)
		}
	}
}

func TestKeepsUsageWhenSendingFails(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL, UsageInterval: time.Hour})
	if err := p.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	p.BooleanEvaluation(context.Background(), "checkout-v2", false, nil)
	edge.down.Store(true)
	p.FlushUsage(context.Background())
	edge.down.Store(false)
	p.FlushUsage(context.Background())
	edge.mu.Lock()
	got, _ := json.Marshal(edge.usage[len(edge.usage)-1])
	edge.mu.Unlock()
	if !strings.Contains(string(got), `{"count":1,"flag":"checkout-v2","value":"off"}`) {
		t.Errorf("the count was lost: %s", got)
	}
}

func TestAnswersFor(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL})
	if p.AnswersFor(openfeature.EvaluationContext{}) != nil {
		t.Error("no answers before the rules arrive")
	}
	if err := p.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(p.AnswersFor(openfeature.NewEvaluationContext("u_vip", map[string]any{"plan": "pro"})))
	got := string(data)
	for _, want := range []string{`"context":{"plan":"pro","targetingKey":"u_vip"}`, `{"key":"checkout-v2","reason":"TARGETING_MATCH","value":true,"variant":"on"}`, `"metadata":{"rulesetVersion":1}`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s\nlacks %s", got, want)
		}
	}
	if strings.Contains(got, `"rules"`) {
		t.Error("answers must not contain rules")
	}
}

func TestRefusesAWrongKey(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL, Key: "hbf_srv_wrong", DisableStream: true})
	if err := p.Init(openfeature.EvaluationContext{}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("want a 401 error, got %v", err)
	}
}

func TestNeverFollowsARedirect(t *testing.T) {
	edge := newFakeEdge(t)
	elsewhere := newFakeEdge(t)
	edge.redirectTo = elsewhere.URL
	p := newTestProvider(t, Options{URL: edge.URL, DisableStream: true, StartTimeout: time.Second})
	if err := p.Init(openfeature.EvaluationContext{}); err == nil {
		t.Error("a redirect should not be followed")
	}
	if elsewhere.rulesetCalls.Load() != 0 {
		t.Error("the key went to another host")
	}
}

func TestOnlyHTTPURLs(t *testing.T) {
	if _, err := NewProvider(Options{Key: testKey, URL: "file:///etc/passwd"}); err == nil {
		t.Error("a file URL should be refused")
	}
	if _, err := NewProvider(Options{}); err == nil {
		t.Error("a missing key should be refused")
	}
}

func TestRotateKeyKeepsTheRules(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL, DisableStream: true})
	if err := p.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	if err := p.RotateKey("hbf_srv_new"); err == nil {
		t.Error("the fake edge refuses the new key")
	}
	if v, _ := p.RulesetVersion(); v != 1 {
		t.Error("the rules should stay in memory")
	}
}

func TestShutdownIsQuickAndSafeTwice(t *testing.T) {
	edge := newFakeEdge(t)
	p := newTestProvider(t, Options{URL: edge.URL})
	if err := p.Init(openfeature.EvaluationContext{}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the stream", p.streamUp.Load)
	start := time.Now()
	p.Shutdown()
	p.Shutdown()
	if time.Since(start) > 2*time.Second {
		t.Errorf("Shutdown took %v", time.Since(start))
	}
}

func BenchmarkBooleanEvaluation(b *testing.B) {
	data, _ := json.Marshal(demoRuleset(1))
	rs, _ := ParseRuleset(data)
	p := &Provider{opts: Options{UsageInterval: -1}}
	p.ruleset.Store(rs)
	ctx := person("someone", map[string]any{"email": "max@other.org"})
	for i := 0; i < b.N; i++ {
		p.BooleanEvaluation(context.Background(), "checkout-v2", false, ctx)
	}
}
