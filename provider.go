// Package flagdock is the Flagdock feature flag SDK for Go: an OpenFeature provider that downloads the rules once
// and answers every flag check from memory.
//
//	provider, err := flagdock.NewProvider(flagdock.Options{Key: os.Getenv("FLAGDOCK_KEY"), AppName: "checkout-api"})
//	if err != nil { ... }
//	if err := openfeature.SetProviderAndWait(provider); err != nil { ... }
//	defer openfeature.Shutdown()
//	client := openfeature.NewDefaultClient()
//	on, _ := client.BooleanValue(ctx, "new-checkout", false, openfeature.NewEvaluationContext(user.ID, map[string]any{"plan": user.Plan}))
package flagdock

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
)

// Version is this SDK's version, reported to the console under "Connected apps".
const Version = "0.4.0"

const (
	defaultURL         = "https://edge.flagdock.com"
	defaultFallbackURL = "https://app.flagdock.com"
)

var errNotRuleset = errors.New("the rules are not in a form this SDK understands")

// Options configure a Provider. Only Key is required.
type Options struct {
	// Key is a server SDK key (hbf_srv_…) for one environment.
	Key string
	// URL is where to get the rules. Defaults to the Flagdock edge, https://edge.flagdock.com.
	URL string
	// FallbackURLs are tried in order when URL cannot be reached or answers with a server error. When URL is
	// empty this defaults to the Flagdock control plane, https://app.flagdock.com. Set it to an empty, non-nil
	// slice for none.
	FallbackURLs []string
	// SnapshotFile keeps the last rules downloaded (mode 600), so a restart during an outage still has the newest
	// rules this machine saw. It holds targeting rules: keep it out of public folders.
	SnapshotFile string
	// BootstrapFile is a ruleset JSON file to start from when nothing else is available.
	BootstrapFile string
	// AppName is shown under "Connected apps" in the console. Defaults to "go-app".
	AppName string
	// PollInterval is how often to ask for changes while the live stream is down. Default 15 seconds.
	PollInterval time.Duration
	// StaleAfter is how long without a successful sync before the provider reports itself stale. Default 5 minutes.
	StaleAfter time.Duration
	// StartTimeout is how long Init waits for the first download. Default 10 seconds.
	StartTimeout time.Duration
	// UsageInterval is how often usage counts are sent. Default 60 seconds; a negative value turns reporting off.
	UsageInterval time.Duration
	// DisableStream turns off the live stream; the provider then only polls.
	DisableStream bool
	// HTTPClient replaces the HTTP client, for example to add a proxy. Redirects are never followed.
	HTTPClient *http.Client
}

// Provider is the OpenFeature provider for Flagdock. It is safe for use by many goroutines at once.
type Provider struct {
	opts  Options
	bases []string
	http  *http.Client

	key        atomic.Value // string
	ruleset    atomic.Pointer[Ruleset]
	rulesFrom  atomic.Value // string
	etag       atomic.Value // string
	announced  atomic.Int64
	current    atomic.Int32
	lastSync   atomic.Int64 // unix milliseconds
	stale      atomic.Bool
	streamUp   atomic.Bool
	syncMu     sync.Mutex
	streamStop atomic.Pointer[context.CancelFunc]

	events     chan openfeature.Event
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	instanceID string
	usage      *usageCounter
	activity   *activityLog
	closeOnce  sync.Once
}

// NewProvider checks the options and makes a provider. It does not reach the network until Init.
func NewProvider(opts Options) (*Provider, error) {
	if opts.Key == "" {
		return nil, errors.New("flagdock: NewProvider needs a server SDK key")
	}
	fallbacks := opts.FallbackURLs
	if fallbacks == nil && opts.URL == "" {
		fallbacks = []string{defaultFallbackURL}
	}
	first := opts.URL
	if first == "" {
		first = defaultURL
	}
	var bases []string
	for _, u := range append([]string{first}, fallbacks...) {
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return nil, fmt.Errorf("flagdock: URLs must start with https:// (got %q)", u)
		}
		bases = append(bases, strings.TrimRight(u, "/"))
	}
	if opts.AppName == "" {
		opts.AppName = "go-app"
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = 15 * time.Second
	}
	if opts.StaleAfter <= 0 {
		opts.StaleAfter = 5 * time.Minute
	}
	if opts.StartTimeout <= 0 {
		opts.StartTimeout = 10 * time.Second
	}
	if opts.UsageInterval == 0 {
		opts.UsageInterval = time.Minute
	}
	client := http.Client{}
	if opts.HTTPClient != nil {
		client = *opts.HTTPClient
	}
	// A redirect could carry the SDK key to another host, so none are followed.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Timeout = 0 // Each request has its own deadline; the stream has none.

	id := make([]byte, 16)
	_, _ = rand.Read(id)
	ctx, cancel := context.WithCancel(context.Background())
	p := &Provider{
		opts: opts, bases: bases, http: &client,
		events: make(chan openfeature.Event, 64), ctx: ctx, cancel: cancel,
		instanceID: hex.EncodeToString(id), usage: newUsageCounter(), activity: newActivityLog(),
	}
	p.key.Store(opts.Key)
	p.rulesFrom.Store("")
	p.etag.Store("")
	return p, nil
}

// Metadata names the provider for OpenFeature.
func (p *Provider) Metadata() openfeature.Metadata { return openfeature.Metadata{Name: "flagdock"} }

// Hooks returns no hooks.
func (p *Provider) Hooks() []openfeature.Hook { return nil }

// EventChannel delivers ready, stale and configuration-changed events to OpenFeature.
func (p *Provider) EventChannel() <-chan openfeature.Event { return p.events }

// RulesSource says where the rules in memory came from: "server", "snapshot", "bootstrap", or "" before the first load.
func (p *Provider) RulesSource() string { return p.rulesFrom.Load().(string) }

// RulesetVersion is the version of the rules in memory; ok is false before the first load.
func (p *Provider) RulesetVersion() (version int64, ok bool) {
	if rs := p.ruleset.Load(); rs != nil {
		return rs.Version, true
	}
	return 0, false
}

// LastSyncedAt is when the provider last heard from the server; zero if it never has.
func (p *Provider) LastSyncedAt() time.Time {
	if ms := p.lastSync.Load(); ms > 0 {
		return time.UnixMilli(ms)
	}
	return time.Time{}
}

func (p *Provider) emit(kind openfeature.EventType, details openfeature.ProviderEventDetails) {
	select {
	case p.events <- openfeature.Event{ProviderName: "flagdock", EventType: kind, ProviderEventDetails: details}:
	default: // Nobody is listening; a flag check must never wait for that.
	}
}

// --- Starting and stopping ---------------------------------------------------------------------------------------

// Init downloads the rules, or falls back to the snapshot and bootstrap files, and starts keeping them current.
// It returns an error only when no rules could be loaded at all; even then it keeps trying in the background.
func (p *Provider) Init(openfeature.EvaluationContext) error {
	ctx, cancel := context.WithTimeout(p.ctx, p.opts.StartTimeout)
	firstErr := p.download(ctx)
	cancel()
	if firstErr != nil {
		// Newest first: what this machine last downloaded, then what shipped with the app.
		for _, f := range []struct{ source, path string }{{"snapshot", p.opts.SnapshotFile}, {"bootstrap", p.opts.BootstrapFile}} {
			if f.path == "" || p.ruleset.Load() != nil {
				continue
			}
			data, err := os.ReadFile(f.path)
			var rs *Ruleset
			if err == nil {
				rs, err = ParseRuleset(data)
			}
			if err == nil {
				p.ruleset.Store(rs)
				p.rulesFrom.Store(f.source)
			} else if f.source == "bootstrap" {
				return fmt.Errorf("flagdock: could not read the bootstrap file %s: %w", f.path, err)
			}
		}
	}
	p.wg.Add(1)
	go p.runTicker()
	if !p.opts.DisableStream {
		p.wg.Add(1)
		go p.runStream()
	}
	if p.ruleset.Load() == nil {
		return fmt.Errorf("flagdock: could not load the rules: %w", firstErr)
	}
	return nil
}

// Shutdown stops the background work and sends the last usage counts.
func (p *Provider) Shutdown() {
	p.closeOnce.Do(func() {
		p.cancel()
		p.wg.Wait()
		if p.opts.UsageInterval > 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			p.FlushUsage(ctx)
			cancel()
		}
	})
}

// RotateKey switches to another SDK key without a restart: create the new key in the console, call this, then
// revoke the old one. The rules in memory stay in use the whole time.
func (p *Provider) RotateKey(key string) error {
	if key == "" {
		return errors.New("flagdock: RotateKey needs the new SDK key")
	}
	p.key.Store(key)
	p.etag.Store("")
	if stop := p.streamStop.Load(); stop != nil {
		(*stop)() // The stream reconnects with the new key.
	}
	return p.sync()
}

// --- Talking to the server ---------------------------------------------------------------------------------------

type response struct {
	status int
	header http.Header
	body   []byte
}

func (p *Provider) newRequest(ctx context.Context, method, base, path string, body []byte, header map[string]string) (*http.Request, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.key.Load().(string))
	req.Header.Set("User-Agent", "flagdock-go/"+Version)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	return req, nil
}

// request calls the place that answered last, then the others. A network error or a 5xx moves on to the next.
func (p *Provider) request(ctx context.Context, method, path string, body []byte, header map[string]string) (*response, error) {
	var lastErr error
	n := len(p.bases)
	for i := 0; i < n; i++ {
		index := (int(p.current.Load()) + i) % n
		req, err := p.newRequest(ctx, method, p.bases[index], path, body, header)
		if err != nil {
			return nil, err
		}
		res, err := p.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, err
			}
			lastErr = err
			continue
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
		res.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if res.StatusCode >= 500 && i < n-1 {
			lastErr = fmt.Errorf("%s answered %d", p.bases[index], res.StatusCode)
			continue
		}
		p.current.Store(int32(index))
		return &response{res.StatusCode, res.Header, data}, nil
	}
	return nil, lastErr
}

func (p *Provider) download(ctx context.Context) error {
	path := "/api/v1/sdk/ruleset"
	current := p.ruleset.Load()
	if a := p.announced.Load(); a > 0 && (current == nil || current.Version != a) {
		path += "?version=" + strconv.FormatInt(a, 10)
	}
	header := map[string]string{}
	if etag := p.etag.Load().(string); etag != "" {
		header["If-None-Match"] = etag
	}
	res, err := p.request(ctx, http.MethodGet, path, nil, header)
	if err != nil {
		return err
	}
	if res.status == http.StatusNotModified {
		p.synced()
		return nil
	}
	if res.status != http.StatusOK {
		return fmt.Errorf("the server answered %d to the rules download", res.status)
	}
	next, err := ParseRuleset(res.body)
	if err != nil {
		return err
	}
	previous := p.ruleset.Load()
	p.ruleset.Store(next)
	p.rulesFrom.Store("server")
	p.etag.Store(res.header.Get("Etag"))
	p.saveSnapshot(res.body)
	p.synced()
	if previous != nil && previous.Version != next.Version {
		p.emit(openfeature.ProviderConfigChange, openfeature.ProviderEventDetails{Message: "Flagdock rules changed", FlagChanges: changedFlags(previous, next)})
	}
	return nil
}

// changedFlags names the flags whose rules differ. A changed audience can alter any flag, so then it names none.
func changedFlags(a, b *Ruleset) []string {
	same := func(x, y any) bool {
		bx, _ := json.Marshal(x)
		by, _ := json.Marshal(y)
		return bytes.Equal(bx, by)
	}
	if !same(a.Audiences, b.Audiences) {
		return nil
	}
	keys := map[string]bool{}
	for k := range a.Flags {
		keys[k] = true
	}
	for k := range b.Flags {
		keys[k] = true
	}
	var changed []string
	for _, k := range sortedKeys(keys) {
		if !same(a.Flags[k], b.Flags[k]) {
			changed = append(changed, k)
		}
	}
	return changed
}

// saveSnapshot writes to a temporary file first, so a crash never leaves half a snapshot. Failing is not fatal.
func (p *Provider) saveSnapshot(body []byte) {
	file := p.opts.SnapshotFile
	if file == "" {
		return
	}
	tmp := fmt.Sprintf("%s.%d.tmp", file, os.Getpid())
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
	}
}

func (p *Provider) synced() {
	p.lastSync.Store(time.Now().UnixMilli())
	if p.stale.CompareAndSwap(true, false) {
		p.emit(openfeature.ProviderReady, openfeature.ProviderEventDetails{Message: "Flagdock is back in sync"})
	}
}

func (p *Provider) checkStale() {
	if time.Since(time.UnixMilli(p.lastSync.Load())) < p.opts.StaleAfter {
		return
	}
	if p.stale.CompareAndSwap(false, true) {
		p.emit(openfeature.ProviderStale, openfeature.ProviderEventDetails{Message: "Flagdock has not reached its server for a while; serving the last known rules"})
	}
}

// sync runs one download at a time.
func (p *Provider) sync() error {
	p.syncMu.Lock()
	defer p.syncMu.Unlock()
	ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	defer cancel()
	return p.download(ctx)
}

// runTicker polls while the stream is down, watches for staleness and sends usage.
func (p *Provider) runTicker() {
	defer p.wg.Done()
	tick := time.NewTicker(min(time.Second, p.opts.PollInterval))
	defer tick.Stop()
	nextPoll := time.Now().Add(p.opts.PollInterval)
	nextUsage := time.Now().Add(p.opts.UsageInterval)
	for {
		select {
		case <-p.ctx.Done():
			return
		case now := <-tick.C:
			if (!p.streamUp.Load() || p.ruleset.Load() == nil) && !now.Before(nextPoll) {
				_ = p.sync()
				nextPoll = time.Now().Add(p.opts.PollInterval)
			}
			p.checkStale()
			if p.opts.UsageInterval > 0 && !now.Before(nextUsage) {
				ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
				p.FlushUsage(ctx)
				cancel()
				nextUsage = time.Now().Add(p.opts.UsageInterval)
			}
		}
	}
}

func (p *Provider) runStream() {
	defer p.wg.Done()
	wait := 500 * time.Millisecond
	for p.ctx.Err() == nil {
		err := p.streamOnce()
		if err != nil && !p.streamUp.Load() && len(p.bases) > 1 {
			p.current.Store((p.current.Load() + 1) % int32(len(p.bases)))
		}
		connected := p.streamUp.Swap(false)
		if connected {
			wait = 500 * time.Millisecond
		}
		select {
		case <-p.ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(wait*2, 30*time.Second)
	}
}

func (p *Provider) streamOnce() error {
	ctx, cancel := context.WithCancel(p.ctx)
	defer cancel()
	p.streamStop.Store(&cancel)
	req, err := p.newRequest(ctx, http.MethodGet, p.bases[p.current.Load()], "/api/v1/sdk/stream", nil, map[string]string{"Accept": "text/event-stream"})
	if err != nil {
		return err
	}
	res, err := p.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("stream answered %d", res.StatusCode)
	}
	p.streamUp.Store(true)
	// The server writes a keep-alive every 25 seconds, so a minute of silence means a dead line.
	alive := time.AfterFunc(time.Minute, cancel)
	defer alive.Stop()
	scanner := bufio.NewScanner(res.Body)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	var block []string
	for scanner.Scan() {
		alive.Reset(time.Minute)
		line := strings.TrimRight(scanner.Text(), "\r")
		if line != "" {
			block = append(block, line)
			continue
		}
		if len(block) > 0 {
			p.onStreamEvent(block)
			block = nil
		}
	}
	return scanner.Err()
}

func (p *Provider) onStreamEvent(lines []string) {
	event, data := "", ""
	for _, l := range lines {
		if strings.HasPrefix(l, "event:") {
			event = strings.TrimSpace(l[6:])
		} else if strings.HasPrefix(l, "data:") {
			data = strings.TrimSpace(l[5:])
		}
	}
	rs := p.ruleset.Load()
	if event != "ruleset-changed" {
		// A heartbeat still proves the server is reachable and nothing has changed.
		if rs != nil {
			p.synced()
		}
		return
	}
	var body struct {
		Version *int64 `json:"version"`
	}
	_ = json.Unmarshal([]byte(data), &body)
	if body.Version != nil && rs != nil && *body.Version == rs.Version {
		p.synced()
		return
	}
	if body.Version != nil && *body.Version > p.announced.Load() {
		p.announced.Store(*body.Version)
	}
	_ = p.sync()
}

// --- Usage and goals ------------------------------------------------------------------------------------------------

// FlushUsage sends the usage counted so far. It runs on a timer and at Shutdown; call it yourself before a short-lived
// process exits. It never fails: what could not be sent goes out with the next report.
func (p *Provider) FlushUsage(ctx context.Context) {
	counts := p.usage.drain()
	exposures, events := p.activity.drain()
	app := map[string]any{"name": p.opts.AppName, "instanceId": p.instanceID, "sdk": "go", "sdkVersion": Version}
	if v, ok := p.RulesetVersion(); ok {
		app["rulesetVersion"] = v
	}
	report := map[string]any{"app": app, "counts": counts}
	if len(exposures) > 0 {
		report["exposures"] = exposures
	}
	if len(events) > 0 {
		report["events"] = events
	}
	body, _ := json.Marshal(report)
	res, err := p.request(ctx, http.MethodPost, "/api/v1/sdk/usage", body, map[string]string{"Content-Type": "application/json"})
	if err != nil || res.status >= 300 {
		p.usage.restore(counts)
		p.activity.restore(exposures, events)
	}
}

// Track reports that a person did something, such as placing an order, for goals. OpenFeature calls it for
// client.Track(ctx, "order-completed", evalCtx, openfeature.NewTrackingEventDetails(order.Total)). Needs the
// person's ID (targeting key); without one the event is dropped.
func (p *Provider) Track(_ context.Context, name string, evalCtx openfeature.EvaluationContext, details openfeature.TrackingEventDetails) {
	user := evalCtx.TargetingKey()
	if p.opts.UsageInterval <= 0 || user == "" {
		return
	}
	p.activity.track(name, user, details.Value())
}

// --- Answering flag checks: memory only, no I/O -------------------------------------------------------------------

func (p *Provider) resolve(flag string, fallback any, flatCtx openfeature.FlattenedContext, kind string) (Resolution, *openfeature.ProviderResolutionDetail) {
	rs := p.ruleset.Load()
	if rs == nil {
		return Resolution{}, &openfeature.ProviderResolutionDetail{
			Reason: openfeature.ErrorReason, ResolutionError: openfeature.NewProviderNotReadyResolutionError("Flagdock has no rules yet"),
		}
	}
	ctx := map[string]any(flatCtx)
	r := Evaluate(rs, flag, ctx, fallback, kind)
	if p.opts.UsageInterval > 0 {
		p.usage.record(flag, r.ValueKey)
		// Who got which value, so goals can be compared. Only for people the app identifies.
		if user, ok := ctx[openfeature.TargetingKey].(string); ok && user != "" && r.ValueKey != "" && !r.Excluded {
			p.activity.expose(flag, r.ValueKey, user)
		}
	}
	if r.Reason == "ERROR" {
		var e openfeature.ResolutionError
		switch r.ErrorCode {
		case "FLAG_NOT_FOUND":
			e = openfeature.NewFlagNotFoundResolutionError(r.ErrorMessage)
		case "TYPE_MISMATCH":
			e = openfeature.NewTypeMismatchResolutionError(r.ErrorMessage)
		default:
			e = openfeature.NewGeneralResolutionError(r.ErrorMessage)
		}
		return r, &openfeature.ProviderResolutionDetail{Reason: openfeature.ErrorReason, ResolutionError: e}
	}
	return r, nil
}

func (p *Provider) detail(r Resolution) openfeature.ProviderResolutionDetail {
	reason := openfeature.Reason(r.Reason)
	if p.stale.Load() {
		reason = openfeature.Reason("STALE")
	}
	meta := openfeature.FlagMetadata{}
	if v, ok := p.RulesetVersion(); ok {
		meta["rulesetVersion"] = v
	}
	if r.RuleID != nil {
		meta["ruleId"] = *r.RuleID
	}
	return openfeature.ProviderResolutionDetail{Reason: reason, Variant: r.ValueKey, FlagMetadata: meta}
}

// BooleanEvaluation answers a boolean flag.
func (p *Provider) BooleanEvaluation(_ context.Context, flag string, defaultValue bool, flatCtx openfeature.FlattenedContext) openfeature.BoolResolutionDetail {
	r, failed := p.resolve(flag, defaultValue, flatCtx, "boolean")
	if failed != nil {
		return openfeature.BoolResolutionDetail{Value: defaultValue, ProviderResolutionDetail: *failed}
	}
	return openfeature.BoolResolutionDetail{Value: r.Value.(bool), ProviderResolutionDetail: p.detail(r)}
}

// StringEvaluation answers a string flag.
func (p *Provider) StringEvaluation(_ context.Context, flag string, defaultValue string, flatCtx openfeature.FlattenedContext) openfeature.StringResolutionDetail {
	r, failed := p.resolve(flag, defaultValue, flatCtx, "string")
	if failed != nil {
		return openfeature.StringResolutionDetail{Value: defaultValue, ProviderResolutionDetail: *failed}
	}
	return openfeature.StringResolutionDetail{Value: r.Value.(string), ProviderResolutionDetail: p.detail(r)}
}

// FloatEvaluation answers a number flag as a float64.
func (p *Provider) FloatEvaluation(_ context.Context, flag string, defaultValue float64, flatCtx openfeature.FlattenedContext) openfeature.FloatResolutionDetail {
	r, failed := p.resolve(flag, defaultValue, flatCtx, "number")
	if failed != nil {
		return openfeature.FloatResolutionDetail{Value: defaultValue, ProviderResolutionDetail: *failed}
	}
	n, _ := number(r.Value)
	return openfeature.FloatResolutionDetail{Value: n, ProviderResolutionDetail: p.detail(r)}
}

// IntEvaluation answers a number flag as an int64; a value that is not a whole number is a type mismatch.
func (p *Provider) IntEvaluation(_ context.Context, flag string, defaultValue int64, flatCtx openfeature.FlattenedContext) openfeature.IntResolutionDetail {
	r, failed := p.resolve(flag, defaultValue, flatCtx, "number")
	if failed != nil {
		return openfeature.IntResolutionDetail{Value: defaultValue, ProviderResolutionDetail: *failed}
	}
	n, _ := number(r.Value)
	if n != math.Trunc(n) || math.Abs(n) > 9007199254740991 {
		return openfeature.IntResolutionDetail{Value: defaultValue, ProviderResolutionDetail: openfeature.ProviderResolutionDetail{
			Reason:          openfeature.ErrorReason,
			ResolutionError: openfeature.NewTypeMismatchResolutionError(fmt.Sprintf("Flag %q is %v, not a whole number", flag, n)),
		}}
	}
	return openfeature.IntResolutionDetail{Value: int64(n), ProviderResolutionDetail: p.detail(r)}
}

// ObjectEvaluation answers a JSON flag. Objects come back as map[string]any and lists as []any.
func (p *Provider) ObjectEvaluation(_ context.Context, flag string, defaultValue any, flatCtx openfeature.FlattenedContext) openfeature.InterfaceResolutionDetail {
	r, failed := p.resolve(flag, defaultValue, flatCtx, "json")
	if failed != nil {
		return openfeature.InterfaceResolutionDetail{Value: defaultValue, ProviderResolutionDetail: *failed}
	}
	return openfeature.InterfaceResolutionDetail{Value: r.Value, ProviderResolutionDetail: p.detail(r)}
}

// --- Answers for a web page --------------------------------------------------------------------------------------

// Answer is one flag's answer for one person, as @flagdock/web and the edge's OFREP endpoint use it.
type Answer struct {
	Key          string `json:"key"`
	Value        any    `json:"value,omitempty"`
	Variant      string `json:"variant,omitempty"`
	Reason       string `json:"reason,omitempty"`
	ErrorCode    string `json:"errorCode,omitempty"`
	ErrorDetails string `json:"errorDetails,omitempty"`
}

// Answers are every flag's answers for one person, for bootstrap in @flagdock/web and @flagdock/react.
type Answers struct {
	Context  map[string]any `json:"context"`
	Flags    []Answer       `json:"flags"`
	Metadata struct {
		RulesetVersion int64 `json:"rulesetVersion"`
	} `json:"metadata"`
}

// MarshalJSON keeps a null or false value in the output, which omitempty would drop.
func (a Answer) MarshalJSON() ([]byte, error) {
	out := map[string]any{"key": a.Key}
	if a.ErrorCode != "" {
		out["errorCode"] = a.ErrorCode
		out["errorDetails"] = a.ErrorDetails
	} else {
		out["value"] = a.Value
		out["reason"] = a.Reason
		if a.Variant != "" {
			out["variant"] = a.Variant
		}
	}
	return json.Marshal(out)
}

// AnswersFor gives every flag's answer for one person: answers only, never rules. Put it in the page as JSON and
// pass it as bootstrap to @flagdock/web or @flagdock/react, so the browser shows the right values in its first
// render. It is not counted as usage. It returns nil before the first rules arrive.
func (p *Provider) AnswersFor(evalCtx openfeature.EvaluationContext) *Answers {
	rs := p.ruleset.Load()
	if rs == nil {
		return nil
	}
	ctx := evalCtx.Attributes()
	if key := evalCtx.TargetingKey(); key != "" {
		ctx[openfeature.TargetingKey] = key
	}
	out := &Answers{Context: ctx, Flags: make([]Answer, 0, len(rs.Flags))}
	out.Metadata.RulesetVersion = rs.Version
	for _, key := range sortedKeys(rs.Flags) {
		r := Evaluate(rs, key, ctx, nil, "")
		if r.Reason == "ERROR" {
			out.Flags = append(out.Flags, Answer{Key: key, ErrorCode: r.ErrorCode, ErrorDetails: r.ErrorMessage})
		} else {
			out.Flags = append(out.Flags, Answer{Key: key, Value: r.Value, Reason: r.Reason, Variant: r.ValueKey})
		}
	}
	return out
}
