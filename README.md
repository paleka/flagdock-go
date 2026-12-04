# Flagdock for Go

[Flagdock](https://flagdock.com) feature flags for Go services.

It is a provider for the [OpenFeature](https://openfeature.dev) Go SDK. It downloads your
environment's rules once, answers every flag check from memory with no network call (about
0.4 µs a check), follows changes over a live stream, and keeps serving the last rules it had if
Flagdock can't be reached. It gives exactly the same answers as the Node, Python and browser SDKs:
the same tests run in all of them.

The only dependency is the OpenFeature Go SDK. Go 1.26 or newer; build with the latest patch release of your Go,
since the HTTP and TLS code it uses comes from Go's standard library.

## Quickstart

1. Install:

   ```sh
   go get flagdock.com/go/flagdock github.com/open-feature/go-sdk
   ```

   The code is at [github.com/paleka/flagdock-go](https://github.com/paleka/flagdock-go) and the
   reference on [pkg.go.dev](https://pkg.go.dev/flagdock.com/go/flagdock).

2. Create a **server** SDK key in the Flagdock console (SDK keys page) and put it in your app's
   environment as `FLAGDOCK_KEY`.

3. Check a flag:

   ```go
   import (
       "context"
       "log"
       "os"

       "flagdock.com/go/flagdock"
       "github.com/open-feature/go-sdk/openfeature"
   )

   ctx := context.Background()
   provider, err := flagdock.NewProvider(flagdock.Options{Key: os.Getenv("FLAGDOCK_KEY"), AppName: "checkout-api"})
   if err != nil {
       log.Fatal(err)
   }
   if err := openfeature.SetProviderAndWait(provider); err != nil {
       log.Printf("flagdock: %v", err) // flags answer with your defaults until the rules arrive
   }
   defer openfeature.Shutdown()

   flags := openfeature.NewDefaultClient()
   person := openfeature.NewEvaluationContext(user.ID, map[string]any{"plan": user.Plan})
   if on, _ := flags.BooleanValue(ctx, "new-checkout", false, person); on {
       // the new code path
   }
   ```

Server keys can read your targeting rules, so keep them on the server.

## Options

| Option | Default | What it does |
| --- | --- | --- |
| `Key` | (required) | A server SDK key (`hbf_srv_…`) for one environment. |
| `AppName` | `go-app` | Name shown under "Connected apps" in the console. |
| `SnapshotFile` | | Keeps the last rules on disk (mode 600), so a restart during an outage still has flags. |
| `BootstrapFile` | | A ruleset JSON file to start from when nothing else is available. |
| `PollInterval` | 15s | How often to ask for changes while the live stream is down. |
| `StaleAfter` | 5m | How long without a sync before the provider reports itself stale. |
| `StartTimeout` | 10s | How long `Init` waits for the first download. |
| `UsageInterval` | 1m | How often usage counts are sent; negative turns reporting off. |
| `DisableStream` | `false` | Only poll, without the live stream. |
| `URL`, `FallbackURLs` | `https://edge.flagdock.com`, then `https://app.flagdock.com` | Where the rules come from. Leave them out unless you were given another address. |
| `HTTPClient` | | Your own `*http.Client`, for example with a proxy. Redirects are never followed. |

Number flags can be read with `IntValue` (whole numbers only) or `FloatValue`; JSON flags with
`ObjectValue` give `map[string]any` or `[]any`. While Flagdock can't be reached, answers carry the
reason `STALE` and the provider emits `PROVIDER_STALE`, then `PROVIDER_READY` when it is back.

Context attributes may be strings, any Go number type, booleans, `time.Time` and slices (any
element may match). Date conditions read ISO 8601 text (`2026-12-01`, `2026-12-01T10:00:00Z`; no
offset means UTC) and epoch milliseconds.

## More

- `provider.AnswersFor(evalCtx)` returns every flag's answer for one person (answers only, no
  rules). Render it into the page as JSON and pass it as `bootstrap` to `@flagdock/web` or
  `@flagdock/react`, so the browser shows the right values in its first render.
- `provider.RotateKey(newKey)` switches keys without a restart.
- `flags.Track(ctx, "order-completed", person, openfeature.NewTrackingEventDetails(order.Total))`
  reports a goal event, which the console uses to compare the values of a flag.
- `flagdock.Evaluate(ruleset, key, context, fallback, kind)` is the engine on its own.

MIT licensed. Questions: info@flagdock.com
