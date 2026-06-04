# oxo-go

The Go SDK for writing [OXO](https://github.com/Ostorlab/oxo) agents.

oxo-go is the thin Go client for the [goxo](https://github.com/burogurama/goxo)
engine: goxo does the OXO heavy-lifting and drives your agent as a handler
process, and oxo-go lets you write that handler in plain Go. You register a
function per selector, an optional start hook, and call `Run`; messages arrive
as plain dicts and you never touch the wire, protobuf, or any OXO detail.

For the engine, the note protocol, and how to package a handler into an agent
image, see the goxo repo and its `docs/`. This README is just the Go API.

Zero dependencies — standard library only.

## Quick start

```go
package main

import (
	"log"

	"github.com/burogurama/oxo-go"
)

func main() {
	a := oxo.New()

	a.OnStart(func(c *oxo.Context) error {
		c.Log().Info("starting", "agent", c.Identity().Agent, "universe", c.Identity().Universe)
		return nil
	})

	a.OnMessage("v3.asset.ip", func(c *oxo.Context, m oxo.Message) error {
		host, _ := m.Data["host"].(string)
		return c.Emit("v3.report.vuln", map[string]any{
			"title":            "host reachable",
			"risk_rating":      "INFO",
			"technical_detail": "host " + host + " responded",
		})
	})

	if err := a.Run(); err != nil {
		log.Fatalf("agent: %v", err)
	}
}
```

See [`examples/reporter`](examples/reporter) for the runnable version.

## API

```go
a := oxo.New()
a.OnMessage(selector, func(c *oxo.Context, m oxo.Message) error { ... })  // one handler per input selector
a.OnStart(func(c *oxo.Context) error { ... })                             // optional, runs once at boot
a.Run()                                                                     // serve one engine phase, then return
```

`OnMessage` and `OnStart` return the agent for chaining. A handler that returns
an error fails its phase — the engine nacks a failed message and treats a failed
start hook as a start failure. `Run` itself returns an error only if the IPC
breaks (a malformed note, or stdout could not be written); a handler error is
reported to the engine, not returned from `Run`.

Inside a handler, the **`Context`** is your window onto the run:

- `c.Identity()` — the agent instance: `Agent`, `Key`, `Universe`.
- `c.Config()` — the agent config as a dict (nil if none).
- `c.Log()` — an `slog.Logger` writing to **stderr** (stdout is reserved for the protocol).
- `c.Emit(selector, data)` — publish a dict on a declared output selector,
  synchronously; it returns an error if the engine rejected the emit (an
  undeclared selector, or a publish failure).

A **`Message`** carries `Selector`, `Data` (the proto fields as a plain dict),
and `Meta` (`MessageID`, `Headers`).

## Packaging

A handler becomes an OXO agent when packaged into a Docker image alongside the
goxo engine. Your handler imports `oxo` only, never goxo, so the engine is
chosen at packaging time. See goxo's `docs/image.md` and `docs/building.md` for
the image contract and the build steps.

## Building

```bash
go build ./...
go test ./...
```

Requires Go 1.22+.
