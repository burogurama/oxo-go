// Package oxo is the Go SDK for writing OXO agents hosted by the goxo engine.
// An author registers a handler per selector and an optional start hook, then
// calls Run; messages arrive as plain dicts and the package handles the wire.
// Run serves one engine phase and returns — the engine respawns the process per
// message. Logs go to stderr; stdout is reserved for the protocol.
//
// For the engine and the note protocol, see https://github.com/burogurama/goxo.
package oxo

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/burogurama/oxo-go/internal/note"
)

// MessageFunc handles one delivered scan-message. A non-nil return fails the
// message: the engine nacks it (poison messages are dropped, not requeued).
type MessageFunc func(*Context, Message) error

// StartFunc runs the agent's start phase, an optional lifecycle hook any agent
// may implement whether or not it consumes messages. A non-nil return fails the
// start phase.
type StartFunc func(*Context) error

// Agent collects the handlers an author registers, then runs one engine phase.
// The zero value is not usable; build one with New.
type Agent struct {
	onMessage map[string]MessageFunc
	onStart   []StartFunc
	log       *slog.Logger
}

// New builds an empty Agent that logs to stderr.
func New() *Agent {
	return &Agent{
		onMessage: make(map[string]MessageFunc),
		log:       slog.New(slog.NewTextHandler(os.Stderr, nil)),
	}
}

// OnMessage registers fn as the handler for selector. A later registration for
// the same selector replaces an earlier one. It returns the agent for chaining.
func (a *Agent) OnMessage(selector string, fn MessageFunc) *Agent {
	a.onMessage[selector] = fn
	return a
}

// OnStart registers a start-phase hook. Hooks run in registration order; the
// first to fail stops the phase. It returns the agent for chaining.
func (a *Agent) OnStart(fn StartFunc) *Agent {
	a.onStart = append(a.onStart, fn)
	return a
}

// Run executes the one engine→handler phase on stdin/stdout, then returns. It
// is the handler process's whole life: read init, read the phase note, dispatch
// to a handler or the start hooks, and send done. A non-nil error means the IPC
// broke (a malformed note, or stdout could not be written); a failing handler
// is not an error here — it is reported to the engine as a done with an error
// status.
func (a *Agent) Run() error {
	return a.run(os.Stdin, os.Stdout)
}

func (a *Agent) run(r io.Reader, w io.Writer) error {
	var br *bufio.Reader = bufio.NewReader(r)

	var (
		initBody []byte
		err      error
	)
	initBody, err = note.ReadFrame(br)
	if err != nil {
		return fmt.Errorf("oxo: read init: %w", err)
	}
	var in note.Init
	if err := json.Unmarshal(initBody, &in); err != nil {
		return fmt.Errorf("oxo: decode init: %w", err)
	}
	if in.Type != note.TypeInit {
		return fmt.Errorf("oxo: expected init, got %q", in.Type)
	}
	if in.Protocol != note.ProtocolVersion {
		return fmt.Errorf("oxo: unsupported protocol version %d, want %d", in.Protocol, note.ProtocolVersion)
	}

	var phaseBody []byte
	phaseBody, err = note.ReadFrame(br)
	if err != nil {
		return fmt.Errorf("oxo: read phase: %w", err)
	}
	var peek struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(phaseBody, &peek); err != nil {
		return fmt.Errorf("oxo: decode phase type: %w", err)
	}

	ctx := &Context{
		identity: identityFrom(in.Identity),
		config:   in.Config,
		log:      a.log,
		em:       &emitter{r: br, w: w},
	}

	switch peek.Type {
	case note.TypeStart:
		return a.runStart(ctx, w)
	case note.TypeDeliver:
		var dlv note.Deliver
		if err := json.Unmarshal(phaseBody, &dlv); err != nil {
			return fmt.Errorf("oxo: decode deliver: %w", err)
		}
		return a.runDeliver(ctx, w, dlv)
	default:
		return fmt.Errorf("oxo: unexpected phase note %q", peek.Type)
	}
}

// runStart runs the start hooks in order and reports the first failure, then
// sends done. Start carries no id, so done echoes 0 — the engine keys the start
// outcome on status, not id.
func (a *Agent) runStart(ctx *Context, w io.Writer) error {
	var herr error
	for _, fn := range a.onStart {
		if err := fn(ctx); err != nil {
			herr = err
			break
		}
	}
	return writeDone(w, 0, herr)
}

// runDeliver dispatches one message to its registered handler and sends done
// echoing the deliver's id. A selector with no handler fails the message: the
// engine binds the queue to declared inputs, so an unrouted deliver is a
// misconfiguration, not something to drop silently.
func (a *Agent) runDeliver(ctx *Context, w io.Writer, dlv note.Deliver) error {
	var (
		fn MessageFunc
		ok bool
	)
	fn, ok = a.onMessage[dlv.Selector]
	if !ok {
		return writeDone(w, dlv.ID, fmt.Errorf("no handler registered for selector %q", dlv.Selector))
	}
	msg := Message{
		Selector: dlv.Selector,
		Data:     dlv.Data,
		Meta:     Meta{MessageID: dlv.Meta.MessageID, Headers: dlv.Meta.Headers},
	}
	var herr error = fn(ctx, msg)
	return writeDone(w, dlv.ID, herr)
}

// writeDone sends the phase's terminal done note: ok when herr is nil, error
// (carrying herr's text) otherwise.
func writeDone(w io.Writer, id int64, herr error) error {
	done := note.Done{Type: note.TypeDone, ID: id, Status: note.StatusOK}
	if herr != nil {
		done.Status = note.StatusError
		done.Error = herr.Error()
	}
	if err := note.WriteFrame(w, done); err != nil {
		return fmt.Errorf("oxo: write done: %w", err)
	}
	return nil
}
