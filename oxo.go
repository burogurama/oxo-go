// Package oxo is the Go SDK for writing OXO agents hosted by the goxo engine.
// An author registers a handler per selector, then calls Run. Messages arrive
// as plain dicts and the package handles the wire.
//
// Run drives one long-lived handler process: it reads the engine's init, then
// serves every delivered message — each on its own goroutine, so a process
// handles several at once — until the engine closes stdin. Logs go to stderr;
// stdout is reserved for the protocol.
//
// For the engine and the note protocol, see https://github.com/burogurama/goxo.
package oxo

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"

	"github.com/burogurama/oxo-go/internal/note"
)

// MessageFunc handles one delivered scan-message. A non-nil return fails the
// message: the engine nacks it (poison messages are dropped, not requeued).
type MessageFunc func(*Context, Message) error

// Agent collects the handlers an author registers, then runs one engine phase.
// The zero value is not usable; build one with New.
type Agent struct {
	onMessage map[string]MessageFunc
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

// Run serves the handler process's whole life on stdin/stdout: it reads the
// engine's init, then loops, dispatching each deliver note to its own goroutine
// and routing each emit's acknowledgement back to the emitter. It returns when
// the engine closes stdin and the in-flight handlers have drained. A non-nil
// error means the IPC broke (a missing or malformed note); a failing handler is
// not an error here — it is reported to the engine as a done with an error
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

	var (
		cn    *conn          = newConn(w)
		ident Identity       = identityFrom(in.Identity)
		cfg   map[string]any = in.Config
		wg    sync.WaitGroup
	)
	for {
		var body []byte
		body, err = note.ReadFrame(br)
		if err != nil {
			// The engine closed stdin: stop accepting work, release any emit
			// still awaiting an ack, and let the in-flight handlers write their
			// dones before returning. A clean EOF is a normal shutdown.
			cn.closeAcks()
			wg.Wait()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("oxo: read note: %w", err)
		}
		var peek struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(body, &peek); err != nil {
			cn.closeAcks()
			wg.Wait()
			return fmt.Errorf("oxo: decode note type: %w", err)
		}
		switch peek.Type {
		case note.TypeDeliver:
			var dlv note.Deliver
			if err := json.Unmarshal(body, &dlv); err != nil {
				cn.closeAcks()
				wg.Wait()
				return fmt.Errorf("oxo: decode deliver: %w", err)
			}
			if err := cn.writeNote(note.Pickup{Type: note.TypePickup, ID: dlv.ID}); err != nil {
				a.log.Error("oxo: write pickup failed", "id", dlv.ID, "err", err)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				a.handleDeliver(cn, ident, cfg, dlv)
			}()
		case note.TypeEmitAck:
			var ack note.EmitAck
			if err := json.Unmarshal(body, &ack); err != nil {
				cn.closeAcks()
				wg.Wait()
				return fmt.Errorf("oxo: decode emit_ack: %w", err)
			}
			cn.routeAck(ack)
		case note.TypeShutdown:
			// Advisory: the engine also closes stdin, which is the real cue. The
			// loop exits on that EOF once the in-flight handlers have drained.
		default:
			a.log.Warn("oxo: ignoring unexpected note", "type", peek.Type)
		}
	}
}

// handleDeliver runs one message's handler and reports its outcome as a done
// echoing the deliver's id. A selector with no handler fails the message: the
// engine binds the queue to declared inputs, so an unrouted deliver is a
// misconfiguration, not something to drop silently. A panic in the handler is
// recovered and reported as an error done, so one bad message cannot take down
// the other messages sharing this process.
func (a *Agent) handleDeliver(cn *conn, ident Identity, cfg map[string]any, dlv note.Deliver) {
	var (
		fn MessageFunc
		ok bool
	)
	fn, ok = a.onMessage[dlv.Selector]
	var herr error
	if !ok {
		herr = fmt.Errorf("no handler registered for selector %q", dlv.Selector)
	} else {
		ctx := &Context{
			identity: ident,
			config:   cfg,
			log:      a.log,
			em:       &emitter{cn: cn, deliver: dlv.ID},
		}
		msg := Message{
			Selector: dlv.Selector,
			Data:     dlv.Data,
			Meta:     Meta{MessageID: dlv.Meta.MessageID, Headers: dlv.Meta.Headers},
		}
		herr = a.call(ctx, fn, msg)
	}
	if err := cn.writeNote(doneNote(dlv.ID, herr)); err != nil {
		a.log.Error("oxo: write done failed", "id", dlv.ID, "err", err)
	}
}

// call invokes one message handler, converting a panic into an error so it
// settles as a failed message rather than crashing the process.
func (a *Agent) call(ctx *Context, fn MessageFunc, msg Message) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("oxo: handler panicked: %v", r)
		}
	}()
	return fn(ctx, msg)
}

// doneNote builds a message's terminal done: ok when herr is nil, error
// (carrying herr's text) otherwise.
func doneNote(id int64, herr error) note.Done {
	d := note.Done{Type: note.TypeDone, ID: id, Status: note.StatusOK}
	if herr != nil {
		d.Status = note.StatusError
		d.Error = herr.Error()
	}
	return d
}
