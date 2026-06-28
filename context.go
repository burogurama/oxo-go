package oxo

import (
	"fmt"
	"io"
	"log/slog"
	"sync"

	"github.com/burogurama/oxo-go/internal/note"
)

// Context is what a handler receives for one phase: the agent's identity and
// config, an emitter, and a logger. It is valid only for the duration of the
// handler call.
type Context struct {
	identity Identity
	config   map[string]any
	log      *slog.Logger
	em       *emitter
}

// Identity returns the agent instance the handler runs as.
func (c *Context) Identity() Identity { return c.identity }

// Config returns the agent's configuration as a plain dict. It is nil when the
// engine sent none.
func (c *Context) Config() map[string]any { return c.config }

// Log returns the handler's logger. It writes to stderr; stdout is reserved for
// the note protocol.
func (c *Context) Log() *slog.Logger { return c.log }

// Emit publishes data on one of the agent's declared output selectors and waits
// for the engine's acknowledgement. It returns an error if the engine rejected
// the emit (an undeclared selector, or a publish failure) — the message outcome
// is still the handler's to decide, so an author may treat a rejected emit as
// fatal by returning the error or ignore it.
func (c *Context) Emit(selector string, data map[string]any) error {
	return c.em.emit(selector, data)
}

// Identity names the agent instance the handler runs as. It mirrors the OXO
// agent identity.
type Identity struct {
	Agent    string
	Key      string
	Universe string
}

func identityFrom(n note.Identity) Identity {
	return Identity{Agent: n.Agent, Key: n.Key, Universe: n.Universe}
}

// Meta carries the per-message metadata that travelled with a deliver.
type Meta struct {
	MessageID string
	Headers   map[string]any
}

// Message is one decoded scan-message handed to a MessageFunc. Data is the
// proto fields as a plain dict; the engine owns the codec, so a handler never
// sees protobuf.
type Message struct {
	Selector string
	Data     map[string]any
	Meta     Meta
}

// emitter is a handler's view of the shared connection for one message: it tags
// every emit with the message's deliver id so the engine stamps the right agent
// chain. The connection routes the matching emit_ack back, so concurrent
// handlers each get their own acks.
type emitter struct {
	cn      *conn
	deliver int64
}

func (e *emitter) emit(selector string, data map[string]any) error {
	return e.cn.emit(e.deliver, selector, data)
}

// conn is the shared stdin/stdout transport for one Run. Concurrent handler
// goroutines write notes (emit, done) onto stdout, serialized by wmu; an emit
// then waits for the engine's emit_ack, which the run loop (the only reader)
// routes back to it by id. closed is shut when the engine closes stdin, so an
// emit awaiting an ack that will no longer come is released.
type conn struct {
	w   io.Writer
	wmu sync.Mutex

	mu       sync.Mutex
	nextEmit int64
	acks     map[int64]chan note.EmitAck
	closed   chan struct{}
	closeOne sync.Once
}

func newConn(w io.Writer) *conn {
	return &conn{w: w, acks: make(map[int64]chan note.EmitAck), closed: make(chan struct{})}
}

// writeNote serializes one handler→engine note onto stdout.
func (c *conn) writeNote(v any) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return note.WriteFrame(c.w, v)
}

// emit publishes data on selector for the message named by deliver, then waits
// for its emit_ack. It returns the engine's rejection when the ack is an error,
// or an error if the engine closed the connection before acknowledging — the
// emit may still have been published, but its outcome is unconfirmed.
func (c *conn) emit(deliver int64, selector string, data map[string]any) error {
	c.mu.Lock()
	c.nextEmit++
	var id int64 = c.nextEmit
	var ackCh chan note.EmitAck = make(chan note.EmitAck, 1)
	c.acks[id] = ackCh
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.acks, id)
		c.mu.Unlock()
	}()

	if err := c.writeNote(note.Emit{
		Type: note.TypeEmit, ID: id, Deliver: deliver, Selector: selector, Data: data,
	}); err != nil {
		return fmt.Errorf("oxo: write emit: %w", err)
	}

	select {
	case ack := <-ackCh:
		if ack.Status == note.StatusError {
			return fmt.Errorf("oxo: emit %q rejected: %s", selector, ack.Error)
		}
		return nil
	case <-c.closed:
		return fmt.Errorf("oxo: emit %q unacknowledged: engine closed the connection", selector)
	}
}

// routeAck hands an emit_ack to the emit waiting on its id. An ack with no
// waiter (the emit already returned, or none was sent) is dropped; the ack
// channel is buffered so a delivered ack never blocks the run loop.
func (c *conn) routeAck(a note.EmitAck) {
	c.mu.Lock()
	var (
		ackCh chan note.EmitAck
		ok    bool
	)
	ackCh, ok = c.acks[a.ID]
	c.mu.Unlock()
	if ok {
		ackCh <- a
	}
}

// closeAcks releases every emit still awaiting an ack: the engine has closed
// stdin, so no further acks will arrive.
func (c *conn) closeAcks() { c.closeOne.Do(func() { close(c.closed) }) }
