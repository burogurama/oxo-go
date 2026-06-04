package oxo

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"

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

// emitter writes emit notes and reads their acks over the same stdin/stdout the
// phase note arrived on. Emits are synchronous — write one, read its ack — so at
// most one is ever in flight, which is also what keeps the engine's ack channel
// from filling and dropping an ack.
type emitter struct {
	r  *bufio.Reader
	w  io.Writer
	id int64
}

func (e *emitter) emit(selector string, data map[string]any) error {
	e.id++
	var id int64 = e.id
	if err := note.WriteFrame(e.w, note.Emit{
		Type: note.TypeEmit, ID: id, Selector: selector, Data: data,
	}); err != nil {
		return fmt.Errorf("oxo: write emit: %w", err)
	}

	var (
		body []byte
		err  error
	)
	body, err = note.ReadFrame(e.r)
	if err != nil {
		return fmt.Errorf("oxo: read emit_ack: %w", err)
	}
	var ack note.EmitAck
	if err := json.Unmarshal(body, &ack); err != nil {
		return fmt.Errorf("oxo: decode emit_ack: %w", err)
	}
	if ack.Type != note.TypeEmitAck {
		return fmt.Errorf("oxo: expected emit_ack, got %q", ack.Type)
	}
	if ack.ID != id {
		return fmt.Errorf("oxo: emit_ack id mismatch: want %d, got %d", id, ack.ID)
	}
	if ack.Status == note.StatusError {
		return fmt.Errorf("oxo: emit %q rejected: %s", selector, ack.Error)
	}
	return nil
}
