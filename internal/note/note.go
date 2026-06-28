// Package note defines the goxo engine↔handler IPC: small JSON "notes" framed
// over the handler's stdin/stdout. This is the handler side of the protocol the
// goxo engine speaks.
//
// A handler process is long-lived and may have several messages in flight at
// once, so notes carry ids that disambiguate which message they concern. Each
// deliver carries a message id; the matching done echoes it. An emit names the
// message it was produced for (its deliver id) so the engine stamps that
// message's agent chain. An emit also carries its own id that the emit_ack
// echoes.
package note

// Note types. Engine→handler: init, deliver, emit_ack, shutdown.
// Handler→engine: emit, done, pickup.
const (
	TypeInit     = "init"
	TypeDeliver  = "deliver"
	TypeEmitAck  = "emit_ack"
	TypeShutdown = "shutdown"
	TypeEmit     = "emit"
	TypeDone     = "done"
	TypePickup   = "pickup"
)

// Outcome statuses carried by emit_ack and done.
const (
	StatusOK    = "ok"
	StatusError = "error"
)

// ProtocolVersion is the note IPC version this handler speaks. The engine
// declares its version in init; a mismatch means the wire contract has diverged.
const ProtocolVersion = 2

// Identity names the agent instance the handler runs as. It mirrors the OXO
// agent identity (key, universe).
type Identity struct {
	Agent    string `json:"agent"`
	Key      string `json:"key"`
	Universe string `json:"universe,omitempty"`
}

// Meta carries per-message metadata that travels with a deliver.
type Meta struct {
	MessageID string         `json:"message_id,omitempty"`
	Headers   map[string]any `json:"headers,omitempty"`
}

// Init is the first note the engine sends. It hands the handler the protocol
// version, identity, agent config, and the declared input selectors.
type Init struct {
	Type     string         `json:"type"`
	Protocol int            `json:"protocol"`
	Identity Identity       `json:"identity"`
	Config   map[string]any `json:"config,omitempty"`
	Inputs   []string       `json:"inputs,omitempty"`
}

// Deliver hands the handler one decoded scan-message. Data is the proto fields
// as a plain JSON-like dict.
type Deliver struct {
	Type     string         `json:"type"`
	ID       int64          `json:"id"`
	Selector string         `json:"selector"`
	Data     map[string]any `json:"data"`
	Meta     Meta           `json:"meta"`
}

// EmitAck answers a handler emit: ok if the engine published it, error (with a
// reason) if it rejected or failed it. It is advisory — done stays
// authoritative for the message outcome.
type EmitAck struct {
	Type   string `json:"type"`
	ID     int64  `json:"id"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// Shutdown asks a handler to stop within DeadlineMS. The engine also closes
// stdin on shutdown, which is the handler's authoritative cue to drain and exit.
type Shutdown struct {
	Type       string `json:"type"`
	DeadlineMS int64  `json:"deadline_ms,omitempty"`
}

// Emit is a handler's request to publish a message on one of its output
// selectors. Deliver names the message (a deliver id) this emit was produced
// for, so the engine stamps that message's agent chain. ID is the emit's own
// id, echoed by the emit_ack.
type Emit struct {
	Type     string         `json:"type"`
	ID       int64          `json:"id"`
	Deliver  int64          `json:"deliver,omitempty"`
	Selector string         `json:"selector"`
	Data     map[string]any `json:"data"`
}

// Done ends the handler's work for an id: ok if it processed cleanly, error
// (with a reason) if it failed.
type Done struct {
	Type   string `json:"type"`
	ID     int64  `json:"id"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// Pickup reports that the handler has taken the deliver with this id off the
// wire, before it runs the message.
type Pickup struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
}
