package oxo

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/burogurama/oxo-go/internal/note"
)

type published struct {
	selector string
	data     map[string]any
}

// result is what the fake engine observed for one phase.
type result struct {
	done      *note.Done
	published []published
	runErr    error
}

// drive plays the engine side of one phase against a, over in-memory pipes: it
// writes init then the phase note, answers each emit with an ack (ok when the
// selector is in outputs, error otherwise), and stops at done, then closes
// stdin so the run loop exits. It mirrors the engine's protocol so a passing
// handler here is wire-conformant.
func drive(a *Agent, outputs []string, writePhase func(io.Writer)) result {
	outSet := make(map[string]bool, len(outputs))
	for _, o := range outputs {
		outSet[o] = true
	}

	var (
		e2hR, e2hW = io.Pipe() // engine→handler
		h2eR, h2eW = io.Pipe() // handler→engine
	)

	var res result
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		res.runErr = a.run(e2hR, h2eW)
		_ = h2eW.Close()
	}()

	_ = note.WriteFrame(e2hW, note.Init{
		Type: note.TypeInit, Protocol: note.ProtocolVersion,
		Identity: note.Identity{Agent: "agent/test", Key: "test"},
	})
	writePhase(e2hW)

	var br *bufio.Reader = bufio.NewReader(h2eR)
	for {
		var (
			body []byte
			err  error
		)
		body, err = note.ReadFrame(br)
		if err != nil {
			break
		}
		var peek struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(body, &peek)
		if peek.Type == note.TypeEmit {
			var em note.Emit
			_ = json.Unmarshal(body, &em)
			ack := note.EmitAck{Type: note.TypeEmitAck, ID: em.ID, Status: note.StatusOK}
			if outSet[em.Selector] {
				res.published = append(res.published, published{em.Selector, em.Data})
			} else {
				ack.Status = note.StatusError
				ack.Error = "selector not in declared outputs"
			}
			_ = note.WriteFrame(e2hW, ack)
			continue
		}
		if peek.Type == note.TypeDone {
			var d note.Done
			_ = json.Unmarshal(body, &d)
			res.done = &d
			break
		}
	}
	_ = e2hW.Close()
	<-finished
	return res
}

func deliver(a *Agent, selector string, outputs []string) result {
	return drive(a, outputs, func(w io.Writer) {
		_ = note.WriteFrame(w, note.Deliver{
			Type: note.TypeDeliver, ID: 1, Selector: selector,
			Data: map[string]any{"host": "10.0.0.1"},
			Meta: note.Meta{MessageID: "m-1"},
		})
	})
}

func TestDeliver_OK(t *testing.T) {
	var a *Agent = New()
	a.OnMessage("v3.asset.ip", func(c *Context, m Message) error { return nil })

	var r result = deliver(a, "v3.asset.ip", nil)
	if r.runErr != nil {
		t.Fatalf("run error: %v", r.runErr)
	}
	if r.done == nil || r.done.Status != note.StatusOK {
		t.Fatalf("expected done ok, got %#v", r.done)
	}
}

func TestDeliver_PayloadAndIdentity(t *testing.T) {
	var a *Agent = New()
	var (
		gotHost  string
		gotMsgID string
		gotAgent string
	)
	a.OnMessage("v3.asset.ip", func(c *Context, m Message) error {
		gotHost, _ = m.Data["host"].(string)
		gotMsgID = m.Meta.MessageID
		gotAgent = c.Identity().Agent
		return nil
	})

	deliver(a, "v3.asset.ip", nil)
	if gotHost != "10.0.0.1" || gotMsgID != "m-1" || gotAgent != "agent/test" {
		t.Fatalf("handler saw host=%q msgID=%q agent=%q", gotHost, gotMsgID, gotAgent)
	}
}

func TestDeliver_Emit(t *testing.T) {
	var a *Agent = New()
	a.OnMessage("v3.asset.ip", func(c *Context, m Message) error {
		return c.Emit("v3.report.vuln", map[string]any{"title": "x"})
	})

	var r result = deliver(a, "v3.asset.ip", []string{"v3.report.vuln"})
	if r.done == nil || r.done.Status != note.StatusOK {
		t.Fatalf("expected done ok, got %#v", r.done)
	}
	if len(r.published) != 1 || r.published[0].selector != "v3.report.vuln" {
		t.Fatalf("expected one publish on v3.report.vuln, got %#v", r.published)
	}
}

func TestDeliver_HandlerError(t *testing.T) {
	var a *Agent = New()
	a.OnMessage("v3.asset.ip", func(c *Context, m Message) error {
		return errors.New("boom")
	})

	var r result = deliver(a, "v3.asset.ip", nil)
	if r.done == nil || r.done.Status != note.StatusError || r.done.Error != "boom" {
		t.Fatalf("expected done error 'boom', got %#v", r.done)
	}
}

func TestDeliver_UnregisteredSelector(t *testing.T) {
	var a *Agent = New()
	a.OnMessage("v3.asset.ip", func(c *Context, m Message) error { return nil })

	var r result = deliver(a, "v3.unknown", nil)
	if r.done == nil || r.done.Status != note.StatusError {
		t.Fatalf("expected done error for unrouted selector, got %#v", r.done)
	}
}

func TestDeliver_RejectedEmitReturnsError(t *testing.T) {
	var a *Agent = New()
	var emitErr error
	a.OnMessage("v3.asset.ip", func(c *Context, m Message) error {
		emitErr = c.Emit("v3.not.declared", map[string]any{"x": float64(1)})
		return nil // ignore the rejection
	})

	var r result = deliver(a, "v3.asset.ip", []string{"v3.report.vuln"})
	if emitErr == nil {
		t.Fatal("expected Emit to report the engine's rejection")
	}
	if r.done == nil || r.done.Status != note.StatusOK {
		t.Fatalf("expected done ok despite ignored rejection, got %#v", r.done)
	}
	if len(r.published) != 0 {
		t.Fatalf("undeclared emit must not be published, got %#v", r.published)
	}
}

// frame encodes one note the way the engine would put it on the wire.
func frame(t *testing.T, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := note.WriteFrame(&buf, v); err != nil {
		t.Fatalf("frame: %v", err)
	}
	return buf.Bytes()
}

// driveDeliverWithAck plays the engine for a deliver phase, answering each emit
// with mkAck(em) and recording the emit ids it saw. Unlike drive, it lets a test
// stage a malformed or mismatched ack the standard harness would never send.
func driveDeliverWithAck(a *Agent, selector string, mkAck func(note.Emit) note.EmitAck) (done *note.Done, emitIDs []int64, runErr error) {
	var (
		e2hR, e2hW = io.Pipe() // engine→handler
		h2eR, h2eW = io.Pipe() // handler→engine
	)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		runErr = a.run(e2hR, h2eW)
		_ = h2eW.Close()
	}()

	_ = note.WriteFrame(e2hW, note.Init{
		Type: note.TypeInit, Protocol: note.ProtocolVersion,
		Identity: note.Identity{Agent: "agent/test", Key: "test"},
	})
	_ = note.WriteFrame(e2hW, note.Deliver{
		Type: note.TypeDeliver, ID: 1, Selector: selector,
		Data: map[string]any{"host": "10.0.0.1"},
	})

	var br *bufio.Reader = bufio.NewReader(h2eR)
	for {
		var (
			body []byte
			err  error
		)
		body, err = note.ReadFrame(br)
		if err != nil {
			break
		}
		var peek struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(body, &peek)
		if peek.Type == note.TypeEmit {
			var em note.Emit
			_ = json.Unmarshal(body, &em)
			emitIDs = append(emitIDs, em.ID)
			_ = note.WriteFrame(e2hW, mkAck(em))
			continue
		}
		if peek.Type == note.TypeDone {
			var d note.Done
			_ = json.Unmarshal(body, &d)
			done = &d
			break
		}
	}
	_ = e2hW.Close()
	<-finished
	return done, emitIDs, runErr
}

func TestRun_WrongProtocolVersion(t *testing.T) {
	var a *Agent = New()
	var input []byte
	input = append(input, frame(t, note.Init{
		Type: note.TypeInit, Protocol: note.ProtocolVersion + 1,
		Identity: note.Identity{Agent: "agent/test", Key: "test"},
	})...)
	input = append(input, frame(t, note.Deliver{
		Type: note.TypeDeliver, ID: 1, Selector: "v3.asset.ip",
	})...)

	var err error = a.run(bytes.NewReader(input), io.Discard)
	if err == nil {
		t.Fatal("expected an error for an unsupported protocol version")
	}
}

func TestRun_EmptyInputIsError(t *testing.T) {
	var a *Agent = New()

	var err error = a.run(bytes.NewReader(nil), io.Discard)
	if err == nil {
		t.Fatal("expected an IPC error when stdin is empty")
	}
}

func TestRun_InitThenEOFIsClean(t *testing.T) {
	var a *Agent = New()
	var input []byte = frame(t, note.Init{
		Type: note.TypeInit, Protocol: note.ProtocolVersion,
		Identity: note.Identity{Agent: "agent/test", Key: "test"},
	})

	// init followed by a closed stdin is a normal no-work shutdown, not an error.
	var err error = a.run(bytes.NewReader(input), io.Discard)
	if err != nil {
		t.Fatalf("init then EOF should be a clean exit, got %v", err)
	}
}

func TestEmit_SecondEmitIncrementsID(t *testing.T) {
	var a *Agent = New()
	a.OnMessage("v3.asset.ip", func(c *Context, m Message) error {
		if err := c.Emit("v3.report.vuln", map[string]any{"n": float64(1)}); err != nil {
			return err
		}
		return c.Emit("v3.report.vuln", map[string]any{"n": float64(2)})
	})

	var (
		done    *note.Done
		emitIDs []int64
		runErr  error
	)
	done, emitIDs, runErr = driveDeliverWithAck(a, "v3.asset.ip", func(em note.Emit) note.EmitAck {
		return note.EmitAck{Type: note.TypeEmitAck, ID: em.ID, Status: note.StatusOK}
	})
	if runErr != nil {
		t.Fatalf("run error: %v", runErr)
	}
	if done == nil || done.Status != note.StatusOK {
		t.Fatalf("expected done ok, got %#v", done)
	}
	if len(emitIDs) != 2 || emitIDs[0] != 1 || emitIDs[1] != 2 {
		t.Fatalf("expected emit ids [1 2], got %v", emitIDs)
	}
}

// driveDelivers plays the engine for several deliver phases at once: it writes
// init then every deliver, acks each emit ok (recording the raw emit), and
// collects one done per deliver before closing stdin. Unlike drive it does not
// stop at the first done, so it exercises a process carrying many messages.
func driveDelivers(a *Agent, delivers []note.Deliver, outputs []string) (dones map[int64]note.Done, emits []note.Emit) {
	outSet := make(map[string]bool, len(outputs))
	for _, o := range outputs {
		outSet[o] = true
	}
	var (
		e2hR, e2hW = io.Pipe() // engine→handler
		h2eR, h2eW = io.Pipe() // handler→engine
	)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		_ = a.run(e2hR, h2eW)
		_ = h2eW.Close()
	}()

	// Write init and the delivers from their own goroutine: the handler now
	// answers each deliver with a synchronous pickup, and the engine→handler and
	// handler→engine pipes are unbuffered, so the read loop below must be free to
	// drain pickups while these writes are still in flight.
	go func() {
		_ = note.WriteFrame(e2hW, note.Init{
			Type: note.TypeInit, Protocol: note.ProtocolVersion,
			Identity: note.Identity{Agent: "agent/test", Key: "test"},
		})
		for _, d := range delivers {
			_ = note.WriteFrame(e2hW, d)
		}
	}()

	dones = make(map[int64]note.Done)
	var br *bufio.Reader = bufio.NewReader(h2eR)
	for len(dones) < len(delivers) {
		var (
			body []byte
			err  error
		)
		body, err = note.ReadFrame(br)
		if err != nil {
			break
		}
		var peek struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(body, &peek)
		switch peek.Type {
		case note.TypeEmit:
			var em note.Emit
			_ = json.Unmarshal(body, &em)
			emits = append(emits, em)
			ack := note.EmitAck{Type: note.TypeEmitAck, ID: em.ID, Status: note.StatusOK}
			if !outSet[em.Selector] {
				ack.Status = note.StatusError
				ack.Error = "selector not in declared outputs"
			}
			_ = note.WriteFrame(e2hW, ack)
		case note.TypeDone:
			var d note.Done
			_ = json.Unmarshal(body, &d)
			dones[d.ID] = d
		}
	}
	_ = e2hW.Close()
	<-finished
	return dones, emits
}

func TestRun_ConcurrentDelivers(t *testing.T) {
	var a *Agent = New()
	// A barrier that releases only once both handlers have entered: were
	// dispatch serial, the first would block here and never reach the emit, so
	// the harness would collect a single done and the test would fail.
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	a.OnMessage("v3.asset.ip", func(c *Context, m Message) error {
		arrived <- struct{}{}
		select {
		case <-release:
		case <-time.After(2 * time.Second):
			return errors.New("dispatch was not concurrent")
		}
		return c.Emit("v3.report.vuln", m.Data)
	})
	go func() {
		<-arrived
		<-arrived
		close(release)
	}()

	var (
		dones map[int64]note.Done
		emits []note.Emit
	)
	dones, emits = driveDelivers(a, []note.Deliver{
		{Type: note.TypeDeliver, ID: 1, Selector: "v3.asset.ip", Data: map[string]any{"n": float64(1)}},
		{Type: note.TypeDeliver, ID: 2, Selector: "v3.asset.ip", Data: map[string]any{"n": float64(2)}},
	}, []string{"v3.report.vuln"})

	if len(dones) != 2 {
		t.Fatalf("expected a done for each deliver, got %#v", dones)
	}
	for _, id := range []int64{1, 2} {
		if d, ok := dones[id]; !ok || d.Status != note.StatusOK {
			t.Fatalf("expected done ok for id %d, got %#v", id, dones[id])
		}
	}
	if len(emits) != 2 {
		t.Fatalf("expected two emits, got %#v", emits)
	}
}

func TestEmit_TagsDeliverID(t *testing.T) {
	var a *Agent = New()
	a.OnMessage("v3.asset.ip", func(c *Context, m Message) error {
		return c.Emit("v3.report.vuln", map[string]any{"x": float64(1)})
	})

	var emits []note.Emit
	_, emits = driveDelivers(a, []note.Deliver{
		{Type: note.TypeDeliver, ID: 7, Selector: "v3.asset.ip", Data: map[string]any{"host": "10.0.0.1"}},
	}, []string{"v3.report.vuln"})

	if len(emits) != 1 {
		t.Fatalf("expected one emit, got %#v", emits)
	}
	if emits[0].Deliver != 7 {
		t.Fatalf("an emit must carry the deliver id of the message it answers, want 7 got %d", emits[0].Deliver)
	}
}
