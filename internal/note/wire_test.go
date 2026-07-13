package note

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
)

func TestFrame_RoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, Emit{Type: TypeEmit, ID: 7, Selector: "v3.report.vuln", Data: map[string]any{"title": "x"}}); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}

	var (
		body []byte
		err  error
	)
	body, err = ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	var got Emit
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.ID != 7 || got.Selector != "v3.report.vuln" {
		t.Fatalf("round-trip mismatch: %#v", got)
	}
}

func TestReadFrame_RejectsOversizedPrefix(t *testing.T) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(MaxFrameSize+1))

	var _, err = ReadFrame(bytes.NewReader(hdr[:]))
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
}

func TestMaxFrameSize_matchesGoxoEngine(t *testing.T) {
	// The frame cap must match the goxo engine's MaxFrameSize so a handler and
	// the engine agree on the largest note either side will accept.
	const goxoEngineMaxFrameSize = 64 << 20
	if MaxFrameSize != goxoEngineMaxFrameSize {
		t.Fatalf("MaxFrameSize = %d, want %d (goxo engine cap)", MaxFrameSize, goxoEngineMaxFrameSize)
	}
}
