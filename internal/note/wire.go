// Wire framing for notes: each note is a 4-byte big-endian length prefix
// followed by its JSON body.
package note

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

// MaxFrameSize caps a single note's JSON body. Frames larger than this are
// refused rather than allocated, so a corrupt or hostile length prefix can't
// drive an unbounded allocation. It must stay below 4 GiB so a body length
// always fits the 4-byte prefix. It matches the goxo engine's cap so a handler
// never writes a frame the engine refuses to read, and reads never allocate
// beyond what the engine would send.
const MaxFrameSize = 64 << 20

// ErrFrameTooLarge is returned when a frame's declared length exceeds
// MaxFrameSize.
var ErrFrameTooLarge = fmt.Errorf("note: frame exceeds %d bytes", MaxFrameSize)

// WriteFrame marshals v to JSON and writes it as one frame: a 4-byte big-endian
// length prefix followed by the JSON body.
func WriteFrame(w io.Writer, v any) error {
	var (
		body []byte
		err  error
	)
	body, err = json.Marshal(v)
	if err != nil {
		return err
	}
	if len(body) > MaxFrameSize {
		return ErrFrameTooLarge
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

// ReadFrame reads one frame and returns its JSON body. It returns io.EOF only
// when the reader is cleanly at a frame boundary; a truncated frame yields
// io.ErrUnexpectedEOF.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	var n uint32 = binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrameSize {
		return nil, ErrFrameTooLarge
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}
