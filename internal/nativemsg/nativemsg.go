// Package nativemsg reads and writes WebExtension native messages: a 32 bit
// length in native byte order (little-endian on every supported platform)
// followed by that many bytes of JSON.
package nativemsg

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxSize is the largest message accepted. Browsers send at most 4 GiB but
// accept at most 1 MiB from a host. Requests to gopass are small.
const MaxSize = 8 << 20

// ErrTooLarge is returned for a message larger than MaxSize.
var ErrTooLarge = errors.New("native message too large")

// Read reads one message. It returns the raw frame (length prefix and body)
// as well, so the message can be forwarded unchanged.
func Read(r io.Reader) (body, frame []byte, err error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, nil, err //nolint:wrapcheck
	}

	n := binary.LittleEndian.Uint32(hdr[:])
	if n > MaxSize {
		return nil, nil, fmt.Errorf("%w: %d bytes", ErrTooLarge, n)
	}

	frame = make([]byte, 4+int(n))
	copy(frame, hdr[:])

	if _, err := io.ReadFull(r, frame[4:]); err != nil {
		return nil, nil, fmt.Errorf("incomplete native message: %w", err)
	}

	return frame[4:], frame, nil
}

// Write writes v as one JSON message.
func Write(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encoding native message: %w", err)
	}

	frame := binary.LittleEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b))) //nolint:gosec
	frame = append(frame, b...)

	if _, err := w.Write(frame); err != nil {
		return fmt.Errorf("writing native message: %w", err)
	}

	return nil
}
