package nativemsg_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/indeterminate-systems/gopass-spectre/internal/nativemsg"
)

func TestRoundTrip(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	if err := nativemsg.Write(&buf, map[string]string{"type": "getVersion"}); err != nil {
		t.Fatal(err)
	}

	raw := append([]byte(nil), buf.Bytes()...)

	body, frame, err := nativemsg.Read(&buf)
	if err != nil {
		t.Fatal(err)
	}

	if string(body) != `{"type":"getVersion"}` || !bytes.Equal(frame, raw) {
		t.Fatalf("body %q frame %q", body, frame)
	}

	if binary.LittleEndian.Uint32(raw) != uint32(len(body)) {
		t.Fatal("length must be little-endian")
	}
}

func TestTooLarge(t *testing.T) {
	t.Parallel()

	hdr := binary.LittleEndian.AppendUint32(nil, nativemsg.MaxSize+1)
	if _, _, err := nativemsg.Read(bytes.NewReader(hdr)); !errors.Is(err, nativemsg.ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func TestTruncated(t *testing.T) {
	t.Parallel()

	hdr := binary.LittleEndian.AppendUint32(nil, 10)
	if _, _, err := nativemsg.Read(bytes.NewReader(append(hdr, 'x'))); err == nil {
		t.Fatal("expected an error")
	}
}
