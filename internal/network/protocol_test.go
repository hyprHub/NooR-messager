package network

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := Frame{
		Version: ProtocolVersion,
		Type:    FrameEnvelope,
		Payload: []byte(`{"id":"msg-1"}`),
	}
	if err := WriteFrame(&buf, in); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	out, err := ReadFrame(&buf, MaxFrameSize)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	if out.Version != in.Version || out.Type != in.Type || !bytes.Equal(out.Payload, in.Payload) {
		t.Fatalf("frame mismatch: got %+v, want %+v", out, in)
	}
}

func TestReadFrameRejectsMalformed(t *testing.T) {
	// Oversized length
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint32(MaxFrameSize+100))
	if _, err := ReadFrame(&buf, MaxFrameSize); err == nil {
		t.Fatal("expected error for oversized frame")
	}

	// Unsupported version
	buf.Reset()
	_ = binary.Write(&buf, binary.BigEndian, uint32(4))
	buf.Write([]byte{99, byte(FrameEnvelope), 1, 2})
	if _, err := ReadFrame(&buf, MaxFrameSize); err == nil {
		t.Fatal("expected error for unsupported version")
	}

	// Unknown frame type
	buf.Reset()
	_ = binary.Write(&buf, binary.BigEndian, uint32(4))
	buf.Write([]byte{ProtocolVersion, 250, 1, 2})
	if _, err := ReadFrame(&buf, MaxFrameSize); err == nil {
		t.Fatal("expected error for unknown frame type")
	}
}
