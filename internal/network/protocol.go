package network

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	ProtocolID      = "/noor/p2p/1.0.0"
	RendezvousTag   = "noor-network-v1"
	MDNSServiceTag  = "noor-mdns-v1"
	ProtocolVersion = uint8(1)
	MaxFrameSize    = 1024 * 1024 // 1 MiB hard cap
)

type FrameType uint8

const (
	FrameEnvelope       FrameType = 1
	FrameAck            FrameType = 2
	FrameRelayStore     FrameType = 3
	FrameRelayFetch     FrameType = 4
	FrameRelayBatch     FrameType = 5
	FrameSyncRequest    FrameType = 6
	FrameSyncResponse   FrameType = 7
	FramePreKeyRequest  FrameType = 8
	FramePreKeyResponse FrameType = 9
	FramePing           FrameType = 10
	FramePong           FrameType = 11
)

// Frame is a versioned, length-prefixed P2P wire packet.
type Frame struct {
	Version uint8
	Type    FrameType
	Payload []byte
}

// WriteFrame writes a length-prefixed frame to w.
func WriteFrame(w io.Writer, f Frame) error {
	if f.Version == 0 {
		f.Version = ProtocolVersion
	}
	if len(f.Payload) > MaxFrameSize-2 {
		return fmt.Errorf("frame payload too large: %d > %d", len(f.Payload), MaxFrameSize-2)
	}
	totalLen := uint32(2 + len(f.Payload))
	var hdr [6]byte
	binary.BigEndian.PutUint32(hdr[0:4], totalLen)
	hdr[4] = f.Version
	hdr[5] = uint8(f.Type)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(f.Payload) > 0 {
		if _, err := w.Write(f.Payload); err != nil {
			return err
		}
	}
	return nil
}

// ReadFrame safely parses a length-prefixed frame from r, enforcing maxLen.
func ReadFrame(r io.Reader, maxLen int) (Frame, error) {
	if maxLen <= 0 || maxLen > MaxFrameSize {
		maxLen = MaxFrameSize
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return Frame{}, err
	}
	totalLen := binary.BigEndian.Uint32(lenBuf[:])
	if totalLen < 2 {
		return Frame{}, errors.New("frame too short")
	}
	if int(totalLen) > maxLen {
		return Frame{}, fmt.Errorf("frame exceeds max size: %d > %d", totalLen, maxLen)
	}
	body := make([]byte, totalLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return Frame{}, err
	}
	ver := body[0]
	if ver != ProtocolVersion {
		return Frame{}, fmt.Errorf("unsupported protocol version: %d", ver)
	}
	ft := FrameType(body[1])
	if ft < FrameEnvelope || ft > FramePong {
		return Frame{}, fmt.Errorf("unknown frame type: %d", ft)
	}
	return Frame{
		Version: ver,
		Type:    ft,
		Payload: body[2:],
	}, nil
}
