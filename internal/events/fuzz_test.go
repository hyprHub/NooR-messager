package events

import (
	"testing"
	"time"
)

func FuzzUnmarshalAndVerifyEnvelope(f *testing.F) {
	f.Add([]byte(`{"message_id":"m1","sender_id":"s1","recipient_routing_id":"r1","protocol_version":1}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := UnmarshalEnvelope(data)
		if err == nil && env != nil {
			_ = VerifyEnvelope(env, time.Now(), 4)
		}
	})
}
