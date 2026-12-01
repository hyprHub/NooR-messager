// Package hubbridge connects the local vault to a live NOOR Hub (Phase 14).
package hubbridge

import (
	"context"
	"fmt"
	"os"
	"time"

	"noor/internal/client"
	"noor/internal/store"
)

// Bridge holds an authenticated Hub client bound to a local Store.
type Bridge struct {
	Store  *store.Store
	Client *client.Client
	Sess   store.HubSession
}

// Connect builds a client from saved session or returns false if none.
func Connect(s *store.Store) (*Bridge, bool, error) {
	hs, ok, err := s.LoadHubSession()
	if err != nil || !ok {
		return nil, ok, err
	}
	c, err := client.New(hs.ServerURL)
	if err != nil {
		return nil, true, err
	}
	c.Token = hs.Token
	return &Bridge{Store: s, Client: c, Sess: hs}, true, nil
}

// Login performs Hub login/register and persists the session.
func Login(ctx context.Context, s *store.Store, serverURL, username, password, deviceName string, register bool) (*Bridge, error) {
	c, err := client.New(serverURL)
	if err != nil {
		return nil, err
	}
	if deviceName == "" {
		if h, e := os.Hostname(); e == nil && h != "" {
			deviceName = h
		} else {
			deviceName = "noor-device"
		}
	}
	id := s.Identity()
	if id == nil {
		return nil, fmt.Errorf("local identity not initialized")
	}
	var sess client.Session
	if register {
		profile, _ := s.Profile()
		sess, err = c.Register(ctx, id, username, password, profile.Name, deviceName)
	} else {
		sess, err = c.Login(ctx, id, username, password, deviceName)
	}
	if err != nil {
		return nil, err
	}
	hs := store.HubSession{
		ServerURL: serverURL,
		Token:     sess.Token,
		NoorID:    sess.NoorID,
		Username:  username,
		DeviceID:  sess.DeviceID,
	}
	if err := s.SaveHubSession(hs); err != nil {
		return nil, err
	}
	return &Bridge{Store: s, Client: c, Sess: hs}, nil
}

// Ping checks that the saved token is still valid.
func (b *Bridge) Ping(ctx context.Context) (client.Me, error) {
	return b.Client.Me(ctx)
}

// SyncContacts pulls Hub contacts into the local store (best-effort names).
func (b *Bridge) SyncContacts(ctx context.Context) (int, error) {
	list, err := b.Client.Contacts(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, ct := range list {
		name := ct.DisplayName
		if name == "" {
			name = ct.NoorID
		}
		// AddContact may error on duplicates; count only new inserts.
		if err := b.Store.AddContact(ct.NoorID, name); err == nil {
			n++
		}
	}
	return n, nil
}

// FetchInbox pulls pending envelopes after the given cursor.
func (b *Bridge) FetchInbox(ctx context.Context, after int64) ([]client.Inbound, error) {
	return b.Client.Fetch(ctx, after)
}

// Ack acknowledges processed message IDs.
func (b *Bridge) Ack(ctx context.Context, ids []int64) error {
	return b.Client.Ack(ctx, ids)
}

// DefaultTimeout for interactive operations.
func DefaultTimeout() time.Duration { return 20 * time.Second }
