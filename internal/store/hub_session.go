package store

import (
	"fmt"
	"strconv"
)

// HubSession is the persisted Hub auth state for the local client.
type HubSession struct {
	ServerURL string
	Token     string
	NoorID    string
	Username  string
	DeviceID  int64
}

// SaveHubSession stores Hub credentials in local settings (token is sensitive;
// protected by the same directory permissions as master.key).
func (s *Store) SaveHubSession(hs HubSession) error {
	pairs := map[string]string{
		"server_url":      hs.ServerURL,
		"hub_token":       hs.Token,
		"server_noor_id":  hs.NoorID,
		"server_username": hs.Username,
		"hub_device_id":   fmt.Sprintf("%d", hs.DeviceID),
	}
	for k, v := range pairs {
		if err := s.SetSetting(k, v); err != nil {
			return err
		}
	}
	return nil
}

// LoadHubSession returns the last Hub session if a token is present.
func (s *Store) LoadHubSession() (HubSession, bool, error) {
	var hs HubSession
	var err error
	if hs.ServerURL, err = s.Setting("server_url"); err != nil {
		return hs, false, err
	}
	if hs.Token, err = s.Setting("hub_token"); err != nil {
		return hs, false, err
	}
	if hs.Token == "" || hs.ServerURL == "" {
		return hs, false, nil
	}
	hs.NoorID, _ = s.Setting("server_noor_id")
	hs.Username, _ = s.Setting("server_username")
	if idStr, e := s.Setting("hub_device_id"); e == nil && idStr != "" {
		hs.DeviceID, _ = strconv.ParseInt(idStr, 10, 64)
	}
	return hs, true, nil
}

// ClearHubSession removes Hub auth token (keeps server_url).
func (s *Store) ClearHubSession() error {
	for _, k := range []string{"hub_token", "server_noor_id", "server_username", "hub_device_id"} {
		if err := s.SetSetting(k, ""); err != nil {
			return err
		}
	}
	return nil
}
