// Package client is the NOOR Hub HTTP client used by the terminal app.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"noor/internal/identity"
)

// Session is the result of a successful register or login.
type Session struct {
	Token    string
	UserID   int64
	NoorID   string
	DeviceID int64
}

type Client struct {
	base  *url.URL
	HTTP  *http.Client
	Token string
}

// New validates the Hub URL. Plain http is accepted only for loopback hosts;
// any other Hub must use https so credentials never cross the network in clear.
func New(rawURL string) (*Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid server URL %q", rawURL)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, errors.New("refusing plain http to a non-local server; use https")
		}
	default:
		return nil, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	return &Client{base: u, HTTP: &http.Client{Timeout: 15 * time.Second}}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type deviceInfo struct {
	Name           string `json:"name"`
	SigningPublic  []byte `json:"signing_public"`
	ExchangePublic []byte `json:"exchange_public"`
}

type reply struct {
	OK       bool   `json:"ok"`
	Error    string `json:"error"`
	Token    string `json:"token"`
	UserID   int64  `json:"user_id"`
	NoorID   string `json:"noor_id"`
	DeviceID int64  `json:"device_id"`
}

func device(id *identity.Identity, name string) deviceInfo {
	return deviceInfo{Name: name, SigningPublic: id.SigningPublic, ExchangePublic: id.ExchangePublic.Bytes()}
}

func (c *Client) Register(ctx context.Context, id *identity.Identity, username, password, displayName, deviceName string) (Session, error) {
	body := map[string]any{
		"username": username, "password": password, "display_name": displayName,
		"device": device(id, deviceName), "signature": id.SignRegister(username, deviceName),
	}
	return c.auth(ctx, "/v1/register", body)
}

func (c *Client) Login(ctx context.Context, id *identity.Identity, username, password, deviceName string) (Session, error) {
	ts := time.Now().Unix()
	body := map[string]any{
		"username": username, "password": password,
		"device": device(id, deviceName), "timestamp": ts, "signature": id.SignLogin(username, ts),
	}
	return c.auth(ctx, "/v1/login", body)
}

func (c *Client) auth(ctx context.Context, path string, body any) (Session, error) {
	var r reply
	if err := c.do(ctx, http.MethodPost, path, body, &r); err != nil {
		return Session{}, err
	}
	c.Token = r.Token
	return Session{Token: r.Token, UserID: r.UserID, NoorID: r.NoorID, DeviceID: r.DeviceID}, nil
}

type Me struct {
	NoorID      string `json:"noor_id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	DeviceID    int64  `json:"device_id"`
	Role        string `json:"role"`
}

func (c *Client) Me(ctx context.Context) (Me, error) {
	var m Me
	err := c.do(ctx, http.MethodGet, "/v1/me", nil, &m)
	return m, err
}

func (c *Client) Logout(ctx context.Context) error {
	err := c.do(ctx, http.MethodPost, "/v1/logout", nil, nil)
	if err == nil {
		c.Token = ""
	}
	return err
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var rd io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	pu, err := url.Parse(path)
	if err != nil {
		return err
	}
	full := c.base.JoinPath(pu.Path)
	full.RawQuery = pu.RawQuery
	req, err := http.NewRequestWithContext(ctx, method, full.String(), rd)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("hub unreachable: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e reply
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return fmt.Errorf("hub: %s (HTTP %d)", e.Error, resp.StatusCode)
		}
		return fmt.Errorf("hub: HTTP %d", resp.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}
