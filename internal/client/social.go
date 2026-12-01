package client

import (
	"context"
	"net/url"
	"strconv"
)

type UserInfo struct {
	NoorID      string `json:"noor_id"`
	DisplayName string `json:"display_name"`
}

type Contact struct {
	NoorID      string `json:"noor_id"`
	DisplayName string `json:"display_name"`
	Status      string `json:"status"` // pending_out | pending_in | accepted | blocked
}

type GroupMember struct {
	NoorID      string `json:"noor_id"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
}

type Group struct {
	GroupID string        `json:"group_id"`
	Name    string        `json:"name"`
	Epoch   int           `json:"epoch"`
	Role    string        `json:"role,omitempty"`
	Members []GroupMember `json:"members,omitempty"`
}

type DeviceRecord struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	Revoked     bool   `json:"revoked"`
	Approved    bool   `json:"approved"`
	Current     bool   `json:"current"`
	LastSeen    string `json:"last_seen_at"`
}

func (c *Client) Lookup(ctx context.Context, noorID string) (UserInfo, error) {
	var u UserInfo
	err := c.do(ctx, "GET", "/v1/users/"+url.PathEscape(noorID), nil, &u)
	return u, err
}

// ContactRequest holat qaytaradi: "pending" yoki "accepted" (ikki tomon so'ragan bo'lsa).
func (c *Client) ContactRequest(ctx context.Context, noorID string) (string, error) {
	var o struct {
		Status string `json:"status"`
	}
	err := c.do(ctx, "POST", "/v1/contacts/request", map[string]any{"noor_id": noorID}, &o)
	return o.Status, err
}

func (c *Client) ContactRespond(ctx context.Context, noorID string, accept bool) error {
	return c.do(ctx, "POST", "/v1/contacts/respond", map[string]any{"noor_id": noorID, "accept": accept}, nil)
}

func (c *Client) ContactBlock(ctx context.Context, noorID string) error {
	return c.do(ctx, "POST", "/v1/contacts/block", map[string]any{"noor_id": noorID}, nil)
}

func (c *Client) ContactDelete(ctx context.Context, noorID string) error {
	return c.do(ctx, "DELETE", "/v1/contacts/"+url.PathEscape(noorID), nil, nil)
}

func (c *Client) Contacts(ctx context.Context) ([]Contact, error) {
	var o struct {
		Contacts []Contact `json:"contacts"`
	}
	err := c.do(ctx, "GET", "/v1/contacts", nil, &o)
	return o.Contacts, err
}

func (c *Client) CreateGroup(ctx context.Context, name string, members []string) (string, error) {
	var o struct {
		GroupID string `json:"group_id"`
	}
	err := c.do(ctx, "POST", "/v1/groups", map[string]any{"name": name, "members": members}, &o)
	return o.GroupID, err
}

func (c *Client) Groups(ctx context.Context) ([]Group, error) {
	var o struct {
		Groups []Group `json:"groups"`
	}
	err := c.do(ctx, "GET", "/v1/groups", nil, &o)
	return o.Groups, err
}

func (c *Client) GroupInfo(ctx context.Context, gid string) (Group, error) {
	var g Group
	err := c.do(ctx, "GET", "/v1/groups/"+url.PathEscape(gid), nil, &g)
	return g, err
}

// Members messaging.Hub uchun: guruh a'zolarining NOOR ID ro'yxati.
func (c *Client) Members(ctx context.Context, gid string) ([]string, error) {
	g, err := c.GroupInfo(ctx, gid)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(g.Members))
	for _, m := range g.Members {
		out = append(out, m.NoorID)
	}
	return out, nil
}

func (c *Client) GroupAddMember(ctx context.Context, gid, noorID string) error {
	return c.do(ctx, "POST", "/v1/groups/"+url.PathEscape(gid)+"/members", map[string]any{"noor_id": noorID}, nil)
}

func (c *Client) GroupRemoveMember(ctx context.Context, gid, noorID string) error {
	return c.do(ctx, "DELETE", "/v1/groups/"+url.PathEscape(gid)+"/members/"+url.PathEscape(noorID), nil, nil)
}

func (c *Client) GroupPromote(ctx context.Context, gid, noorID string) error {
	return c.do(ctx, "POST", "/v1/groups/"+url.PathEscape(gid)+"/admins", map[string]any{"noor_id": noorID}, nil)
}

func (c *Client) Devices(ctx context.Context) ([]DeviceRecord, error) {
	var o struct {
		Devices []DeviceRecord `json:"devices"`
	}
	err := c.do(ctx, "GET", "/v1/devices", nil, &o)
	return o.Devices, err
}

func (c *Client) ApproveDevice(ctx context.Context, id int64) error {
	return c.do(ctx, "POST", "/v1/devices/"+strconv.FormatInt(id, 10)+"/approve", nil, nil)
}

func (c *Client) RevokeDevice(ctx context.Context, id int64) error {
	return c.do(ctx, "POST", "/v1/devices/"+strconv.FormatInt(id, 10)+"/revoke", nil, nil)
}
