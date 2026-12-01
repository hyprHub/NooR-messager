package client

import (
	"context"
	"fmt"
	"net/url"

	"noor/internal/protocol"
)

// PutPreKeys qurilmaning ochiq prekey'larini Hub'ga yuklaydi.
func (c *Client) PutPreKeys(ctx context.Context, keys *protocol.LocalPreKeys, oneTimeIDs []uint32) error {
	req := map[string]any{
		"signed": map[string]any{"id": keys.SignedID, "public": keys.Signed.PublicKey().Bytes(), "signature": keys.SignedSig},
	}
	ot := []map[string]any{}
	for _, id := range oneTimeIDs {
		k, ok := keys.OneTime[id]
		if !ok {
			return fmt.Errorf("unknown one-time prekey %d", id)
		}
		ot = append(ot, map[string]any{"id": id, "public": k.PublicKey().Bytes()})
	}
	req["one_time"] = ot
	return c.do(ctx, "PUT", "/v1/prekeys", req, nil)
}

// RemoteDevice — boshqa foydalanuvchining bitta qurilmasi va uning bundle'i.
type RemoteDevice struct {
	DeviceID int64                 `json:"device_id"`
	Bundle   protocol.PreKeyBundle `json:"bundle"`
}

// Bundles foydalanuvchining barcha faol qurilmalari bundle'ini oladi.
func (c *Client) Bundles(ctx context.Context, noorID string) ([]RemoteDevice, error) {
	var out struct {
		Devices []RemoteDevice `json:"devices"`
	}
	if err := c.do(ctx, "GET", "/v1/users/"+url.PathEscape(noorID)+"/prekeys", nil, &out); err != nil {
		return nil, err
	}
	return out.Devices, nil
}

// Send shifrlangan konvertni bitta qurilmaga yuboradi. duplicate=true — Hub oldin qabul qilgan.
func (c *Client) Send(ctx context.Context, toNoorID string, toDevice int64, msgID, groupID string, payload []byte) (duplicate bool, err error) {
	var out struct {
		Duplicate bool `json:"duplicate"`
	}
	err = c.do(ctx, "POST", "/v1/messages", map[string]any{
		"to_noor_id": toNoorID, "to_device_id": toDevice, "client_msg_id": msgID, "group_id": groupID, "payload": payload,
	}, &out)
	return out.Duplicate, err
}

// Inbound — Hub navbatidagi bitta konvert.
type Inbound struct {
	ID             int64  `json:"id"`
	SenderNoorID   string `json:"sender_noor_id"`
	SenderDeviceID int64  `json:"sender_device_id"`
	ClientMsgID    string `json:"client_msg_id"`
	GroupID        string `json:"group_id"`
	Payload        []byte `json:"payload"`
	CreatedAt      string `json:"created_at"`
}

// Fetch id > after bo'lgan konvertlarni oladi (har safar ko'pi bilan 100 ta).
func (c *Client) Fetch(ctx context.Context, after int64) ([]Inbound, error) {
	var out struct {
		Messages []Inbound `json:"messages"`
	}
	if err := c.do(ctx, "GET", fmt.Sprintf("/v1/messages?after=%d", after), nil, &out); err != nil {
		return nil, err
	}
	return out.Messages, nil
}

// Ack qayta ishlangan konvertlarni Hub navbatidan o'chiradi.
func (c *Client) Ack(ctx context.Context, ids []int64) error {
	return c.do(ctx, "POST", "/v1/messages/ack", map[string]any{"ids": ids}, nil)
}

// StorageToken is a Hub-signed capability for the Storage node.
type StorageToken struct {
	Token  string `json:"token"`
	Expiry int64  `json:"expiry"`
}

// RequestStorageToken asks the Hub for a put or get capability token.
// For scope "get", ownerNoorID must be set and the caller must be able to reach that user.
func (c *Client) RequestStorageToken(ctx context.Context, fileID, scope, ownerNoorID string) (StorageToken, error) {
	body := map[string]any{
		"file_id": fileID,
		"scope":   scope,
	}
	if ownerNoorID != "" {
		body["owner_noor_id"] = ownerNoorID
	}
	var out struct {
		OK     bool   `json:"ok"`
		Error  string `json:"error"`
		Token  string `json:"token"`
		Expiry int64  `json:"expiry"`
	}
	if err := c.do(ctx, "POST", "/v1/storage/tokens", body, &out); err != nil {
		return StorageToken{}, err
	}
	if !out.OK || out.Token == "" {
		if out.Error != "" {
			return StorageToken{}, fmt.Errorf("storage token: %s", out.Error)
		}
		return StorageToken{}, fmt.Errorf("storage token: empty response")
	}
	return StorageToken{Token: out.Token, Expiry: out.Expiry}, nil
}
