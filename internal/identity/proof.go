package identity

import (
	"crypto/ed25519"
	"encoding/binary"
	"strconv"
	"strings"
)

const (
	domainRegister = "noor-register-v1"
	domainLogin    = "noor-login-v1"
)

// message builds an unambiguous, domain-separated byte string: each field is
// length-prefixed so fields cannot be shifted into one another.
func message(domain string, fields ...[]byte) []byte {
	out := []byte(domain)
	for _, f := range fields {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		out = append(out, n[:]...)
		out = append(out, f...)
	}
	return out
}

func canon(username string) []byte { return []byte(strings.ToLower(strings.TrimSpace(username))) }

func registerMessage(username string, sign, exch []byte, deviceName string) []byte {
	return message(domainRegister, canon(username), sign, exch, []byte(deviceName))
}

func loginMessage(username string, sign, exch []byte, ts int64) []byte {
	return message(domainLogin, canon(username), sign, exch, []byte(strconv.FormatInt(ts, 10)))
}

// SignRegister proves possession of the device signing key at registration.
func (i *Identity) SignRegister(username, deviceName string) []byte {
	return ed25519.Sign(i.SigningPrivate, registerMessage(username, i.SigningPublic, i.ExchangePublic.Bytes(), deviceName))
}

// SignLogin proves possession of the device signing key at login.
func (i *Identity) SignLogin(username string, ts int64) []byte {
	return ed25519.Sign(i.SigningPrivate, loginMessage(username, i.SigningPublic, i.ExchangePublic.Bytes(), ts))
}

func VerifyRegister(sign, exch []byte, username, deviceName string, sig []byte) bool {
	return validKeys(sign, exch) && ed25519.Verify(sign, registerMessage(username, sign, exch, deviceName), sig)
}

func VerifyLogin(sign, exch []byte, username string, ts int64, sig []byte) bool {
	return validKeys(sign, exch) && ed25519.Verify(sign, loginMessage(username, sign, exch, ts), sig)
}

func validKeys(sign, exch []byte) bool {
	return len(sign) == ed25519.PublicKeySize && len(exch) == 32
}
