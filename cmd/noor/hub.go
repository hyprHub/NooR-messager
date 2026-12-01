package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"noor/internal/client"
	"noor/internal/store"
)

func readPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// hubAuth registers or logs in this device with the Hub using the local
// device identity. The private keys never leave the local vault.
func hubAuth(dir, serverURL, username, deviceName string, register bool) error {
	if serverURL == "" || username == "" {
		return errors.New("--server and --username are required")
	}
	c, err := client.New(serverURL)
	if err != nil {
		return err
	}
	if deviceName == "" {
		if h, e := os.Hostname(); e == nil && h != "" {
			deviceName = h
		} else {
			deviceName = "noor-device"
		}
	}
	s, err := store.Open(dir)
	if err != nil {
		return err
	}
	defer s.Close()
	pw, err := readPassword("Password: ")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var sess client.Session
	if register {
		profile, _ := s.Profile()
		sess, err = c.Register(ctx, s.Identity(), username, pw, profile.Name, deviceName)
	} else {
		sess, err = c.Login(ctx, s.Identity(), username, pw, deviceName)
	}
	if err != nil {
		return err
	}
	if err = s.SaveHubSession(store.HubSession{
		ServerURL: serverURL,
		Token:     sess.Token,
		NoorID:    sess.NoorID,
		Username:  username,
		DeviceID:  sess.DeviceID,
	}); err != nil {
		return err
	}
	fmt.Printf("Hub OK\nNOOR ID: %s\nDevice ID: %d\n", sess.NoorID, sess.DeviceID)
	return nil
}
