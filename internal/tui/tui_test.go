package tui

import (
	"context"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"noor/internal/config"
	"noor/internal/node"
)

func TestAllScreensRenderAndNavigate(t *testing.T) {
	ctx := context.Background()
	cfg := config.Defaults()
	cfg.Network.ListenAddrs = []string{"/ip4/127.0.0.1/tcp/0"}
	cfg.Network.EnableMDNS = false
	cfg.Network.EnableDHT = false
	cfg.Security.UseOSKeystore = false

	n, err := node.Open(ctx, t.TempDir(), cfg, "tui-test-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()

	m := New(n, ScreenWelcome)
	screens := []Screen{
		ScreenWelcome, ScreenIdentitySetup, ScreenUnlock, ScreenDashboard,
		ScreenConversations, ScreenChat, ScreenContacts, ScreenDevices,
		ScreenPeerNetwork, ScreenRelayStatus, ScreenMessageQueue,
		ScreenSecurity, ScreenSettings, ScreenDiagnostics, ScreenHelp,
	}
	for _, sc := range screens {
		m.screen = sc
		out := m.View()
		if !strings.Contains(out, "NOOR") {
			t.Fatalf("screen %d did not render NOOR header", sc)
		}
	}

	// Test Tab navigation
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyTab})
	um := updated.(Model)
	if um.screen == m.screen {
		t.Fatal("expected Tab to switch screen")
	}
}
