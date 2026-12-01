package tui

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"noor/internal/network"
	"noor/internal/node"
	"noor/internal/queue"
)

var (
	titleStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#A78BFA"))
	dimStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("#94A3B8"))
	selectedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#C4B5FD")).Bold(true)
	goodStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#34D399"))
	warnStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#FBBF24"))
	errStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("#F87171"))
	boxStyle      = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("#475569")).Padding(1, 2)
)

// Screen identifies each of the 15 NOOR TUI screens.
type Screen int

const (
	ScreenWelcome Screen = iota
	ScreenIdentitySetup
	ScreenUnlock
	ScreenDashboard
	ScreenConversations
	ScreenChat
	ScreenContacts
	ScreenDevices
	ScreenPeerNetwork
	ScreenRelayStatus
	ScreenMessageQueue
	ScreenSecurity
	ScreenSettings
	ScreenDiagnostics
	ScreenHelp
)

var navItems = []struct {
	Title  string
	Screen Screen
}{
	{"Dashboard", ScreenDashboard},
	{"Conversations", ScreenConversations},
	{"Contacts", ScreenContacts},
	{"Peer Network", ScreenPeerNetwork},
	{"Relay Status", ScreenRelayStatus},
	{"Message Queue", ScreenMessageQueue},
	{"Devices", ScreenDevices},
	{"Security Settings", ScreenSecurity},
	{"Application Settings", ScreenSettings},
	{"Diagnostics", ScreenDiagnostics},
	{"Identity Setup", ScreenIdentitySetup},
	{"Help", ScreenHelp},
}

type refreshMsg struct {
	status   node.StatusSnapshot
	convs    []node.Conversation
	contacts []node.Contact
	devices  []node.DeviceRecord
	peers    []network.PeerStats
	outbox   []queue.OutboxItem
	diag     string
	err      error
}

type chatRefreshMsg struct {
	msgs []node.MessageView
	err  error
}

type actionDoneMsg struct {
	statusText string
	err        error
}

type tickMsg time.Time

// Model is the Bubble Tea model for NOOR's 15-screen P2P terminal UI.
type Model struct {
	node         *node.Node
	screen       Screen
	width        int
	height       int
	navIndex     int
	listIndex    int
	chatOffset   int
	activeConvID string
	activePeerID string
	activeTitle  string

	status   node.StatusSnapshot
	convs    []node.Conversation
	contacts []node.Contact
	devices  []node.DeviceRecord
	peers    []network.PeerStats
	outbox   []queue.OutboxItem
	messages []node.MessageView
	diag     string

	inputMode   bool
	inputLabel  string
	inputAction string
	inputBuf    string
	targetMsgID string

	statusText string
	errorText  string
}

// New creates a TUI Model bound to a live NOOR Node.
func New(n *node.Node, startScreen Screen) Model {
	return Model{
		node:   n,
		screen: startScreen,
		width:  100,
		height: 30,
	}
}

func (m Model) Init() tea.Cmd {
	return tea.Batch(m.cmdRefresh(), tickCmd())
}

func tickCmd() tea.Cmd {
	return tea.Tick(3*time.Second, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (m Model) cmdRefresh() tea.Cmd {
	n := m.node
	if n == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		st := n.Status(ctx)
		convs, _ := n.ListConversations(ctx)
		contacts, _ := n.ListContacts(ctx)
		devices, _ := n.ListDevices(ctx)
		outbox, _ := n.ListOutbox(ctx, 30)
		diag, _ := n.DiagnosticsReport(ctx)
		return refreshMsg{
			status:   st,
			convs:    convs,
			contacts: contacts,
			devices:  devices,
			peers:    n.Peers(),
			outbox:   outbox,
			diag:     diag,
		}
	}
}

func (m Model) cmdLoadChat(convID string, offset int) tea.Cmd {
	n := m.node
	if n == nil || convID == "" {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		msgs, err := n.ListMessages(ctx, convID, 25, offset)
		return chatRefreshMsg{msgs: msgs, err: err}
	}
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tickMsg:
		if m.screen == ScreenChat && m.activeConvID != "" {
			return m, tea.Batch(m.cmdRefresh(), m.cmdLoadChat(m.activeConvID, m.chatOffset), tickCmd())
		}
		return m, tea.Batch(m.cmdRefresh(), tickCmd())

	case refreshMsg:
		if msg.err != nil {
			m.errorText = msg.err.Error()
		} else {
			m.status = msg.status
			m.convs = msg.convs
			m.contacts = msg.contacts
			m.devices = msg.devices
			m.peers = msg.peers
			m.outbox = msg.outbox
			m.diag = msg.diag
		}
		return m, nil

	case chatRefreshMsg:
		if msg.err != nil {
			m.errorText = msg.err.Error()
		} else {
			m.messages = msg.msgs
		}
		return m, nil

	case actionDoneMsg:
		if msg.err != nil {
			m.errorText = msg.err.Error()
		} else {
			m.statusText = msg.statusText
			m.errorText = ""
		}
		if m.screen == ScreenChat && m.activeConvID != "" {
			return m, tea.Batch(m.cmdRefresh(), m.cmdLoadChat(m.activeConvID, m.chatOffset))
		}
		return m, m.cmdRefresh()

	case tea.KeyMsg:
		if m.inputMode {
			return m.handleInputKey(msg)
		}
		return m.handleKey(msg)
	}
	return m, nil
}

func (m Model) handleInputKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.inputMode = false
		m.inputBuf = ""
		return m, nil
	case tea.KeyBackspace:
		if len(m.inputBuf) > 0 {
			m.inputBuf = m.inputBuf[:len(m.inputBuf)-1]
		}
		return m, nil
	case tea.KeyEnter:
		val := strings.TrimSpace(m.inputBuf)
		act := m.inputAction
		m.inputMode = false
		m.inputBuf = ""
		return m.executeInputAction(act, val)
	default:
		if len(msg.Runes) > 0 {
			m.inputBuf += string(msg.Runes)
		}
		return m, nil
	}
}

func (m Model) executeInputAction(action, val string) (tea.Model, tea.Cmd) {
	n := m.node
	if n == nil || val == "" {
		return m, nil
	}
	switch action {
	case "send_msg":
		convID := m.activeConvID
		recID := m.activePeerID
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := n.SendMessage(ctx, convID, recID, val)
			return actionDoneMsg{statusText: "Message queued/sent", err: err}
		}
	case "edit_msg":
		convID := m.activeConvID
		targetID := m.targetMsgID
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err := n.EditMessage(ctx, convID, targetID, val)
			return actionDoneMsg{statusText: "Message edited", err: err}
		}
	case "react_msg":
		convID := m.activeConvID
		targetID := m.targetMsgID
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err := n.AddReaction(ctx, convID, targetID, val)
			return actionDoneMsg{statusText: "Reaction added", err: err}
		}
	case "search_msg":
		convID := m.activeConvID
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			res, err := n.SearchMessages(ctx, convID, val, 25)
			return chatRefreshMsg{msgs: res, err: err}
		}
	case "add_contact":
		// Format: NOOR-ID|DisplayName|PeerID|ExchangePubHex
		parts := strings.Split(val, "|")
		if len(parts) < 2 {
			m.errorText = "Format: NOOR-ID|DisplayName|PeerID|ExchangePubHex"
			return m, nil
		}
		noorID := strings.TrimSpace(parts[0])
		name := strings.TrimSpace(parts[1])
		var peerID string
		var exchPub []byte
		if len(parts) >= 3 {
			peerID = strings.TrimSpace(parts[2])
		}
		if len(parts) >= 4 {
			exchPub, _ = hex.DecodeString(strings.TrimSpace(parts[3]))
		}
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err := n.AddContact(ctx, noorID, name, peerID, nil, exchPub)
			return actionDoneMsg{statusText: "Contact saved: " + name, err: err}
		}
	case "connect_peer":
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			pid, err := n.ConnectPeer(ctx, val)
			return actionDoneMsg{statusText: "Connected: " + pid, err: err}
		}
	case "rename_device":
		return m, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err := n.RenameLocalDevice(ctx, val)
			return actionDoneMsg{statusText: "Device renamed", err: err}
		}
	}
	return m, nil
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c":
		return m, tea.Quit
	case "q":
		if m.screen == ScreenDashboard || m.screen == ScreenWelcome {
			return m, tea.Quit
		}
		m.screen = ScreenDashboard
		m.listIndex = 0
		return m, nil
	case "esc":
		if m.screen == ScreenChat {
			m.screen = ScreenConversations
		} else {
			m.screen = ScreenDashboard
		}
		m.listIndex = 0
		return m, nil
	case "tab":
		m.navIndex = (m.navIndex + 1) % len(navItems)
		m.screen = navItems[m.navIndex].Screen
		m.listIndex = 0
		return m, nil
	case "up", "k":
		if m.listIndex > 0 {
			m.listIndex--
		}
		return m, nil
	case "down", "j":
		m.listIndex++
		return m, nil
	case "enter":
		if m.screen == ScreenWelcome || m.screen == ScreenUnlock {
			m.screen = ScreenDashboard
			return m, m.cmdRefresh()
		}
		if m.screen == ScreenConversations && len(m.convs) > 0 {
			idx := min(m.listIndex, len(m.convs)-1)
			c := m.convs[idx]
			m.activeConvID = c.ID
			m.activeTitle = c.Title
			m.chatOffset = 0
			m.screen = ScreenChat
			return m, m.cmdLoadChat(c.ID, 0)
		}
		if m.screen == ScreenContacts && len(m.contacts) > 0 {
			idx := min(m.listIndex, len(m.contacts)-1)
			ct := m.contacts[idx]
			convID := "dm-" + ct.NoorID
			m.activeConvID = convID
			m.activePeerID = ct.NoorID
			m.activeTitle = ct.DisplayName
			m.screen = ScreenChat
			n := m.node
			return m, func() tea.Msg {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = n.CreateConversation(ctx, convID, "direct", ct.DisplayName, []string{ct.NoorID})
				msgs, err := n.ListMessages(ctx, convID, 25, 0)
				return chatRefreshMsg{msgs: msgs, err: err}
			}
		}
		if m.screen == ScreenChat {
			m.inputMode = true
			m.inputAction = "send_msg"
			m.inputLabel = "Send message: "
			return m, nil
		}
	case "a":
		if m.screen == ScreenContacts {
			m.inputMode = true
			m.inputAction = "add_contact"
			m.inputLabel = "Add contact (NOOR-ID|Name|PeerID|ExchHex): "
			return m, nil
		}
	case "c":
		if m.screen == ScreenPeerNetwork {
			m.inputMode = true
			m.inputAction = "connect_peer"
			m.inputLabel = "Connect multiaddr (/ip4/.../p2p/...): "
			return m, nil
		}
	case "r":
		if m.screen == ScreenDevices {
			m.inputMode = true
			m.inputAction = "rename_device"
			m.inputLabel = "New device name: "
			return m, nil
		}
		if m.screen == ScreenChat && len(m.messages) > 0 {
			idx := min(m.listIndex, len(m.messages)-1)
			m.targetMsgID = m.messages[idx].MessageID
			m.inputMode = true
			m.inputAction = "react_msg"
			m.inputLabel = "Reaction emoji: "
			return m, nil
		}
	case "e":
		if m.screen == ScreenChat && len(m.messages) > 0 {
			idx := min(m.listIndex, len(m.messages)-1)
			m.targetMsgID = m.messages[idx].MessageID
			m.inputMode = true
			m.inputAction = "edit_msg"
			m.inputLabel = "Edit message: "
			return m, nil
		}
	case "d":
		if m.screen == ScreenChat && len(m.messages) > 0 {
			idx := min(m.listIndex, len(m.messages)-1)
			target := m.messages[idx].MessageID
			convID := m.activeConvID
			n := m.node
			return m, func() tea.Msg {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				err := n.DeleteMessage(ctx, convID, target)
				return actionDoneMsg{statusText: "Message deleted", err: err}
			}
		}
	case "/":
		if m.screen == ScreenChat {
			m.inputMode = true
			m.inputAction = "search_msg"
			m.inputLabel = "Search messages: "
			return m, nil
		}
	case "n":
		if m.screen == ScreenChat && m.activeConvID != "" {
			m.chatOffset += 25
			return m, m.cmdLoadChat(m.activeConvID, m.chatOffset)
		}
	case "p":
		if m.screen == ScreenChat && m.chatOffset >= 25 {
			m.chatOffset -= 25
			return m, m.cmdLoadChat(m.activeConvID, m.chatOffset)
		}
	case "f":
		if m.screen == ScreenMessageQueue && m.node != nil {
			n := m.node
			return m, func() tea.Msg {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				n.FlushOutbox(ctx)
				return actionDoneMsg{statusText: "Outbox flush triggered"}
			}
		}
	case "?":
		m.screen = ScreenHelp
		return m, nil
	}
	return m, nil
}

func (m Model) View() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("NOOR — Decentralized P2P Encrypted Messenger"))
	b.WriteString("  " + dimStyle.Render("[Tab: Switch Screen | ?: Help | q: Quit]"))
	b.WriteString("\n")

	// Compact navigation bar
	var tabs []string
	for _, it := range navItems {
		if it.Screen == m.screen {
			tabs = append(tabs, selectedStyle.Render("["+it.Title+"]"))
		} else {
			tabs = append(tabs, dimStyle.Render(it.Title))
		}
	}
	b.WriteString(strings.Join(tabs, " · "))
	b.WriteString("\n\n")

	var body string
	switch m.screen {
	case ScreenWelcome:
		body = "Welcome to NOOR.\n\nPress Enter to open the Dashboard."
	case ScreenIdentitySetup:
		body = fmt.Sprintf("Identity Setup\n\nNOOR ID:     %s\nDevice ID:   %s\nFingerprint: %s", m.status.NoorID, m.status.DeviceID, m.status.Fingerprint)
	case ScreenUnlock:
		body = "Vault Unlock\n\nKeystore unlocked. Press Enter to continue."
	case ScreenDashboard:
		netState := warnStyle.Render("OFFLINE")
		if m.status.Online {
			netState = goodStyle.Render("ONLINE")
		}
		body = fmt.Sprintf(
			"NOOR ID:         %s\nDevice:          %s (%s)\nNetwork:         %s (Connected Peers: %d)\nPeer ID:         %s\nPending Outbox:  %d\nRelay Queue:     %d items (%d / %d bytes)\nFingerprint:     %s",
			m.status.NoorID, m.status.DeviceName, m.status.DeviceID,
			netState, m.status.ConnectedPeers, m.status.PeerID,
			m.status.OutboxQueued, m.status.RelayStored, m.status.RelayBytes, m.status.RelayMaxBytes,
			m.status.Fingerprint,
		)
	case ScreenConversations:
		if len(m.convs) == 0 {
			body = "No conversations yet. Go to Contacts (Tab) and press Enter on a contact to start chatting."
		} else {
			var lines []string
			for i, c := range m.convs {
				prefix := "  "
				if i == min(m.listIndex, len(m.convs)-1) {
					prefix = "> "
				}
				lines = append(lines, fmt.Sprintf("%s%s (%s)", prefix, c.Title, c.Kind))
			}
			body = strings.Join(lines, "\n")
		}
	case ScreenChat:
		var lines []string
		lines = append(lines, fmt.Sprintf("Chat: %s  [Enter: Send | e: Edit | d: Delete | r: React | /: Search | n/p: Page]", m.activeTitle))
		lines = append(lines, strings.Repeat("-", 60))
		if len(m.messages) == 0 {
			lines = append(lines, dimStyle.Render("(No messages yet)"))
		}
		for i, mv := range m.messages {
			prefix := "  "
			if i == min(m.listIndex, len(m.messages)-1) {
				prefix = "> "
			}
			ed := ""
			if mv.Edited {
				ed = " (edited)"
			}
			lines = append(lines, fmt.Sprintf("%s[%s] %s: %s%s  (%s)", prefix, time.Unix(mv.WallTS, 0).Format("15:04"), mv.AuthorID, mv.Body, ed, mv.DeliveryStatus))
		}
		body = strings.Join(lines, "\n")
	case ScreenContacts:
		var lines []string
		lines = append(lines, "Contacts  [a: Add Contact | Enter: Open Chat]")
		for i, ct := range m.contacts {
			prefix := "  "
			if i == min(m.listIndex, len(m.contacts)-1) {
				prefix = "> "
			}
			lines = append(lines, fmt.Sprintf("%s%s (%s) peer=%s", prefix, ct.DisplayName, ct.NoorID, ct.PeerID))
		}
		body = strings.Join(lines, "\n")
	case ScreenDevices:
		var lines []string
		lines = append(lines, "Devices  [r: Rename Local Device]")
		for _, d := range m.devices {
			tag := ""
			if d.IsLocal {
				tag = " [THIS DEVICE]"
			}
			if d.Revoked {
				tag += " [REVOKED]"
			}
			lines = append(lines, fmt.Sprintf("- %s (%s)%s", d.DeviceName, d.DeviceID, tag))
		}
		body = strings.Join(lines, "\n")
	case ScreenPeerNetwork:
		var lines []string
		lines = append(lines, fmt.Sprintf("Peer Network  [c: Connect Multiaddr]  Listen: %v", m.status.ListenAddrs))
		for _, p := range m.peers {
			lines = append(lines, fmt.Sprintf("- %s (rep=%d, addrs=%d)", p.PeerID, p.Reputation, len(p.Addrs)))
		}
		body = strings.Join(lines, "\n")
	case ScreenRelayStatus:
		body = fmt.Sprintf("Relay Status\n\nStored Envelopes: %d\nStorage Used:     %d / %d bytes", m.status.RelayStored, m.status.RelayBytes, m.status.RelayMaxBytes)
	case ScreenMessageQueue:
		var lines []string
		lines = append(lines, "Message Queue (Outbox)  [f: Flush Now]")
		for _, it := range m.outbox {
			lines = append(lines, fmt.Sprintf("- %s -> %s [%s] retries=%d err=%s", it.MessageID[:min(8, len(it.MessageID))], it.RecipientID, it.Status, it.RetryCount, it.LastError))
		}
		body = strings.Join(lines, "\n")
	case ScreenSecurity:
		body = fmt.Sprintf("Security Settings\n\nFingerprint: %s\nE2EE:        X25519 + HKDF-SHA256 + XChaCha20-Poly1305 + Ed25519\nKeystore:    Unlocked=%v", m.status.Fingerprint, m.status.Unlocked)
	case ScreenSettings:
		body = "Application Settings\n\nmDNS Discovery: enabled\nKademlia DHT:   enabled\nRelay Service:  enabled"
	case ScreenDiagnostics:
		body = "Diagnostics\n\n" + m.diag
	case ScreenHelp:
		body = "Help & Keyboard Shortcuts\n\nTab: Next screen\nj/k or Up/Down: Navigate\nEnter: Open / Send message\na: Add contact\nc: Connect peer multiaddr\nr: Rename device / React to message\ne: Edit message | d: Delete message | /: Search\nf: Flush outbox\nEsc: Back | q: Quit"
	}

	b.WriteString(boxStyle.Render(body))
	b.WriteString("\n")
	if m.inputMode {
		b.WriteString(selectedStyle.Render(m.inputLabel + m.inputBuf + "_"))
		b.WriteString("\n")
	}
	if m.errorText != "" {
		b.WriteString(errStyle.Render("Error: " + m.errorText))
		b.WriteString("\n")
	} else if m.statusText != "" {
		b.WriteString(goodStyle.Render("Status: " + m.statusText))
		b.WriteString("\n")
	}
	return b.String()
}
