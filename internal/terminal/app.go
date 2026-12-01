package terminal

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"noor/internal/store"
)

var (
	titleStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#A78BFA"))
	dimStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("#94A3B8"))
	selectedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#C4B5FD")).Bold(true)
	goodStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#34D399"))
	warnStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#FBBF24"))
	boxStyle      = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("#475569")).Padding(1, 2)
)

type screen int

const (
	screenMenu screen = iota
	screenList
	screenChat
	screenInput
)

type model struct {
	store                 *store.Store
	width, height         int
	screen                screen
	menuIndex, selected   int
	page                  string
	items                 []string
	contacts              []store.Contact
	conversations         []store.Conversation
	files                 []store.File
	devices               []store.Device
	messages              []store.Message
	activeConversation    int64
	activeTitle           string
	input, prompt, action string
	errorText, statusText string
	profile               store.Profile
}

var menuItems = []string{
	"Dashboard",
	"Private messages",
	"Group conversations",
	"Contacts",
	"Files",
	"Devices",
	"Security",
	"Backup",
	"Settings",
	"Help",
	"Exit",
}

func New(s *store.Store) tea.Model {
	m := model{store: s, screen: screenMenu}
	m.refreshProfile()
	return m
}
func (m *model) refreshProfile() {
	if m.store != nil {
		p, err := m.store.Profile()
		if err == nil {
			m.profile = p
		}
	}
}
func (m model) Init() tea.Cmd { return nil }

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = v.Width, v.Height
	case tea.KeyMsg:
		if m.screen == screenInput {
			return m.updateInput(v)
		}
		key := v.String()
		if key == "ctrl+c" {
			return m, tea.Quit
		}
		if m.errorText != "" {
			m.errorText = ""
		}
		if m.screen == screenMenu {
			switch key {
			case "q":
				return m, tea.Quit
			case "up", "k":
				if m.menuIndex > 0 {
					m.menuIndex--
				}
			case "down", "j":
				if m.menuIndex < len(menuItems)-1 {
					m.menuIndex++
				}
			case "enter":
				cmd := m.openMenu()
				return m, cmd
			}
			return m, nil
		}
		if m.screen == screenChat {
			switch key {
			case "q", "esc", "backspace":
				m.screen = screenList
				m.refreshPage()
				return m, nil
			case "m", "enter":
				m.beginInput("message", "Write message (Enter to save)")
				return m, nil
			case "up", "k":
				if m.selected > 0 {
					m.selected--
				}
			case "down", "j":
				if m.selected < len(m.messages)-1 {
					m.selected++
				}
			case "h":
				m.screen = screenMenu
				return m, nil
			}
			return m, nil
		}
		if m.screen == screenList {
			switch key {
			case "q", "esc":
				m.screen = screenMenu
				m.errorText = ""
				return m, nil
			case "up", "k":
				if m.selected > 0 {
					m.selected--
				}
			case "down", "j":
				if m.selected < len(m.items)-1 {
					m.selected++
				}
			case "enter":
				return m.selectItem()
			case "a":
				if m.page == "Contacts" {
					m.beginInput("contact", "Add contact: NOOR-ID|Display name")
				}
			case "n":
				if m.page == "Private messages" {
					m.beginInput("private", "Start chat: enter contact NOOR ID")
				} else if m.page == "Group conversations" {
					m.beginInput("group", "New group name")
				}
			case "d":
				if m.page == "Contacts" {
					m.deleteSelectedContact()
				} else if m.page == "Files" {
					m.deleteSelectedFile()
				}
			case "i":
				if m.page == "Files" {
					m.beginInput("file-import", "File path to import (max 100 MiB)")
				}
			case "e":
				if m.page == "Files" {
					m.beginInput("file-export", "Export destination path (blank = original name)")
				}
			case "r":
				if m.page == "Devices" {
					m.beginInput("device-rename", "New name for this device")
				}
			case "p":
				if m.page == "Settings" {
					m.beginInput("profile-name", "New display name")
				}
			case "s":
				if m.page == "Settings" {
					m.beginInput("server-url", "Server URL (saved for future connection)")
				}
			case "b":
				if m.page == "Backup" {
					m.beginInput("backup-path", "Backup file path (unprotected archive)")
				}
			case "?":
				m.page = "Help"
				m.screen = screenList
				m.selected = 0
				m.refreshPage()
				return m, nil
			case "tab":
				m.screen = screenMenu
				return m, nil
			}
		}
	}
	return m, nil
}

func (m *model) openMenu() tea.Cmd {
	item := menuItems[m.menuIndex]
	if item == "Exit" {
		return tea.Quit
	}
	m.page = item
	m.screen = screenList
	m.selected = 0
	m.errorText = ""
	m.statusText = ""
	m.refreshPage()
	return nil
}
func (m *model) refreshPage() {
	m.items = nil
	var err error
	switch m.page {
	case "Private messages":
		m.conversations, err = m.store.Conversations("private")
		for _, c := range m.conversations {
			m.items = append(m.items, c.Title)
		}
	case "Group conversations":
		m.conversations, err = m.store.Conversations("group")
		for _, c := range m.conversations {
			m.items = append(m.items, c.Title)
		}
	case "Contacts":
		m.contacts, err = m.store.Contacts()
		for _, c := range m.contacts {
			m.items = append(m.items, fmt.Sprintf("%s  ·  %s", c.Name, c.NoorID))
		}
	case "Dashboard":
		m.refreshProfile()
		serverURL, _ := m.store.Setting("server_url")
		if serverURL == "" {
			serverURL = "(not configured)"
		}
		hubStatus := "offline (no saved session)"
		if hs, ok, _ := m.store.LoadHubSession(); ok {
			hubStatus = "session saved · " + hs.Username + " · device " + fmt.Sprintf("%d", hs.DeviceID)
		}
		contacts, _ := m.store.Contacts()
		priv, _ := m.store.Conversations("private")
		groups, _ := m.store.Conversations("group")
		files, _ := m.store.Files()
		devices, _ := m.store.Devices()
		m.items = []string{
			"NOOR ID: " + m.profile.NoorID,
			"Display name: " + m.profile.Name,
			"Fingerprint: " + short(m.store.Fingerprint(), 24),
			"Hub URL: " + serverURL,
			"Hub status: " + hubStatus,
			fmt.Sprintf("Contacts: %d", len(contacts)),
			fmt.Sprintf("Private chats: %d", len(priv)),
			fmt.Sprintf("Groups: %d", len(groups)),
			fmt.Sprintf("Local files: %d", len(files)),
			fmt.Sprintf("Devices: %d", len(devices)),
			"Data: " + m.store.Dir,
			"CLI: noor -login -server URL -username NAME · Settings: s server URL",
			"↑↓ navigate · Enter open · ? help · Ctrl+C quit",
		}
	case "Files":
		m.files, err = m.store.Files()
		for _, f := range m.files {
			m.items = append(m.items, fmt.Sprintf("%s  ·  %s", f.Name, formatBytes(f.Size)))
		}
	case "Devices":
		m.items = append(m.items, "Local device list · remote multi-device managed via Hub")
		m.devices, err = m.store.Devices()
		for _, d := range m.devices {
			state := "revoked"
			if d.Active {
				state = "active"
			}
			m.items = append(m.items, fmt.Sprintf("%s  ·  %s  ·  %s", d.Name, state, short(d.Fingerprint, 16)))
		}
	case "Security":
		m.items = []string{
			"At-rest messages: XChaCha20-Poly1305",
			"At-rest files: XChaCha20-Poly1305",
			"Password hash: Argon2id",
			"Identity: Ed25519 + X25519",
			"Transport (planned): TLS 1.3",
			"E2EE session: Double Ratchet + X3DH",
			"Storage tokens: Hub-signed Ed25519",
			"Fingerprint: " + short(m.store.Fingerprint(), 32),
			"Master key: local master.key (mode 0600)",
		}
	case "Backup":
		m.items = []string{
			"Create unprotected backup (CLI: noor -backup PATH)",
			"Create password-protected backup (CLI: noor -backup PATH -backup-pass)",
			"Restore unprotected (CLI: noor -restore PATH)",
			"Restore protected (CLI: noor -restore PATH -restore-pass)",
			"Backups include: SQLite snapshot, master.key, identity, encrypted files",
			"Protected format: Argon2id + XChaCha20-Poly1305, MANIFEST.sha256",
			"Never share unprotected backups — they contain the vault key",
			"b — set backup path and create unprotected archive",
		}
	case "Settings":
		var serverURL string
		serverURL, err = m.store.Setting("server_url")
		if serverURL == "" {
			serverURL = "(not configured)"
		}
		m.refreshProfile()
		m.items = []string{
			"Display name: " + m.profile.Name,
			"NOOR ID: " + m.profile.NoorID,
			"Server URL: " + serverURL,
			"Data directory: " + m.store.Dir,
			"p — rename profile · s — set server URL",
		}
	case "Help":
		m.items = []string{
			"Navigation: ↑/↓ or j/k · Enter select · Esc back · Tab menu",
			"/ — search (placeholder) · ? — this help · Ctrl+C quit",
			"Contacts: a add · d delete · Enter open private chat",
			"Chats: n new · Enter open · m message",
			"Files: i import · e export · d delete",
			"Devices: r rename this device",
			"Backup: use CLI flags for full archive create/restore",
			"Security: local at-rest crypto is active; Hub E2EE via protocol package",
			"Docs: README.md · docs/CRYPTO.md · docs/TRANSFER.md · docs/PHASE8_9.md",
		}
	}
	if err != nil {
		m.errorText = fmt.Sprintf("load %s: %v", m.page, err)
	}
	if m.selected >= len(m.items) {
		m.selected = len(m.items) - 1
	}
	if m.selected < 0 {
		m.selected = 0
	}
}

func (m model) selectItem() (tea.Model, tea.Cmd) {
	if m.selected < 0 || m.selected >= len(m.items) {
		return m, nil
	}
	switch m.page {
	case "Private messages", "Group conversations":
		c := m.conversations[m.selected]
		m.openConversation(c)
		return m, nil
	case "Contacts":
		c := m.contacts[m.selected]
		id, err := m.store.CreatePrivate(c.NoorID)
		if err != nil {
			m.errorText = err.Error()
			return m, nil
		}
		m.openConversation(store.Conversation{ID: id, Kind: "private", Title: c.Name})
		return m, nil
	case "Files":
		f := m.files[m.selected]
		m.statusText = fmt.Sprintf("Selected: %s | SHA-256: %s", f.Name, f.Hash)
		return m, nil
	}
	return m, nil
}
func (m *model) openConversation(c store.Conversation) {
	m.activeConversation = c.ID
	m.activeTitle = c.Title
	var err error
	m.messages, err = m.store.Messages(c.ID)
	m.screen = screenChat
	m.selected = len(m.messages) - 1
	m.errorText = ""
	if err != nil {
		m.errorText = "load conversation: " + err.Error()
	}
}
func (m *model) beginInput(action, prompt string) {
	m.action = action
	m.prompt = prompt
	m.input = ""
	m.screen = screenInput
	m.errorText = ""
}
func (m model) updateInput(v tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := v.String()
	switch key {
	case "esc":
		m.screen = screenList
		m.input = ""
		return m, nil
	case "enter":
		m.submitInput()
		return m, nil
	case "backspace", "ctrl+h":
		if len(m.input) > 0 {
			r := []rune(m.input)
			m.input = string(r[:len(r)-1])
		}
		return m, nil
	case "ctrl+u":
		m.input = ""
		return m, nil
	case "ctrl+c":
		return m, tea.Quit
	}
	if len(v.Runes) > 0 {
		m.input += string(v.Runes)
	} else if len(key) == 1 && key != "\n" {
		m.input += key
	}
	if len(m.input) > 4096 {
		m.input = string([]rune(m.input)[:4096])
	}
	return m, nil
}
func (m *model) submitInput() {
	value := strings.TrimSpace(m.input)
	var err error
	switch m.action {
	case "contact":
		parts := strings.SplitN(value, "|", 2)
		if len(parts) != 2 {
			err = fmt.Errorf("format: NOOR-ID|Display name")
		} else {
			err = m.store.AddContact(parts[0], parts[1])
		}
	case "private":
		id, e := m.store.CreatePrivate(value)
		if e != nil {
			err = e
		} else {
			m.refreshPage()
			for _, c := range m.conversations {
				if c.ID == id {
					m.openConversation(c)
					return
				}
			}
		}
	case "group":
		var id int64
		id, err = m.store.CreateGroup(value)
		if err == nil {
			m.refreshPage()
			for _, c := range m.conversations {
				if c.ID == id {
					m.openConversation(c)
					return
				}
			}
		}
	case "message":
		err = m.store.AddMessage(m.activeConversation, value)
		if err == nil {
			m.messages, _ = m.store.Messages(m.activeConversation)
			m.selected = len(m.messages) - 1
			m.screen = screenChat
			return
		}
	case "file-import":
		err = m.store.ImportFile(value)
	case "file-export":
		if m.selected < 0 || m.selected >= len(m.files) {
			err = fmt.Errorf("select a file first")
		} else {
			err = m.store.ExportFile(m.files[m.selected].ID, value)
		}
	case "device-rename":
		err = m.store.RenameDevice(value)
	case "profile-name":
		err = m.store.UpdateProfile(value)
		m.refreshProfile()
	case "server-url":
		err = validateServerURL(value)
		if err == nil {
			err = m.store.SetSetting("server_url", value)
		}
	case "backup-path":
		if value == "" {
			err = fmt.Errorf("backup path required")
		} else {
			err = m.store.BackupTo(value)
			if err == nil {
				m.statusText = "Backup created: " + value
			}
		}
	}
	m.screen = screenList
	m.input = ""
	m.action = ""
	m.statusText = ""
	m.refreshPage()
	if err != nil {
		m.errorText = err.Error()
	} else {
		m.statusText = "Saved successfully"
	}
}
func (m *model) deleteSelectedContact() {
	if m.selected < 0 || m.selected >= len(m.contacts) {
		m.errorText = "select a contact first"
		return
	}
	err := m.store.DeleteContact(m.contacts[m.selected].ID)
	if err != nil {
		m.errorText = err.Error()
	} else {
		m.statusText = "Contact deleted"
	}
	m.refreshPage()
}
func (m *model) deleteSelectedFile() {
	if m.selected < 0 || m.selected >= len(m.files) {
		m.errorText = "select a file first"
		return
	}
	err := m.store.DeleteFile(m.files[m.selected].ID)
	if err != nil {
		m.errorText = err.Error()
	} else {
		m.statusText = "File deleted"
	}
	m.refreshPage()
}

func (m model) View() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("NOOR"))
	b.WriteString("  " + dimStyle.Render("Secure terminal messenger · v0.10.0") + "\n")
	b.WriteString(dimStyle.Render(fmt.Sprintf("%s  ·  %s", m.profile.Name, m.profile.NoorID)) + "\n\n")
	switch m.screen {
	case screenMenu:
		b.WriteString("Private communication workspace\n")
		b.WriteString(warnStyle.Render("Local vault + Hub client · E2EE protocol ready · TUI Phase 11") + "\n\n")
		for i, item := range menuItems {
			if i == m.menuIndex {
				b.WriteString(selectedStyle.Render("  › " + item))
			} else {
				b.WriteString("    " + item)
			}
			b.WriteByte('\n')
		}
		b.WriteString("\n" + dimStyle.Render("↑/↓ Navigate  ·  Enter Open  ·  q Quit"))
	case screenInput:
		b.WriteString(selectedStyle.Render(m.prompt) + "\n\n")
		b.WriteString(boxStyle.Render(m.input + "▌"))
		b.WriteString("\n\n" + dimStyle.Render("Enter Save  ·  Esc Cancel  ·  Ctrl+U Clear"))
	case screenChat:
		b.WriteString(selectedStyle.Render("‹ "+m.activeTitle) + "\n")
		b.WriteString(dimStyle.Render("Local encrypted journal · messages are not delivered over a network yet") + "\n\n")
		if len(m.messages) == 0 {
			b.WriteString(dimStyle.Render("No messages yet. Press m or Enter to write the first message.\n"))
		}
		start := 0
		if len(m.messages) > 12 {
			start = len(m.messages) - 12
		}
		for _, msg := range m.messages[start:] {
			b.WriteString(goodStyle.Render(msg.Sender) + "  " + dimStyle.Render(msg.Created) + "\n")
			b.WriteString(wrapText(msg.Body, 72) + "\n\n")
		}
		b.WriteString("\n" + dimStyle.Render("m/Enter Write message  ·  Esc Back  ·  q Back"))
	default:
		b.WriteString(selectedStyle.Render("‹ "+m.page) + "\n\n")
		if len(m.items) == 0 {
			b.WriteString(dimStyle.Render(emptyMessage(m.page)) + "\n\n")
		}
		for i, item := range m.items {
			if i == m.selected {
				b.WriteString(selectedStyle.Render("  › " + item))
			} else {
				b.WriteString("    " + item)
			}
			b.WriteByte('\n')
		}
		b.WriteString("\n")
		b.WriteString(dimStyle.Render(pageHelp(m.page)))
	}
	if m.statusText != "" {
		b.WriteString("\n\n" + goodStyle.Render("✓ "+m.statusText))
	}
	if m.errorText != "" {
		b.WriteString("\n\n" + warnStyle.Render("! "+m.errorText))
	}
	content := b.String()
	if m.width > 0 && m.height > 0 {
		return lipgloss.Place(m.width, m.height, lipgloss.Left, lipgloss.Center, content)
	}
	return content
}
func pageHelp(page string) string {
	switch page {
	case "Private messages":
		return "↑/↓ Select  ·  Enter Open  ·  n New chat  ·  Esc Back"
	case "Group conversations":
		return "↑/↓ Select  ·  Enter Open  ·  n Create group  ·  Esc Back"
	case "Contacts":
		return "↑/↓ Select  ·  Enter Chat  ·  a Add (NOOR-ID|Name)  ·  d Delete  ·  Esc Back"
	case "Files":
		return "i Import to encrypted local vault  ·  e Export selected  ·  d Delete  ·  Esc Back"
	case "Devices":
		return "r Rename this device  ·  Esc Back"
	case "Security":
		return "Local at-rest security details  ·  Esc Back"
	case "Settings":
		return "p Change profile name  ·  s Save server URL  ·  Esc Back"
	}
	return "Esc Back"
}
func emptyMessage(page string) string {
	switch page {
	case "Private messages":
		return "No private conversations. Press n to start one with a saved contact."
	case "Group conversations":
		return "No groups yet. Press n to create a group."
	case "Contacts":
		return "No contacts yet. Press a to add a contact."
	case "Files":
		return "No files stored. Press i to import a file into the encrypted local vault."
	case "Devices":
		return "No local device record found."
	}
	return "No entries."
}
func formatBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	if n < 1024*1024 {
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	}
	return fmt.Sprintf("%.1f MiB", float64(n)/(1024*1024))
}
func short(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
func wrapText(s string, width int) string {
	if width < 10 {
		return s
	}
	words := strings.Fields(s)
	var lines []string
	var line string
	for _, w := range words {
		if line != "" && len(line)+1+len(w) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += w
	}
	if line != "" {
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func validateServerURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	u, err := url.ParseRequestURI(strings.TrimSpace(raw))
	if err != nil || !u.IsAbs() || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("invalid server URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		host := strings.ToLower(u.Hostname())
		ip := net.ParseIP(host)
		if host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
	}
	return fmt.Errorf("remote server URLs must use https://; plain http is allowed only for localhost")
}

func Run() error {
	return RunWithDataDir(os.Getenv("NOOR_DATA_DIR"))
}

func RunWithDataDir(dir string) error {
	if dir == "" {
		if x := os.Getenv("XDG_DATA_HOME"); x != "" {
			dir = filepath.Join(x, "noor")
		} else {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			dir = filepath.Join(home, ".local", "share", "noor")
		}
	}
	s, err := store.Open(dir)
	if err != nil {
		return fmt.Errorf("initialize local vault: %w", err)
	}
	defer s.Close()
	_, err = tea.NewProgram(New(s), tea.WithAltScreen()).Run()
	return err
}
