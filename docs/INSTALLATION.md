# NOOR Installation, Upgrade, and Uninstallation Guide

## 1. Requirements

- **Runtime:** None (static pure-Go binary, zero CGO, no external SQLite or OpenSSL required).
- **Build from source:** Go 1.24+ (tested on Go 1.27.4).

## 2. Building Binaries

```bash
./scripts/build.sh
```

Produces in `bin/`:
- `noor-linux-amd64` (and `noor`)
- `noor-linux-arm64`
- `noor-windows-amd64.exe` (and `noor.exe`)
- `noor-windows-arm64.exe`
- `SHA256SUMS`

## 3. Linux Installation & Autostart (Arch, Ubuntu, Debian, Fedora)

```bash
mkdir -p ~/.local/bin
cp bin/noor ~/.local/bin/noor
chmod +x ~/.local/bin/noor

noor --check
noor install
noor start
noor status
```

`noor install` creates `~/.config/systemd/user/noor.service` (no `sudo` required) with `Restart=on-failure`.

### Uninstall (Linux)

```bash
noor uninstall
rm -f ~/.local/bin/noor
# Optional: remove local data
rm -rf ~/.local/share/noor
```

## 4. Windows 10 / 11 Installation & Autostart

Copy `bin/noor.exe` to `%LOCALAPPDATA%\NOOR\noor.exe` and run in PowerShell / Windows Terminal:

```powershell
.\noor.exe --check
.\noor.exe install
.\noor.exe start
.\noor.exe status
```

`noor.exe install` registers a per-user Windows Task Scheduler `ONLOGON` task (`NOORBackgroundNode`), requiring no Administrator privileges.

### Uninstall (Windows)

```powershell
.\noor.exe uninstall
Remove-Item "$env:LOCALAPPDATA\NOOR\noor.exe"
```

## 5. Troubleshooting

- **Node status says `stopped`:** Run `noor logs` to inspect `~/.local/share/noor/logs/noor.log` (or `%APPDATA%\NOOR\logs\noor.log`).
- **Locked keystore:** Passphrase-protected keystores prompt interactively on startup.
- **Database integrity check:** Run `noor --check` to run `PRAGMA integrity_check` and apply pending migrations.
