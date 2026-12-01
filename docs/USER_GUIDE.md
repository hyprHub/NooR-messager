# NOOR User Guide

## Install

Build from source (Linux):

```bash
make build
./bin/noor
```

## First run

1. Start TUI: `./bin/noor`
2. Or check vault: `./bin/noor -check`

## Hub account

```bash
./bin/noor -server http://127.0.0.1:7777 -username alice -register
./bin/noor -server http://127.0.0.1:7777 -username alice -login
```

Session token is stored in the local vault settings.

## Backup

```bash
./bin/noor -backup ~/noor-backup.zip
./bin/noor -backup ~/noor-backup.noorbak -backup-pass   # password-protected
./bin/noor -restore ~/noor-backup.zip
./bin/noor -restore ~/noor-backup.noorbak -restore-pass
```

## TUI keys

↑↓ navigate · Enter open · Esc back · Tab menu · ? help · Ctrl+C quit

Sections: Dashboard, chats, contacts, files, devices, security, backup, settings, help.
