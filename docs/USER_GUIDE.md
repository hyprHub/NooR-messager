# NOOR User Guide (v2 — single binary)

## One binary

```bash
go build -o bin/noor ./cmd/noor
```

### Start server

```bash
./bin/noor server
```

### Start client (TUI)

```bash
./bin/noor
```

### Register / Login

```bash
./bin/noor -server http://127.0.0.1:7777 -username alice -register
./bin/noor -server http://127.0.0.1:7777 -username alice -login
```

## NOOR ID

9-digit number only (example: `100000001`).  
No PeerID or public keys are ever shown to the user.

## Main actions

- Add contact → just type the 9-digit ID
- Private message → `/dm 100000002 Hello`
- Global Chat opens automatically after login
- Reply → `$42 text`

## Session

1 hour idle → automatic lock → back to login screen.
