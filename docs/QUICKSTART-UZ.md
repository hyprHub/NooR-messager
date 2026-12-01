# NOOR v2 — Qisqa qo‘llanma (bitta binary)

## Bitta dastur

Endi **server** va **client** bitta binaryda:

```bash
go build -o bin/noor ./cmd/noor
```

### Server ishga tushirish

```bash
./bin/noor server
```

Default: `http://127.0.0.1:7777`

### Client (TUI)

```bash
./bin/noor
```

### Ro‘yxatdan o‘tish

```bash
./bin/noor -server http://127.0.0.1:7777 -username ali -register
```

### Kirish

```bash
./bin/noor -server http://127.0.0.1:7777 -username ali -login
```

## NOOR ID = faqat 9 xonali raqam

Masalan: `100000001`

Foydalanuvchi hech qachon PeerID yoki pubkey ko‘rmaydi.

## Asosiy ishlar

| Amal              | Buyruq / usul                  |
|-------------------|--------------------------------|
| Kontakt qo‘shish  | Faqat 9 xonali ID              |
| Private xabar     | `/dm 100000002 Salom`          |
| Global Chat       | Login qilgandan keyin ochiladi |
| Javob berish      | `$42 Va alaykum!`              |

## Boshqa

```bash
./bin/noor -check          # vault holati
./bin/noor -backup ~/b.zip # backup
./bin/noor -version
```
