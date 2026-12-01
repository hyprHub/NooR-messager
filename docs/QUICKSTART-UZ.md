# NOOR v0.2.0 — Arch Linux tezkor qo‘llanma

> Ushbu build hozircha **local-only**: chat va guruh yozishmalari faqat shu kompyuterda saqlanadi. Boshqa foydalanuvchiga xabar yuborish, tarmoq orqali fayl uzatish va network E2EE hali yo‘q.

## 1. O‘rnatish va ishga tushirish

```bash
sudo pacman -S --needed go gcc sqlite git
cd /path/to/NOOR
go mod tidy
go test ./...
go run ./cmd/noor
```

Birinchi ishga tushishda `~/.local/share/noor/` yaratiladi. Unda SQLite bazasi, `master.key`, `identity.json` va shifrlangan fayllar saqlanadi.

## 2. Menyulardan foydalanish

| Menyu | Tugma | Amal |
|---|---|---|
| Private messages | `n` | Saqlangan kontaktning NOOR ID sini kiritib lokal chat ochish |
| Group conversations | `n` | Lokal guruh jurnali yaratish |
| Contacts | `a` | `NOOR-ID|Ism` formatida kontakt qo‘shish |
| Contacts | `Enter` | Tanlangan kontakt uchun chat ochish |
| Contacts | `d` | Kontaktni o‘chirish |
| Chat | `m` yoki `Enter` | Xabar yozish va lokal bazaga saqlash |
| File transfer | `i` | Fayl yo‘lini kiritib shifrlangan omborga import qilish |
| File transfer | `e` | Tanlangan faylni ko‘rsatilgan yo‘lga eksport qilish |
| File transfer | `d` | Tanlangan faylni ombordan o‘chirish |
| Devices | `r` | Joriy qurilma yozuvining nomini o‘zgartirish |
| Settings | `p` | Profil nomini o‘zgartirish |
| Settings | `s` | Server URL manzilini saqlash (hozircha ulanmaydi) |
| Security | `Enter` | Lokal shifrlash va hozircha mavjud bo‘lmagan network E2EE holatini ko‘rish |

`↑/↓` yoki `j/k` — tanlash; `Enter` — ochish; `Esc` — orqaga; bosh menyuda `q` — chiqish.

## 3. NOOR ID ni ko‘rish

```bash
go run ./cmd/noor --check
```

NOOR ID va fingerprint shu kompyuterning lokal identifikatoridir. Hozircha uni server katalogidan qidirish yoki avtomatik kontakt sifatida tasdiqlash funksiyasi yo‘q.

## 4. Backup va tiklash

Backup yaratish:

```bash
go run ./cmd/noor --backup "$HOME/noor-backup.zip"
```

Yangi yoki bo‘sh data papkasiga tiklash:

```bash
go run ./cmd/noor --restore "$HOME/noor-backup.zip" \
  --data-dir "$HOME/.local/share/noor-restored"
```

Backup ichida `master.key` ham bor. ZIP faylni maxfiy deb hisoblang, uni himoyalanmagan joyga yubormang. Eski `master.key` yo‘qolsa, shifrlangan lokal xabar va fayllarni tiklab bo‘lmaydi.

## 5. Tekshiruv

```bash
go test ./...
go vet ./...
go run ./cmd/noor --check
```

Testlar muvaffaqiyatli o‘tmaguncha ushbu buildni production yoki maxfiy yozishmalar uchun ishlatmang.
