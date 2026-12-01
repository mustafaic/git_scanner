# Scanner Panel

Şirket içinde çalışan güvenlik tarama paneli: repo bağımlılık açıkları (SCA) ve sır taraması, Docker imaj ve
sunucu işletim sistemi CVE taraması. Veri dışarı gönderilmez; dış bağlantılar yalnız veritabanı / GitHub /
izinli registry indirmeleridir.

## Hızlı başlangıç

```bash
cp deploy/.env.example deploy/.env        # degerleri doldurun (bkz. docs/RUNBOOK.md 1)
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml exec app python tools/create_admin.py --username ADMIN --role admin
```

Panel: `http://localhost:8081`. Önce yedek anahtarı ve (sunucu taraması için) executor sırlarını hazırlayın:
`deploy/secrets/README.md`, `deploy/executor-secrets/README.md`.

## Testler

```bash
docker compose -f deploy/docker-compose.yml run --rm --build test-runner pytest tests -q
```

## Belgeler

| Belge | İçerik |
|---|---|
| [docs/GENEL_BAKIS.md](docs/GENEL_BAKIS.md) | Ne yapar, nasıl çalışır |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | Kurulum, işletim, güncelleme |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Tehditler ve savunmalar |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | Bilinen sınırlar |
| [docs/REVIEW_2026-12.md](docs/REVIEW_2026-12.md) | Şartname denetimi ve açık işler |
