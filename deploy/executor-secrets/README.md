# deploy/executor-secrets/

**Yalnız executor** (ve parola için `migrate`) bu dizini görür. `./secrets`'tan AYRIDIR: `app`,
`orchestrator`, `backup` ve `restore` servisleri SSH anahtarlarına erişemez. Dizin içeriği git'e girmez.

| Yol | İçerik | Mount eden |
|---|---|---|
| `ssh-keys/<credential_ref>` | SSH özel anahtarı (`prod-…` / `nonprod-…`) | `executor` |
| `db/password` | `secscan_executor` DB rolünün parolası (≥16 karakter) | `executor`, `migrate` |

```sh
ssh-keygen -t ed25519 -N '' -C secscan@platform -f deploy/executor-secrets/ssh-keys/nonprod-web
openssl rand -base64 33 > deploy/executor-secrets/db/password
chown -R 10002 deploy/executor-secrets/ssh-keys deploy/executor-secrets/db
chmod 0400 deploy/executor-secrets/ssh-keys/nonprod-web deploy/executor-secrets/db/password
docker compose -f deploy/docker-compose.yml run --rm migrate   # rolü parolayla yetkilendirir
```

İsteğe bağlı imaj arşivi yolu (varsayılan kapalı, RUNBOOK §12.2) için AYRI anahtar:
`ssh-keys/<ortam>-imagesave`.

Eski kurulumdan geçiş: anahtarlar `deploy/secrets/ssh-keys/` altındaysa buraya taşıyın.
