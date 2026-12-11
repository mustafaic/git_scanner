# EGRESS_REPORT.md

master_prompt.md 5 "Doğrulama zorunlu": gerçek sistemde gözlenen ağ çıkışı
(zaman damgalı, gerçek log satırları), allowlist ile karşılaştırılmış.
Sentetik/varsayımsal değil — bu oturumda canlı `docker compose` stack'ine
karşı üretildi (2026-11-09).

## Yöntem

Paket yakalama (tcpdump) yerine **uygulamanın kendi yapılandırılmış
JSON logları** kullanıldı: `core/logging_setup.py` tüm çıkışı
yapılandırılmış JSON'a çevirir ve `httpx` kütüphanesinin kendi logger'ı
HER giden HTTP isteğini `"HTTP Request: <METHOD> <TAM-URL> \"<status>\""`
formatında loglar (orchestrator'ın TEK HTTP istemcisi `httpx`'tir — hem
GitHub API hem mirror indirmeleri için). Bu, ağ seviyesinde paket
yakalamadan DAHA KESİN bir denetim sağlar: tam URL/endpoint görülür, sadece
IP/port değil.

İki ayrı pencere gözlendi:
1. **Doğal çalışma** (~00:22–00:27 UTC, ~5 dakika): orchestrator'ın kendi
   poll loop + claim loop döngüsü, hiçbir elle müdahale yok.
2. **Günlük işler (mirror sync)**, elle tetiklendi (`orchestrator/mirror.py`
   fonksiyonları doğrudan çağrılarak) — normalde 24 saatte bir otomatik
   çalışır, ~17 saat sonra tekrar çalışacaktı; aynı kod yolu, sadece
   zamanlamayı beklemek yerine şimdi çalıştırıldı.

## Gözlenen pencere 1: doğal çalışma (poll + claim loop)

```
00:22:49 POST https://api.github.com/graphql -> 200 OK
00:23:50 POST https://api.github.com/graphql -> 200 OK
00:24:52 POST https://api.github.com/graphql -> 200 OK
00:25:53 POST https://api.github.com/graphql -> 200 OK
00:26:54 POST https://api.github.com/graphql -> 200 OK
```

**Tek host: `api.github.com`.** ~60 saniyelik periyotla (yapılandırılan
`POLL_INTERVAL_SECONDS`), GraphQL batch HEAD-SHA sorgusu
(`orchestrator/triggers.py::poll_head_shas`). Bu oturumun başında ayrıca
installation access token yenileme çağrısı da gözlendi
(`POST /app/installations/<id>/access_tokens`, aynı host).

> **2026-12-11 -- GitHub bağlantıları:** Panelden eklenen bağlantılar için orchestrator yine yalnız GitHub API
> host'una çıkar (`orchestrator/connections.py`): `GET /user` (token sahibi + bitiş tarihi başlığı),
> `GET /user/repos` (keşif), `GET /repos/{owner}/{repo}` (liste modu); değişim kontrolü aynı GraphQL batch sorgusudur.
> Bu çağrılar A5 denetim sürücüsünde `github_connection` akışıdır (`tools/egress_audit_driver.py`).
>
> **2026-12-11 -- otomatik sahip atama:** `orchestrator/owner_sync.py` repo başına bir `GET /repos/{owner}/{repo}/contributors`
> çağrısı yapar (aynı host `api.github.com`, aynı kimlik: App / bağlantı token'ı / eski PAT; okuma izni yeter, repo başına
> 24 saatte bir). Dönenlerden yalnız herkese açık kullanıcı adı + commit sayısı saklanır; e-posta ve ad saklanmaz.

## Gözlenen pencere 2: günlük mirror sync (elle tetiklendi)

```
GET https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json -> 200 OK   (KEV, 1769 kayıt)
GET https://epss.empiricalsecurity.com/epss_scores-current.csv.gz -> 302 Found
GET https://epss.empiricalsecurity.com/epss_scores-2026-11-08.csv.gz -> 200 OK                               (EPSS, 401 956 kayıt)
GET https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip -> 200 OK                           (OSV crates.io DB, 3 799 857 bayt)
```

**3 host:** `raw.githubusercontent.com`, `epss.empiricalsecurity.com`,
`osv-vulnerabilities.storage.googleapis.com`. Diğer 7 OSV ekosistemi
(npm, PyPI, Go, Packagist, Maven, RubyGems, NuGet) AYNI host'u
(`osv-vulnerabilities.storage.googleapis.com`) farklı path'lerle kullanır
— bu oturumda hepsini tekrar indirmek yerine PERF.md bölüm 1'deki önceki
ölçüm (2026-11-08, aynı host, 8 ekosistem) referans alındı.

## Allowlist karşılaştırması

| Gözlenen host | Beklenen mi? | Not |
|---|---|---|
| `api.github.com` | ✅ Evet | GitHub App auth + GraphQL/REST (kod/repo verisinin zaten bulunduğu yer) |
| `raw.githubusercontent.com` | ✅ Evet (**düzeltme**) | KEV için fiili host BU'dur, `cisa.gov` değil (403 veriyor, VERIFIED_FACTS.md madde 4) — **RUNBOOK.md'deki allowlist listesi `github.com` yerine `raw.githubusercontent.com` olarak güncellenmeli** |
| `epss.empiricalsecurity.com` | ✅ Evet | EPSS toplu CSV |
| `osv-vulnerabilities.storage.googleapis.com` | ✅ Evet | OSV-Scanner offline DB (GCS bucket, VERIFIED_FACTS.md) |
| *(başka hiçbir host)* | — | Gözlenmedi |

**Sonuç: beklenmeyen HİÇBİR host'a bağlantı gözlenmedi.** Tüm trafik
dokümante edilen 4 kaynağa gitti (RUNBOOK.md §5'teki host listesi
`raw.githubusercontent.com` olarak düzeltilmesi gerektiği not edilerek).

## İstek içeriği denetimi

GraphQL sorgusunun gövdesi (`orchestrator/triggers.py::poll_head_shas`)
repo owner/name içerir — bu **GitHub'ın kendisine** gönderilir (kodun
zaten bulunduğu yer, madde 5(a) ile tutarlı), üçüncü bir tarafa DEĞİL.
Mirror indirmeleri (KEV/EPSS/OSV) **hiçbir istek parametresi/body
içermez** — düz `GET` ile toplu dosya indirme, hiçbir repo/paket adı
URL'de veya header'da YOK.

## Worker ağsızlığı — yeniden doğrulama

Bu oturumda `docker inspect deploy-worker-1` ile tekrar kontrol edildi:
```
NetworkMode: none
NetworkSettings.Networks: {"none": {... IPAddress: ""}}
```
Worker'a hiçbir ağ arayüzü/IP atanmamış durumda — yapısal olarak hiçbir
TCP bağlantısı KURULAMAZ (VERIFIED_FACTS.md madde 9'daki `OSError: Network
is unreachable` testiyle tutarlı, bu oturumda ayrıca yapılandırma
seviyesinde teyit edildi).

## Bilinen sınırlama

Bu rapor **orchestrator ve worker** servislerini kapsar. `app` (panel) ve
`watchdog` servisleri de HTTP istemcisi (`httpx`) kullanabilir
(watchdog → `HEARTBEAT_URL`, varsayılan boş/devre dışı) ama bu oturumda
ayrıca denetlenmedi -- `app` servisinin kod incelemesi (`app/` dizininde
`httpx` import'u YOK, sadece `core.db`/Postgres) hiçbir dış ağ çağrısı
yapmadığını zaten gösteriyor (bkz. `app/main.py` docstring: "app servisi
... orchestrator modullerini import ETMEZ").
## V3 yeni egress: imaj hattı ve Trivy DB mirror'ı (2026-11-24)

**Yöntem:** V2'dekiyle aynı — CONNECT-loglayan proxy (`HTTPS_PROXY`), orchestrator imajındaki GERÇEK `crane` ve `trivy` ile:
`sync_trivy_db(force=True)` (1.82 GB indirme) + `resolve_digest` + `check_image_limits` (manifest) + `pull_oci_layout` (alpine:3.12) +
allowlist DIŞI üç hedef denemesi (`evil.example.com`, `169.254.169.254`, `internal.corp.local`).

**Gözlenen tekil hedefler (hepsi :443):**
```
4  auth.docker.io:443
4  index.docker.io:443
1  mirror.gcr.io:443
1  production.cloudfront.docker.com:443
```
Başka hiçbir alan adı görülmedi. Allowlist dışı üç deneme proxy'ye **hiç ulaşmadı** (uygulama katmanında `registry_not_allowed` ile ağ çağrısından ÖNCE reddedildi).

| Amaç | Alan adı | Not |
|---|---|---|
| Trivy DB (birincil) | `mirror.gcr.io` | Yedek yol (`ghcr.io`, `pkg-containers.githubusercontent.com`) bu ölçümde kullanılmadı; V3-0'da ayrıca ölçüldü |
| Docker Hub imajları | `index.docker.io`, `auth.docker.io`, `production.cloudfront.docker.com` | |
| Kurumsal registry | **ops ekler** (`IMAGE_REGISTRY_ALLOWLIST` + ağ allowlist'i) | Gerçek kurumsal registry bu oturumda ÖLÇÜLEMEDİ |
| Sunucu SSH | **internet DEĞİL** (kurum içi, executor → hedef:22) | Güvenlik duvarında yalnız executor çıkış IP'sinden hedeflere izin verin |

**İstek içeriği:** Trivy DB indirmesi sabit, herkese açık bir OCI deposudur (`aquasec/trivy-db`); şirket verisi (repo/paket/imaj adı) YOK.
Registry çağrılarında **çözülen imajın adı/digest'i registry'ye gider** — bu, imajı çekmenin doğası gereğidir (LIMITATIONS #37); yalnız
allowlist'teki registry'ler çağrılır, özel imaj adlarının Docker Hub'a gitmemesi için özel imajlar kurum içi registry'den çekilmelidir.
TLS içeriği CONNECT proxy ile denetlenemez; içerik denetimi yukarıdaki tasarım gerekçesine dayanır (DB: sabit public yol; registry: yalnızca çekilen imaj).
Telemetri: `trivy --disable-telemetry`; `crane` telemetri göndermez (ağ ölçümünde ek alan adı görülmedi).

**Worker ağsızlığı:** imaj/host işleri de `network_mode: none` worker'da koşar (V3-2/V3-3 E2E'lerinde ağsız konteynerde çalıştırıldı). Executor yalnız
`backend` ağındadır (DB + hedef SSH); hedef-port kısıtı Docker ile uygulanamaz (LIMITATIONS #51).

## A1: ağ çıkışının zorlanması (2026-12-01)

| Servis | Çıkış | Zorlama | Ölçüm |
|---|---|---|---|
| executor | yalnız hedef SSH | `internal` ağlar + `ssh-gate` izin listesi (her zaman açık) | doğrudan bağlantı engelli; gate: izinli hedef `TCP_TUNNEL/200`, diğerleri `403` |
| orchestrator | allowlist'li HTTPS | `docker-compose.egress.yml` (isteğe bağlı) | tünel: api.github.com, github.com, raw.githubusercontent.com, epss.empiricalsecurity.com, osv-vulnerabilities.storage.googleapis.com, mirror.gcr.io; ret: example.com, IP-literal, index.docker.io, registry-1.docker.io |
| worker | yok | `network_mode: none` | değişmedi |

Kuru envanter modunda yeni dış alan adı yoktur; yalnız `IMAGE_REGISTRY_ALLOWLIST`'teki registry'ye manifest
isteği gider (varsayılan boş). İstek içeriği denetimi (A5) bu ölçümün kapsamında değildir.

## A2: çalışan imajlar (2026-12-01)

Yeni dış alan adı yok. `HOST_IMAGE_SCAN_ENABLED=true` olduğunda orchestrator yalnız `IMAGE_REGISTRY_ALLOWLIST`
registry'sine manifest ve katman isteği yapar; istekte depo adı ve digest vardır (sunucu/container adı yoktur —
istek içeriği otomatik denetimi A5). Egress katmanında kurum registry'sinin alan adı (ve varsa ayrı blob
alan adı) ops listesine eklenmelidir. Egress proxy üzerinden imaj çekimi A2'de yeniden ölçülmedi.

## A3: Grype DB (2026-12-01)

| Servis | Yeni alan adı | İçerik | Ölçüm |
|---|---|---|---|
| orchestrator | `grype.anchore.io:443` | `latest` sorgusu + DB arşivi indirme; istekte şirket verisi yok | egress proxy: yalnız bu alan adına 4 `TCP_TUNNEL/200` |

Eşleştirme ağsız worker'dadır; envanter (paket adı/sürüm) dışarı gitmez. İç mirror için `GRYPE_DB_UPDATE_URL`.

## A5: otomatik dış trafik denetimi (2026-12-01)

Çalıştırma: `bash deploy/egress-audit/run.sh <rapor_dizini>` (izole compose projesi, sentetik veri,
sonunda silinir). Orchestrator internetsiz ağda; tek çıkış TLS'i açıp her isteği kaydeden proxy
(mitmproxy 11.1.3). Veritabanına benzersiz "işaret" adları (repo, imaj, paket, sunucu adı ve IP,
container, dosya yolu, kullanıcı) yazılır, orchestrator'ın dışarı çıkan yolları **ürün koduyla**
çalıştırılır. `tools/egress_audit.py` her isteğin alan adını, URL'sini, başlıklarını (Basic kimlik
çözülerek) ve gövdesini denetler: düz, büyük/küçük harf, URL-kodlu, base64.

GitHub, registry ve Teams **sahte** yanıtlandı (istek dışarı çıkmadı). Danışmanlık verisi ve DB
indirmeleri gerçek hedeflere gitti.

### Sonuç

Sonuç: **GEÇTİ** · istek: 51 · alan adı: 9 · ihlal: 0

| Alan adı | İstek | Yöntem | İstekte görülen ad sınıfı |
|---|---|---|---|
| `api.github.com` | 8 | GET, POST | repo |
| `epss.empiricalsecurity.com` | 2 | GET | yok |
| `github.com` | 1 | GET | repo |
| `grype.anchore.io` | 4 | GET, HEAD | yok |
| `hooks.audit.example` | 5 | POST | yok |
| `mirror.gcr.io` | 5 | GET | yok |
| `osv-vulnerabilities.storage.googleapis.com` | 8 | GET | yok |
| `raw.githubusercontent.com` | 1 | GET | yok |
| `registry.audit.example` | 17 | GET, HEAD | image |

Akışlar: OSV/KEV/EPSS mirror, Trivy DB, Grype DB, registry (digest çözme, köken kontrolü, imaj
çekme), GitHub (App token, repo listesi/bilgisi, HEAD, GraphQL, ağaç, blob, dal listesi, git mirror),
Teams (altyapı, SCA, secret, günlük özet). Sahte hedefler 404 döndürdüğü için bazı GitHub adımları
hata verdi; istek yine kaydedildi.

**Sonucun anlamı:** repo adı yalnız `api.github.com` / `github.com`'a, imaj depo adı yalnız ilgili
registry'ye gitti. Sunucu adı/IP, paket, container, dosya yolu ve kullanıcı adı **hiçbir** istekte
görülmedi (Teams dahil).

### Denetim dışı

- İzinli listede olup bu çalıştırmada istek gitmeyen: `ghcr.io`, `pkg-containers.githubusercontent.com`
  (Trivy DB yedek kaynağı; yalnız birincil başarısız olursa).
- SMTP e-posta (HTTP değil; içeriğinde sunucu/paket adı **vardır**, kendi SMTP sunucunuza gider).
- Panel "Teams testi" (sabit metin) ve watchdog `HEARTBEAT_URL` çağrısı (gövdesiz GET); `app` ve
  `watchdog` egress katmanının dışındadır (LIMITATIONS 59).
- Panel NetBox entegrasyonu (`core/netbox_client.py`, 2026-12-05): admin'in Ayarlar'da girdiği
  NetBox adresine GET (cihaz ve sanal makine listesi/bağlantı testi) -- yalnız `app` servisinden çağrılır, aynı
  nedenle (`app` egress katmanının dışında) denetim kapsamı dışında. İstekte sunucu/paket/CVE adı
  gitmez, sadece admin'in kendi yapılandırdığı NetBox adresine arama terimi gider.
- Gerçek registry kimlik doğrulaması ve katman indirme (sahte registry katman vermez), GHES.
- Executor → sunucu SSH (internet değil; A1 bölümü).
- Denetim, kodun gönderdiğini gösterir; ağ seviyesinde engelleme `docker-compose.egress.yml` iledir.

## Sürüm güncellemesinden sonra (2026-12-01)

FastAPI / Starlette / PyJWT / OSV-Scanner güncellemesinden sonra denetim yeniden çalıştırıldı: **GEÇTİ**, 51 istek,
9 alan adı, ihlal 0.
