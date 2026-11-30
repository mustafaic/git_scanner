# IMAGE_SPIKE.md — Runtime Inventory, Digest Identity, Acquisition (A0)

Tarih: 2026-11-30 / 12-01. Ortam: Docker Desktop (Windows) üstünde Linux konteynerler; Docker 24/26 ve
Podman ayrıcalıklı iç içe konteynerde. Gerçek sunucuda **doğrulanmadı**. Test imajı: `alpine:3.20`
(index `sha256:d9e853e8…`).

## 1. Runtime field behaviour (ampirik)

| Alan | Docker 29.9.3 (containerd store) | Docker 24.0.9 / 26.1.4 (overlay2) | Podman 6.2.1 (rootful) |
|---|---|---|---|
| container `.Image` | **index** digest `d9e8…` | **config** digest `bf85…` | config digest, `sha256:` öneki **yok** |
| `.ImageManifestDescriptor.digest` | platform manifest `c64c…` | alan yok → şablon hatası | alan yok → hata |
| `.ImageDigest` | alan yok → hata | alan yok → hata | index `d9e8…` |
| `RepoDigests` (çekilen) | `[index]` | `[index]` | `[platform, index]` |
| `RepoDigests` (yerel build) | **dolu** | boş | **dolu** (`localhost/…`) |
| retag sonrası `RepoDigests` | yeni ad **eklenir** | eklenmez | yeni ad **eklenir** |
| image inspect `.Variant` | boş veya hata (amd64) | boş | hata |

`docker ps --format '{{.ImageID}}'` → `can't evaluate field ImageID` (29.9.3). Resmi doküman
`.Image` için "Image ID" der; ölçümde `.Image` **referansı** (`debian@sha256:…`)
döndü. Sonuç: image ID `docker ps`'ten değil `container inspect`'ten alınmalı.

## 2. Digest mapping (crane 0.22.1 ile doğrulandı)

`crane manifest <repo@index>` → `linux/amd64` = `c64c687c…`; o manifestin `config.digest` = `bf8527eb…`;
`crane pull --platform linux/amd64 <repo@index>` OCI `index.json` → `c64c687c…`.

- classic Docker `.Image` == platform manifest `config.digest`
- containerd store `.ImageManifestDescriptor.digest` == platform manifest digest
- Podman `.ImageDigest` == index digest

Önerilen kimlik (A2): anahtar = **platform manifest digest**; ek sütun `index_digest`, `config_digest`.
Eşleme sırası:
1. descriptor digest varsa doğrudan;
2. yoksa izinli registry'deki `RepoDigests` adayı → manifest → `config.digest == .Image` ise onaylı;
3. onaylanamazsa `NOT_ASSESSED` (`LOCAL_BUILD` veya `NOT_FOUND`).

Çok mimarili imajda platform seçimi container'ın OS/arch bilgisinden gelir (şu an sabit `linux/amd64`).

## 3. LOCAL_BUILD detection

`RepoDigests` boşluğu yalnız classic store'da yerel build göstergesidir. containerd store ve Podman'da
yerel build de `RepoDigests` taşır; retag sahte kayıt ekler. Bu yüzden:
- `RepoDigests` **kanıt değil aday**; doğrulama registry manifestiyle yapılır;
- izinli listede olmayan registry adı için **hiç ağ çağrısı yapılmaz**;
- registry'siz kısa ad (`myapp`) Docker Hub'a normalize olur → yerel imaj adı dışarı sızabilir. İzin
  verilen public imajlar için ek kural önerisi: yalnız açık allowlist (ör. `docker.io/library/*` ve
  ops'un yazdığı namespace'ler).

## 4. Fixed templates proposed for the wrapper (A1)

```
docker ps --no-trunc --format '{{.ID}}'
docker container inspect --format '{{.Image}}|{{.Name}}|{{.Config.Image}}' <id>
docker container inspect --format '{{with .ImageManifestDescriptor}}{{.digest}}{{end}}' <id>   # ayrı çağrı; hata = alan yok
docker image inspect --format '{{.Id}}|{{json .RepoDigests}}|{{.Created}}|{{.Os}}|{{.Architecture}}' <image-id>
podman: container inspect ek alanı '{{.ImageDigest}}'
```
`<id>` / `<image-id>` yalnız `^(sha256:)?[a-f0-9]{64}$` doğrulamasından sonra. `.Variant` kullanılmaz.
Wrapper bu şablonlarla **henüz çalıştırılmadı** (şablonlar tek tek denendi).

Rootless Podman: denenmedi → `NOT_ASSESSED(UNSUPPORTED_RUNTIME)`. Rootful Podman çekirdeği
karmaşıklaştırmadan eklenebilir (farklar: bare hex ID, `.ImageDigest`).

## 5. Acquisition and rematch

- crane (mevcut) korunur: daemon'suz, digest ile OCI layout, manifest/config okuma.
- Saklanan (temizlenmiş) CycloneDX → `trivy sbom` = doğrudan imaj taraması: debian 11/12, ubuntu
  20.04/24.04, UBI 8.4/9, node:18-alpine; **missing=0, extra=0**.
- Aynı SBOM Grype'a doğrudan verilirse OS paketlerinin çoğu kaybolur (MATCHING_SPIKE "A0" §3).

## 6. Docker Hub rate limit

- Resmi doküman (https://docs.docker.com/docker-hub/usage/pulls/, 2026-12-01): anonim 100 çekim / 6 saat
  (IPv4 veya IPv6 /64), Personal 200 / 6 saat; sürüm kontrolü çekim sayılmaz.
- Gözlem (`ratelimitpreview/test` HEAD): `ratelimit-limit: 100;w=3600`, yani **1 saatlik pencere** —
  dokümanla çelişiyor.
- Ürünün çağrı dizisi (digest, manifest×2, pull) sonrası sayaç değişmedi (100); imaj başına tüketim
  **ölçülemedi**. Kapasite hesabı için muhafazakâr varsayım: imaj başına ≥2 çekim, 100 / 6 saat.
- `production.cloudfront.docker.com` bağlantısı yine aralıklı koptu (1 pull); retry gerekli.
