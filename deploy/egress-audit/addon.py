"""mitmproxy eklentisi (A5 dis trafik denetimi). YALNIZ izole denetim projesinde calisir.

Her istegi (URL, basliklar, govde) `/audit/flows.jsonl`'a yazar; izin listesi disindaki hedefi reddeder.
Sirket verisinin gittigi hedefler (registry, GitHub, Teams) SAHTE yanitlanir: hicbir istek disari cikmaz.
Acik danismanlik/DB indirmeleri gercek hedefe gecirilir (tum yonlendirme alan adlari gorulsun)."""

import hashlib
import json
import time

from mitmproxy import http

FLOWS = "/audit/flows.jsonl"
ALLOW_FILE = "/allow/domains.txt"
REGISTRY = "registry.audit.example"
TEAMS = "hooks.audit.example"
FAKE_HOSTS = {REGISTRY, TEAMS, "api.github.com", "github.com"}

# tools/egress_audit_driver.py ile AYNI baytlar.
CONFIG_BYTES = b'{"architecture":"amd64","os":"linux"}'
MANIFEST_BYTES = json.dumps({
    "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
               "digest": "sha256:" + hashlib.sha256(CONFIG_BYTES).hexdigest(), "size": len(CONFIG_BYTES)},
    "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:" + "5" * 64, "size": 123}],
}, separators=(",", ":")).encode("utf-8")


def allowed_hosts():
    with open(ALLOW_FILE, encoding="utf-8") as handle:
        listed = {line.strip().lower() for line in handle if line.strip() and not line.startswith("#")}
    return listed | {REGISTRY, TEAMS}


def record(flow, allowed, body):
    row = {"at": time.time(), "host": flow.request.pretty_host, "port": flow.request.port, "method": flow.request.method,
           "url": flow.request.pretty_url, "headers": {k: v for k, v in flow.request.headers.items()}, "body": body,
           "allowed": allowed}
    with open(FLOWS, "a", encoding="utf-8") as out:
        out.write(json.dumps(row) + "\n")


def reply(status, body=b"", **headers):
    return http.Response.make(status, body, {k.replace("_", "-"): v for k, v in headers.items()})


def fake(flow):
    host, path, method = flow.request.pretty_host, flow.request.path.split("?")[0], flow.request.method
    if host == TEAMS:
        return reply(200, b"1")
    if host == REGISTRY:
        if path == "/v2/":
            return reply(200, b"{}", Docker_Distribution_Api_Version="registry/2.0")
        if "/manifests/" in path:
            digest = "sha256:" + hashlib.sha256(MANIFEST_BYTES).hexdigest()
            return reply(200, b"" if method == "HEAD" else MANIFEST_BYTES, Docker_Content_Digest=digest,
                         Content_Type="application/vnd.oci.image.manifest.v1+json", Content_Length=str(len(MANIFEST_BYTES)))
        if path.endswith("/blobs/sha256:" + hashlib.sha256(CONFIG_BYTES).hexdigest()):
            return reply(200, CONFIG_BYTES)
        return reply(404, b'{"errors":[{"code":"BLOB_UNKNOWN"}]}')
    if host == "api.github.com":
        if path.endswith("/access_tokens"):
            return reply(201, json.dumps({"token": "ghs_audit", "expires_at": "2099-01-01T00:00:00Z"}).encode())
        if path == "/installation/repositories":
            return reply(200, b'{"repositories": []}')
        if path == "/graphql":
            return reply(200, b'{"data": {}}')
    return reply(404, b"not found")


class Audit:
    def http_connect(self, flow):
        if flow.request.pretty_host.lower() not in allowed_hosts():
            record(flow, False, "")
            flow.response = reply(403, b"egress denied")

    def request(self, flow):
        allowed = flow.request.pretty_host.lower() in allowed_hosts()
        body = flow.request.get_content(strict=False) or b""
        record(flow, allowed, body[:200_000].decode("utf-8", "replace"))
        if not allowed:
            flow.response = reply(403, b"egress denied")
        elif flow.request.pretty_host in FAKE_HOSTS:
            flow.response = fake(flow)

    def responseheaders(self, flow):
        if flow.request.pretty_host not in FAKE_HOSTS:
            flow.response.stream = True  # buyuk DB indirmeleri bellekte tutulmaz


addons = [Audit()]
