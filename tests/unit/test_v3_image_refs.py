"""V3-2 D1: Dockerfile/compose imaj referansi cikarimi (saf fonksiyonlar)."""

import pytest

from core.image_refs_parser import (
    NOTE_VIA_DEFAULT,
    classify_path,
    normalize_image_reference,
    parse_compose,
    parse_dockerfile,
    parse_image_file,
)


@pytest.mark.parametrize(
    "path,kind",
    [
        ("Dockerfile", "dockerfile"), ("app/Dockerfile.prod", "dockerfile"), ("svc/api.Dockerfile", "dockerfile"),
        ("Containerfile", "dockerfile"), ("docker-compose.yml", "compose"), ("deploy/docker-compose.override.yaml", "compose"),
        ("compose.yml", "compose"), ("compose.prod.yaml", "compose"), ("README.md", None), ("Dockerfiles.txt", None),
        ("package.json", None), ("docs/docker-compose-guide.md", None),
    ],
)
def test_classify_path(path, kind):
    assert classify_path(path) == kind


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("debian:10-slim", "docker.io/library/debian:10-slim"),
        ("debian", "docker.io/library/debian:latest"),
        ("nginxinc/nginx-unprivileged:1.25", "docker.io/nginxinc/nginx-unprivileged:1.25"),
        ("ghcr.io/org/app:v1.2.3", "ghcr.io/org/app:v1.2.3"),
        ("registry.local:5000/team/app", "registry.local:5000/team/app:latest"),
        ("localhost/app:dev", "localhost/app:dev"),
        ("ubuntu@sha256:" + "a" * 64, "docker.io/library/ubuntu@sha256:" + "a" * 64),
        ("alpine:3.19@sha256:" + "b" * 64, "docker.io/library/alpine:3.19@sha256:" + "b" * 64),
    ],
)
def test_normalize_valid(raw, expected):
    assert normalize_image_reference(raw).name == expected


@pytest.mark.parametrize(
    "raw",
    [
        "", "   ", "--insecure", "-x", "a b", "foo;rm -rf /", "$(id)", "img`id`", "../../etc/passwd", "a/../b",
        "UPPER/Case", "repo:tag:extra", "repo@sha256:short", "repo@md5:" + "a" * 32, "repo:" + "x" * 200,
        "x" * 300, "reg.io//double", "repo:tag/oops",
    ],
)
def test_normalize_rejects_hostile_or_malformed(raw):
    assert normalize_image_reference(raw) is None


def test_dockerfile_basic_multistage_skips_internal_stages_and_scratch():
    df = b"""# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM node:20-alpine AS build
RUN npm ci
FROM build AS test
FROM scratch AS out
FROM nginx:1.25
COPY --from=build /app /usr/share/nginx/html
"""
    refs = parse_dockerfile(df)
    names = [(r.raw_ref, r.status) for r in refs]
    # $BUILDPLATFORM yalniz --platform bayraginda: imaj adinda degil -> node cozulur, scratch/build atlanir
    assert names == [("node:20-alpine", "resolved"), ("nginx:1.25", "resolved")]
    assert refs[0].stage == "build" and refs[1].stage is None
    assert refs[0].line_no == 2


def test_dockerfile_arg_default_resolves_and_is_marked():
    df = b"ARG BASE=python:3.12-slim\nARG V=1\nFROM ${BASE}\nFROM $BASE AS two\n"
    refs = parse_dockerfile(df)
    assert [r.image_name for r in refs] == ["docker.io/library/python:3.12-slim"] * 2
    assert all(r.note == NOTE_VIA_DEFAULT for r in refs)


def test_dockerfile_arg_in_tag_part_and_default_operator():
    df = b"ARG NODE_VERSION=18\nFROM node:${NODE_VERSION}-bullseye\nFROM alpine:${ALPINE_TAG:-3.19}\n"
    refs = parse_dockerfile(df)
    assert [r.image_name for r in refs] == ["docker.io/library/node:18-bullseye", "docker.io/library/alpine:3.19"]


def test_dockerfile_arg_without_default_is_unresolved_ref():
    df = b"ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\nARG OTHER\nFROM debian:12\n"
    refs = parse_dockerfile(df)
    assert refs[0].status == "unresolved" and refs[0].note == "unset_variable:BASE_IMAGE" and refs[0].image_name is None
    assert refs[1].status == "resolved"


def test_dockerfile_arg_after_from_is_not_global():
    df = b"FROM debian:12\nARG LATE=x\nFROM ${LATE}\n"
    refs = parse_dockerfile(df)
    assert refs[1].status == "unresolved"  # ilk FROM'dan sonraki ARG genel degil


def test_dockerfile_line_continuation_and_case_insensitive():
    df = b"from   --platform=linux/amd64 \\\n   ubuntu:22.04 \\\n   as base\nRUN true\n"
    refs = parse_dockerfile(df)
    assert refs[0].image_name == "docker.io/library/ubuntu:22.04" and refs[0].stage == "base"


def test_dockerfile_invalid_reference_is_unresolved_not_crash():
    refs = parse_dockerfile(b"FROM $(evil)\nFROM --bad\nFROM -x\n")
    assert refs and all(r.status == "unresolved" for r in refs)


def test_dockerfile_oversize_and_binary_garbage_do_not_crash():
    assert parse_dockerfile(b"FROM x\n" * 200000) == []
    assert parse_dockerfile(bytes(range(256)) * 10) == []
    many = b"".join(b"FROM img%d:1\n" % i for i in range(500))
    assert len(parse_dockerfile(many)) == 100  # MAX_REFS_PER_FILE


COMPOSE = b"""version: "3.8"
x-common: &common
  image: should-not-count:1
services:
  web:
    image: nginx:1.25   # comment
    build:
      context: .
      image: also-not-service-level
  api:
    image: "ghcr.io/acme/api:${TAG:-stable}"
    environment:
      - IMAGE=ignored:1
  worker:
    image: ${REGISTRY}/worker:${TAG}
  db:
    image: postgres@sha256:%s
  cache:
    image: >
      redis:7
  built:
    build: .
volumes:
  data:
""" % (b"c" * 64)


def test_compose_only_service_level_image_keys():
    refs = parse_compose(COMPOSE)
    got = {r.stage: (r.status, r.image_name, r.note) for r in refs}
    assert set(got) == {"web", "api", "worker", "db", "cache"}
    # `build:` + `image:` = yerel uretilen imaj adi: registry referansi SAYILMAZ (A1 D6).
    assert got["web"] == ("unresolved", None, "local_build")
    assert got["api"] == ("resolved", "ghcr.io/acme/api:stable", NOTE_VIA_DEFAULT)
    assert got["worker"][0] == "unresolved" and got["worker"][2].startswith("unset_variable:REGISTRY")
    assert got["db"][1] == "docker.io/library/postgres@sha256:" + "c" * 64
    assert got["cache"][0] == "unresolved" and got["cache"][2] == "empty_or_multiline_value"
    assert "built" not in got


def test_compose_tabs_cr_lf_and_empty_do_not_crash():
    assert parse_compose(b"") == []
    assert parse_compose(b"services:\r\n  a:\r\n    image: busybox:1\r\n")[0].image_name == "docker.io/library/busybox:1"
    assert parse_compose(b"\x00\x01garbage: [\n  - {") == []


def test_parse_image_file_dispatch():
    assert parse_image_file("a/Dockerfile", b"FROM alpine:3.19\n")[0].kind == "dockerfile"
    assert parse_image_file("docker-compose.yml", b"services:\n  a:\n    image: alpine:3.19\n")[0].kind == "compose"
    assert parse_image_file("notes.txt", b"FROM alpine:3.19\n") == []


@pytest.mark.parametrize(
    "compose",
    [
        b"services:\n  api:\n    build: ./api\n    image: internal-billing-api:dev\n",
        b"services:\n  api:\n    image: internal-billing-api:dev\n    build:\n      context: .\n",  # build SONRA
        b"services:\n  api:\n    image: registry.corp.example/team/api:1\n    build: .\n",
    ],
)
def test_local_build_image_names_are_never_resolved_against_a_registry(compose):
    refs = parse_compose(compose)
    assert [(r.status, r.image_name, r.note) for r in refs] == [("unresolved", None, "local_build")]


def test_build_in_one_service_does_not_hide_other_services():
    refs = parse_compose(b"services:\n  a:\n    build: .\n    image: mine:1\n  b:\n    image: nginx:1.25\n")
    assert [(r.stage, r.status) for r in refs] == [("a", "unresolved"), ("b", "resolved")]
