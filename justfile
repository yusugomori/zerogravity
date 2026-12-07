set shell := ["bash", "-euo", "pipefail", "-c"]

prefix := env_var_or_default("PREFIX", env_var("HOME") + "/.local")
bindir := prefix + "/bin"
pkg := "zgy"
bin := "zgy"

default:
    @just --list

build:
    cargo build --release --locked -p {{pkg}}

install: build
    mkdir -p "{{bindir}}"
    tmp="{{bindir}}/.{{bin}}.tmp.$$"; \
    install -m 0755 "target/release/{{bin}}" "$tmp" && \
    mv -f "$tmp" "{{bindir}}/{{bin}}"
    @printf "Installed %s -> %s/%s\n" "$("{{bindir}}/{{bin}}" --version)" "{{bindir}}" "{{bin}}"

uninstall:
    rm -f "{{bindir}}/{{bin}}"

setup:
    prek validate-config prek.toml
    prek install --overwrite

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

check: fmt-check
    cargo clippy --workspace --all-targets --locked -- -D warnings

test:
    cargo test --workspace --locked

hooks:
    prek validate-config prek.toml
    prek run --all-files
    prek run --stage pre-push --all-files

tf-check:
    terraform -chdir=infra fmt -check -recursive
    terraform -chdir=infra init -backend=false -lockfile=readonly
    terraform -chdir=infra validate

tf-test:
    terraform -chdir=infra init -backend=false -lockfile=readonly
    terraform -chdir=infra test

clean:
    cargo clean
