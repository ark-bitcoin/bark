# Find the target directory
CARGO_TARGET := `cargo metadata --format-version 1 --no-deps | jq -r '.target_directory'`
JUSTFILE_DIR := justfile_directory()
# The rust target triple of this machine, the default for single-target nix
# builds. Matches the target suffixes of the flake's release packages. On
# Linux this picks the static musl build, like the flake's `bark` package:
# the gnu build uses the /lib64 loader and doesn't run on NixOS without nix-ld.
HOST_TARGET := `rustc -vV | sed -n 's/^host: //p' | sed 's/-linux-gnu$/-linux-musl/'`
export CAPTAIND_EXEC := env("CAPTAIND_EXEC", CARGO_TARGET / "debug" / "captaind")
export WATCHMAND_EXEC := env("WATCHMAND_EXEC", CARGO_TARGET / "debug" / "watchmand")
export BARK_EXEC := env("BARK_EXEC", CARGO_TARGET / "debug" / "bark-legacy")
export BARK_CLIENT_EXEC := env("BARK_CLIENT_EXEC", CARGO_TARGET / "debug" / "bark-cli")
export BARKD_EXEC := env("BARKD_EXEC", CARGO_TARGET / "debug" / "barkd")
export BITCOIND_SNAPSHOT_DIR := JUSTFILE_DIR / "test" / "_bitcoind_snapshot"

NEXTEST_PROFILE := env("NEXTEST_PROFILE", "default")

SERVER_SQL_SCHEMA_PATH := "server/schema.sql"
BARK_SQL_SCHEMA_PATH := "bark/schema.sql"
BARK_OPENAPI_SCHEMA_PATH := "bark-rest/openapi.json"
BARK_REST_CLIENT_DIR := "bark-rest-client"

EXAMPLES_DIR := env("EXAMPLES_DIR", CARGO_TARGET / "debug" / "examples")

precheck CHECK:
	bash contrib/prechecks.sh {{CHECK}}
prechecks:
	just precheck rust_no_spaces_for_indent
	just precheck rust_no_whitespace_on_empty_lines
	just precheck unused_server_logs
	just precheck conflicting_migration_scripts

check:
	cargo version
	cargo check --all --tests --examples

check-wasm-tests:
	ARK_CONTROL_URL="" ARK_ESPLORA_URL="" ARK_SERVER_URL="" \
		cargo check -p wasm-testing --tests \
		--no-default-features --features wasm \
		--target wasm32-unknown-unknown

# The wasm-testing build does not enable "nwc", so the nostr stack would only
# be found broken on wasm by someone building it by hand.
check-wasm-nwc:
	cargo check -p bark-wallet \
		--no-default-features --features nwc,wasm-web,indexed-db,onchain-bdk \
		--target wasm32-unknown-unknown

# barkd serves NWC by default, so nothing compiles a barkd without it unless
# it is asked for. bark-rest's own "nwc" feature is covered both ways by
# check-bark-as-libs.
check-no-nwc:
	cargo check -p bark-cli --no-default-features \
		--features tls-native-roots,barkd-swagger-ui --tests

# The released bark binaries are built with ring as their only rustls crypto
# provider (see nix/package-bark.nix for the features). A dependency update can
# enable aws-lc-rs next to it, and rustls then cannot choose between the two.
# The integration tests do not notice, because a workspace build of barkd
# differs from the release build in its features.
check-rustls-provider:
	#!/usr/bin/env bash
	set -euo pipefail
	tree=$(cargo tree --locked -p bark-cli --no-default-features \
		--features tls-webpki-roots,sqlite-bundled,barkd-swagger-ui,barkd-web-ui,barkd-nwc \
		-e features -i rustls)
	! grep 'rustls feature "aws-lc-rs"' <<< "$tree"

# bark-ffi builds no binding layer by default, so the workspace build only
# compiles its shared core. Each layer is checked here, with and without NWC.
check-ffi:
	cargo check -p bark-ffi --features uniffi --tests
	cargo check -p bark-ffi --features uniffi,nwc --tests
	cargo check -p bark-ffi --features wasm-web --target wasm32-unknown-unknown
	cargo check -p bark-ffi --features wasm-web,nwc --target wasm32-unknown-unknown

# The bark-ffi tests run on the uniffi layer only.
test-ffi:
	cargo test -p bark-ffi --features uniffi
	cargo test -p bark-ffi --features uniffi,nwc

check-lib-arithmetic:
	cargo clippy -p ark-lib --tests

check-fuzz:
	cargo check --manifest-path fuzz/Cargo.toml --all-targets

check-release:
	cargo check --release -p bark-cli -p bark-server

check-bark-as-libs:
	cargo check -p ark-lib
	cargo check -p ark-lib --no-default-features
	cargo check -p bark-bitcoin-ext
	cargo check -p bark-bitcoin-ext --no-default-features
	cargo check -p bark-wallet
	cargo check -p bark-wallet -F native --no-default-features
	cargo check -p bark-json
	cargo check -p bark-json --no-default-features
	cargo check -p bark-nwc
	cargo check -p bark-nwc --no-default-features
	cargo check -p bark-rest
	cargo check -p bark-rest --no-default-features
	cargo check -p bark-rest-client

# Confirms bark-wallet is still consumable as a plain crates.io dependency.
check-use-bark-as-dependency:
	rm -rf barktest
	cargo init barktest
	cd barktest && cargo add bark-wallet && cargo update && cargo build

checks: prechecks check-lib-arithmetic check-wasm-tests check-wasm-nwc check-no-nwc check-ffi check-rustls-provider check

check-commits:
	bash contrib/check-commits.sh

build:
	cargo version
	cargo build --workspace

build-ci:
	cargo version
	cargo build --profile ci --workspace --bins --examples

build-unit-tests-ci:
	cargo nextest archive --cargo-profile ci --workspace --exclude ark-testing \
		--features bark-wallet/nwc \
		--archive-file {{CARGO_TARGET}}/ci/unit-tests.tar.zst --zstd-level 3

build-integration-tests-ci:
	cargo nextest archive --cargo-profile ci --package ark-testing \
		--archive-file {{CARGO_TARGET}}/ci/integration-tests.tar.zst --zstd-level 3

build-bins:
	cargo build --workspace --bins

build-examples:
	cargo build --workspace --examples

ensure-build-bins:
	#!/usr/bin/env bash
	set -euo pipefail
	if [ -z "${ASSUME_BUILT:-}" ]; then
		just build-bins
	else
		echo "ASSUME_BUILT is set, skipping build"
	fi

ensure-build-examples:
	#!/usr/bin/env bash
	set -euo pipefail
	if [ -z "${ASSUME_BUILT:-}" ]; then
		just build-examples
	else
		echo "ASSUME_BUILT is set, skipping build"
	fi

build-codecov:
	#!/usr/bin/env bash
	set -euo pipefail
	source <(cargo llvm-cov show-env --export-prefix)
	cargo llvm-cov clean --workspace
	cargo build --workspace

build-msrv-lib:
	cd testing/msrv-lib && cargo build

build-bark-wasm:
	cargo build --target wasm32-unknown-unknown --lib --no-default-features \
		-p ark-lib --features wasm-web
	cargo build --target wasm32-unknown-unknown --lib --no-default-features \
		-p bark-bitcoin-ext --features wasm-web
	cargo build --target wasm32-unknown-unknown --lib --no-default-features \
		-p bark-server-rpc --features tonic-web
	cargo build --target wasm32-unknown-unknown --lib --no-default-features \
		-p bark-wallet --features wasm-web
	cargo build --target wasm32-unknown-unknown --lib --no-default-features \
		-p bark-wallet --features wasm-web,indexed-db

build-lib-wasm-release:
	cd lib/ && cargo build --release --target wasm32-unknown-unknown --lib --features wasm-web

docker-pull:
	if [ -n "${LIGHTNINGD_DOCKER_IMAGE-""}" ]; then docker image inspect "$LIGHTNINGD_DOCKER_IMAGE" > /dev/null 2>&1 && echo "Image already exists locally." || (echo "Image not found locally. Pulling..." && docker pull "$LIGHTNINGD_DOCKER_IMAGE"); fi

# bark-wallet's "nwc" feature is off by default, so its tests are only built
# when asked for.
test-unit TEST="":
	cargo nextest run --no-fail-fast --profile {{NEXTEST_PROFILE}} --workspace \
		--exclude ark-testing --features bark-wallet/nwc {{TEST}}
alias unit := test-unit

test-unit-prebuilt:
	cargo nextest run --archive-file {{CARGO_TARGET}}/ci/unit-tests.tar.zst

test-doc:
	cargo test --doc

test-unit-codecov TEST="":
	cargo llvm-cov nextest --profile {{NEXTEST_PROFILE}} --workspace \
		--exclude ark-testing --features bark-wallet/nwc --no-report {{TEST}}

test-integration TEST="": ensure-build-bins docker-pull
	# `upgrade` is excluded like `tor`: it needs a release fetched up front.
	cargo nextest run --no-fail-fast --profile {{NEXTEST_PROFILE}} --package ark-testing \
		-E 'not binary(tor) and not binary(server-migrations) and not binary(upgrade) and not binary(signet)' {{TEST}}
alias int := test-integration

# Run the server upgrade/migration tests. Requires OLD_CAPTAIND_EXEC to
# point at a previous captaind release binary, e.g.:
#   OLD_CAPTAIND_EXEC=/opt/second/captaind-0.9.1 just int-server-migrations
test-integration-server-migrations TEST="": ensure-build-bins docker-pull
	cargo nextest run --no-fail-fast --profile {{NEXTEST_PROFILE}} --package ark-testing \
		--test server-migrations {{TEST}}
alias int-server-migrations := test-integration-server-migrations

# Start an action on a released bark, finish it on this build, checking a new
# migration doesn't strand an in-flight payment. See
# contrib/agents/skills/upgrade-tests.md.
#
#   OLD_BARK_EXEC=$(python3 contrib/fetch-bark-release.py --version 0.9.1) \
#     just int-upgrade
#
# USE_FILESTORE=1 runs the same upgrades on the filestore backend. TEST is a
# plain substring, not a nextest `-E` expression: it is interpolated unquoted.
[doc("run the upgrade tests (needs OLD_BARK_EXEC)")]
test-integration-upgrade TEST="": ensure-build-bins docker-pull
	#!/usr/bin/env bash
	set -euo pipefail
	if [[ -z "${OLD_BARK_EXEC:-}" ]]; then
		echo "OLD_BARK_EXEC is not set; see the recipe comment" >&2
		exit 1
	fi
	cargo nextest run --no-fail-fast --profile {{NEXTEST_PROFILE}} --package ark-testing \
		--test upgrade {{TEST}}
alias int-upgrade := test-integration-upgrade

# run integration tests for bark and barkd test files only
test-integration-bark: ensure-build-bins docker-pull
	cargo nextest run --no-fail-fast --profile {{NEXTEST_PROFILE}} --package ark-testing \
		--test bark-legacy-compat --test bark-legacy-non-compat \
		--test barkd-compat --test barkd-non-compat
alias int-bark := test-integration-bark

# Run the integration tests that drive wallet actions (bark, barkd, bark-sdk)
# double-driving every action step (BARK_DOUBLE_DRIVE_ACTIONS) to check
# reentrancy.
[doc("run the bark/barkd/bark-sdk integration tests double-driving every action step to check reentrancy")]
test-integration-bark-int-action-reentrancy TEST="": ensure-build-bins docker-pull
	BARK_DOUBLE_DRIVE_ACTIONS=1 \
		cargo nextest run --no-fail-fast --profile {{NEXTEST_PROFILE}} --package ark-testing \
		--test bark-legacy-compat --test bark-legacy-non-compat \
		--test barkd-compat --test barkd-non-compat --test bark-sdk {{TEST}}
alias int-bark-int-action-reentrancy := test-integration-bark-int-action-reentrancy

# Must not run under backward-compat mode (BARK_EXEC override has no effect
# on tests linked against the current bark-wallet crate).
test-integration-bark-sdk: ensure-build-bins docker-pull
	cargo nextest run --no-fail-fast --profile {{NEXTEST_PROFILE}} --package ark-testing \
		--test bark-sdk
alias int-bark-sdk := test-integration-bark-sdk

# run tor integration tests
test-integration-tor: ensure-build-bins docker-pull
	cargo nextest run --no-fail-fast --profile {{NEXTEST_PROFILE}} --package ark-testing \
		--test tor
alias int-tor := test-integration-tor

test-integration-signet TEST="": ensure-build-bins
	cargo nextest run --no-fail-fast --profile {{NEXTEST_PROFILE}} --package ark-testing \
		--test signet {{TEST}}
alias int-signet := test-integration-signet

# run integration tests for core and server test files only
test-integration-core: ensure-build-bins docker-pull
	cargo nextest run --no-fail-fast --profile {{NEXTEST_PROFILE}} --package ark-testing \
		--test core --test server
alias int-core := test-integration-core

test-integration-prebuilt TEST="": docker-pull
	cargo nextest run --archive-file {{CARGO_TARGET}}/ci/integration-tests.tar.zst {{TEST}}

test-integration-bark-prebuilt: docker-pull
	cargo nextest run --archive-file {{CARGO_TARGET}}/ci/integration-tests.tar.zst \
		-E 'binary(=bark-legacy-compat) + binary(=bark-legacy-non-compat) + binary(=barkd-compat) + binary(=barkd-non-compat)'

# run the tests that also run against older bark releases
test-integration-compat-prebuilt: docker-pull
	cargo nextest run --archive-file {{CARGO_TARGET}}/ci/integration-tests.tar.zst \
		-E 'binary(=bark-legacy-compat) + binary(=barkd-compat)'

test-integration-bark-sdk-prebuilt: docker-pull
	cargo nextest run --archive-file {{CARGO_TARGET}}/ci/integration-tests.tar.zst \
		-E 'binary(=bark-sdk)'

test-integration-core-prebuilt: docker-pull
	cargo nextest run --archive-file {{CARGO_TARGET}}/ci/integration-tests.tar.zst \
		-E 'binary(core) + binary(server)'

test-integration-upgrade-prebuilt: docker-pull
	cargo nextest run --archive-file {{CARGO_TARGET}}/ci/integration-tests.tar.zst \
		-E 'binary(=upgrade)'

test-integration-bark-int-prebuilt: docker-pull
	RUST_MIN_STACK=33554432 \
	cargo nextest run --archive-file {{CARGO_TARGET}}/ci/integration-tests.tar.zst \
		-E 'binary(=bark-legacy-compat) + binary(=bark-legacy-non-compat) + binary(=barkd-compat) + binary(=barkd-non-compat) + binary(=bark-sdk)'

test-integration-server-migrations-prebuilt: docker-pull
	cargo nextest run --archive-file {{CARGO_TARGET}}/ci/integration-tests.tar.zst \
		-E 'binary(=server-migrations)'

test-integration-codecov TEST="": docker-pull
	#!/usr/bin/env bash
	set -euo pipefail
	source <(cargo llvm-cov show-env --export-prefix)
	cargo nextest run --profile {{NEXTEST_PROFILE}} --package ark-testing -E 'not binary(signet)' {{TEST}}
alias int-cov := test-integration-codecov

test-integration-esplora TEST="": ensure-build-bins docker-pull
	CHAIN_SOURCE=esplora just int "{{TEST}}"
alias int-esplora := test-integration-esplora

test-integration-esplora-codecov TEST="": docker-pull
	#!/usr/bin/env bash
	set -euo pipefail
	source <(cargo llvm-cov show-env --export-prefix)
	CHAIN_SOURCE=esplora cargo nextest run --profile {{NEXTEST_PROFILE}} \
		--package ark-testing -E 'not binary(signet)' {{TEST}}

test-integration-mempool TEST="": ensure-build-bins docker-pull
	CHAIN_SOURCE=mempool just int "{{TEST}}"
alias int-mempool := test-integration-mempool

test-integration-mempool-codecov TEST="": docker-pull
	#!/usr/bin/env bash
	set -euo pipefail
	source <(cargo llvm-cov show-env --export-prefix)
	CHAIN_SOURCE=mempool cargo nextest run --profile {{NEXTEST_PROFILE}} \
		--package ark-testing -E 'not binary(signet)' {{TEST}}

test-integration-all-codecov: docker-pull
	just test-integration-codecov
	just test-integration-mempool-codecov
alias int-all-cov := test-integration-all-codecov

test-all-codecov:
	just test-unit-codecov
	just test-integration-all-codecov
test: test-unit test-integration test-integration-esplora test-integration-mempool

test-wasm TEST="": ensure-build-bins docker-pull
	CHAIN_SOURCE=esplora cargo run -p wasm-testing --bin wasm-test-suite --features=bin -- "{{TEST}}"
alias wasm := test-wasm

test-wasm-signet:
	ARK_CONTROL_URL="" ARK_ESPLORA_URL="" ARK_SERVER_URL="" \
		wasm-pack test --headless --firefox bark --package wasm-testing \
		--no-default-features --features=wasm --test signet
alias wasm-signet := test-wasm-signet

# Compiles what test-wasm runs, without running it. wasm-testing reads the
# URLs at compile time, so they have to be set.
build-wasm-tests:
	cargo build -p wasm-testing --bin wasm-test-suite --features=bin
	ARK_CONTROL_URL="" ARK_ESPLORA_URL="" ARK_SERVER_URL="" \
		cargo test --no-run -p wasm-testing --lib \
		--no-default-features --features wasm \
		--target wasm32-unknown-unknown

test-wasm-unit:
	wasm-pack test --headless --firefox bark-runtime --lib
alias wasm-unit := test-wasm-unit

test-bark-wasm-indexed-db:
	wasm-pack test --headless --firefox bark --no-default-features --features 'indexed-db wasm-web' --lib

codecov-report:
	cargo llvm-cov report --html --output-dir "./target/debug/codecov/"

RUSTDOCSDIR := justfile_directory() / "rustdocs"
# This is opinionated, but doesn't matter. Any page has full search.
DEFAULT_DOCS_PATH := "bark/struct.Wallet.html"

# Generate rustdoc documentation for all crates and dependencies
[unix]
rustdocs ARG="":
	mkdir -p {{RUSTDOCSDIR}}
	cargo doc --target-dir {{RUSTDOCSDIR}} --locked --all --lib --examples {{ARG}} \
		--features "onchain-bdk indexed-db"
	echo "Open Rust docs at file://{{RUSTDOCSDIR}}/doc/{{DEFAULT_DOCS_PATH}}"

[windows]
rustdocs ARG="":
	set shell := ["cmd.exe"]
	# Repetitive because I'm currently unable to create a named variable
	# sed is converting C:\path\to\justfile_folder into /c/path/to/justfile_folder
	mkdir -p $(echo "{{JUSTFILE_DIR}}" | sed 's|\\\\|/|g' | sed 's|^\([a-zA-Z]\):|/\L\1|')/rustdocs
	cargo doc --locked --all --lib --examples --keep-going {{ARG}} \
		--target-dir $(echo "{{JUSTFILE_DIR}}" \
		| sed 's|\\\\|/|g' \
		| sed 's|^\([a-zA-Z]\):|/\L\1|')/rustdocs
	echo "Open Rust docs at file://$(echo "{{JUSTFILE_DIR}}" | sed 's|\\\\|/|g' \
		| sed 's|^\([a-zA-Z]\):|/\L\1|')/rustdocs/doc/{{DEFAULT_DOCS_PATH}}"

rustdocs-internal:
	@just rustdocs --document-private-items


# cleans most of our crates, doesn't clean grpc gens, they are sometimes slow to build
clean:
	cargo clean \
		-p ark-lib \
		-p ark-testing \
		-p bark-bitcoin-ext \
		-p bark-cli \
		-p bark-common \
		-p bark-json \
		-p bark-rest \
		-p bark-rest-client \
		-p bark-runtime \
		-p bark-server \
		-p bark-server-log \
		-p bark-server-rpc \
		-p bark-wallet \
		-p bip321 \
		-p wasm-testing

# run a single clippy lint
clippy LINT:
	cargo clippy -- -A clippy::all -W clippy::{{LINT}}


dump-server-sql-schema: ensure-build-examples
	{{EXAMPLES_DIR}}/dump-server-postgres-schema > {{SERVER_SQL_SCHEMA_PATH}}
	# Use sed to remove lines that are hard to reproduce across different systems
	sed '/^-- Dumped by .*$/d' {{SERVER_SQL_SCHEMA_PATH}} \
		| sed '/^-- Dumped from .*$/d' \
		| sed '/^\\restrict.*$/d' \
		| sed '/^\\unrestrict.*$/d' > {{SERVER_SQL_SCHEMA_PATH}}.tmp \
			&& mv {{SERVER_SQL_SCHEMA_PATH}}.tmp {{SERVER_SQL_SCHEMA_PATH}}
	echo "bark-server SQL schema written to {{SERVER_SQL_SCHEMA_PATH}}"
	chmod 644 bark/schema.sql

dump-bark-sql-schema: ensure-build-examples
	{{EXAMPLES_DIR}}/dump-sqlite-schema > {{BARK_SQL_SCHEMA_PATH}}
	echo "bark SQL schema written to {{BARK_SQL_SCHEMA_PATH}}"
	chmod 644 bark/schema.sql

dump-bark-rest-openapi-schema: ensure-build-examples
	{{EXAMPLES_DIR}}/dump_api_docs > {{BARK_OPENAPI_SCHEMA_PATH}}
	chmod 644 bark-rest/openapi.json

generate-bark-rest-client: dump-bark-rest-openapi-schema
	#!/usr/bin/env bash
	# BARK_REST_VERSION is read here (not as a top-level `:=` binding) so it
	# reflects any bump that ran earlier in the same `just` invocation,
	# e.g. `release-new-version` → `bump-workspace-versions` → this recipe.
	set -euo pipefail
	BARK_REST_VERSION=$(grep '^version = ' bark-rest/Cargo.toml | sed -E 's/^version = "([^"]+)"/\1/')
	rm -rf {{BARK_REST_CLIENT_DIR}}
	openapi-generator-cli generate \
		-i {{BARK_OPENAPI_SCHEMA_PATH}} \
		-g rust \
		-o {{BARK_REST_CLIENT_DIR}} \
		--package-name bark-rest-client \
		--artifact-version "$BARK_REST_VERSION" \
		--additional-properties packageVersion="$BARK_REST_VERSION" \
		--type-mappings DateTime=String \
		--additional-properties reqwestDefaultFeatures="rustls"
	# The template always lists chrono and serde_with. Nothing uses them: dates
	# are strings and the models come from bark-json. serde_with pulls chrono
	# into Cargo.lock.
	sed -i -e '/^chrono = /d' -e '/^serde_with = /d' {{BARK_REST_CLIENT_DIR}}/Cargo.toml
	# reqwest's rustls feature brings the aws-lc backend while bark uses ring;
	# users of this feature install a ring provider themselves. Added before
	# cargo add, which resolves the workspace and bark-cli needs the feature.
	echo 'rustls-no-provider = ["reqwest/rustls-no-provider"]' >> {{BARK_REST_CLIENT_DIR}}/Cargo.toml
	cargo add --package bark-rest-client --path bark-json
	cargo add --package bark-rest-client --path bark-rest --no-default-features
	rm {{BARK_REST_CLIENT_DIR}}/src/models/*.rs
	cp bark-rest/helpers/models.rs {{BARK_REST_CLIENT_DIR}}/src/models/mod.rs

# Append server-rpc's version to ALLOWED_BARK_VERSIONS in
# server/src/telemetry.rs if not already listed. Idempotent; never
# removes.
update-allowed-bark-versions:
	#!/usr/bin/env bash
	set -euo pipefail
	target="server/src/telemetry.rs"
	rpc_cargo="server-rpc/Cargo.toml"
	cur=$(sed -nE 's/^version = "([0-9]+\.[0-9]+\.[0-9]+)".*/\1/p' "$rpc_cargo" | head -n1)
	if [[ -z "$cur" ]]; then
		echo "couldn't find version = \"X.Y.Z\" in $rpc_cargo" >&2
		exit 1
	fi
	existing=$(awk '$0 == "const ALLOWED_BARK_VERSIONS: &[&str] = &[" { on=1; next } \
	                on && $0 == "];" { on=0 } \
	                on' "$target" \
	         | grep -oE '"[0-9]+\.[0-9]+\.[0-9]+"' \
	         | tr -d '"')
	if [[ -z "$existing" ]]; then
		echo "couldn't find ALLOWED_BARK_VERSIONS block in $target" >&2
		exit 1
	fi
	if grep -qxF "$cur" <<<"$existing"; then
		n=$(wc -l <<<"$existing")
		echo "$cur already present in ALLOWED_BARK_VERSIONS ($n entries); no change"
		exit 0
	fi
	# Sort by (length desc, semver asc) so output is stable and readable.
	sorted=$(printf '%s\n%s\n' "$existing" "$cur" | sort -u | awk '
		{ vals[NR] = $0 }
		END {
			for (i = 1; i <= NR; i++)
				for (j = 1; j <= NR - i; j++) {
					a = vals[j]; b = vals[j+1]
					la = length(a); lb = length(b)
					if (la < lb || (la == lb && semver_gt(a, b))) {
						vals[j] = b; vals[j+1] = a
					}
				}
			for (i = 1; i <= NR; i++) print vals[i]
		}
		function semver_gt(a, b,   ax, bx, i) {
			split(a, ax, "."); split(b, bx, ".")
			for (i = 1; i <= 3; i++) {
				if (ax[i]+0 > bx[i]+0) return 1
				if (ax[i]+0 < bx[i]+0) return 0
			}
			return 0
		}')
	# 5-per-line, tab-indented.
	formatted=$(echo "$sorted" | awk '
		BEGIN { line = ""; n = 0 }
		{
			if (n == 0) line = "\t\"" $0 "\","
			else        line = line " \"" $0 "\","
			n++
			if (n == 5) { print line; line = ""; n = 0 }
		}
		END { if (n > 0) print line }')
	tmp=$(mktemp)
	awk -v block="$formatted" '
		$0 == "const ALLOWED_BARK_VERSIONS: &[&str] = &[" {
			print
			print block
			skip = 1; next
		}
		skip && $0 == "];" { skip = 0; print; next }
		!skip { print }
	' "$target" > "$tmp"
	mv "$tmp" "$target"
	total=$(wc -l <<<"$sorted")
	echo "added $cur → $target ($total entries total)"

generate-static-files: update-allowed-bark-versions dump-server-sql-schema dump-bark-sql-schema generate-bark-rest-client

# Bump lockstep-group Cargo.toml versions to NEW_VERSION (idempotent).
bump-workspace-versions NEW_VERSION:
	bash contrib/bump-workspace-versions.sh {{NEW_VERSION}}

# Release cut: bump versions, regen derived files, verify build.
# Changelog, commit, tag, and push are manual.
release-new-version NEW_VERSION: (bump-workspace-versions NEW_VERSION) generate-static-files checks
	#!/usr/bin/env bash
	set -euo pipefail
	echo ""
	echo "Workspace bumped, derived state refreshed, and build verified for v{{NEW_VERSION}}."
	echo ""
	echo "Next steps (manual):"
	echo "  1. Review the diff. Verify Cargo.toml bumps hit every lockstep"
	echo "     crate and no unrelated external deps got dragged along."
	echo "  2. Merge unreleased CHANGELOG entries into CHANGELOG.md"
	echo "     (bash contrib/dump-unreleased-changelog.sh --remove to dump + clear)."
	echo "  3. git commit -am 'Release v{{NEW_VERSION}}'"
	echo "  4. Push the branch and open a merge request."
	echo "  5. After the MR is merged, tag the merge commit on master and push:"
	echo "       git tag bark-{{NEW_VERSION}} <merge-commit>"
	echo "       git push origin bark-{{NEW_VERSION}}"

# `build-msrv-lib` is invoked separately from the Dockerfile because it needs
# the .#msrv-lib nix shell rather than .#default.
#
# check-use-bark-as-dependency must stay last: it adds a crate to the
# workspace and runs `cargo update`, so anything building after it would use
# freshly resolved dependencies instead of our Cargo.lock.
[doc("pre-run every CI recipe so the CI base image ships with a warm build cache")]
ci-warmup: check build check-fuzz check-release check-bark-as-libs check-ffi test-ffi test-doc test-bark-wasm-indexed-db test-wasm-unit build-bark-wasm build-wasm-tests check-lib-arithmetic build-unit-tests-ci build-integration-tests-ci build-ci check-use-bark-as-dependency

[doc("build the dev shells and all flake packages and push them to the bark cachix cache")]
cachix-push: cachix-push-shells cachix-push-packages

cachix-push-shells:
	nix develop .#default  --profile /tmp/bark-shell-dev      -c true
	nix develop .#build    --profile /tmp/bark-shell-build    -c true
	nix develop .#ci       --profile /tmp/bark-shell-ci       -c true
	nix develop .#msrv-lib --profile /tmp/bark-shell-msrv-lib -c true
	cachix push bark /tmp/bark-shell-dev
	cachix push bark /tmp/bark-shell-build
	cachix push bark /tmp/bark-shell-ci
	cachix push bark /tmp/bark-shell-msrv-lib

# Builds and pushes every package of the flake for this system, including
# the vendored cargo deps, the generated barkd client, the bark-web node
# modules
[doc("build every flake package and push it with its build closure to the bark cachix cache")]
cachix-push-packages:
	#!/usr/bin/env bash
	set -euo pipefail
	system=$(nix eval --raw --impure --expr builtins.currentSystem)
	for pkg in $(nix eval --json ".#packages.$system" --apply builtins.attrNames | jq -r '.[]')
	do
		echo "Building and pushing $pkg"
		nix build --no-link ".#$pkg"
		nix-store -qR --include-outputs "$(nix path-info --derivation ".#$pkg")" \
			| grep -v '\.drv$' \
			| xargs cachix push bark
	done

[doc("build a single nix release package and copy its binaries into build/ suffixed with the target triple")]
_nix-build-collect package target:
	#!/usr/bin/env bash
	set -euo pipefail
	mkdir -p build
	out=$(nix build --no-link --print-out-paths ${NIX_BUILD_FLAGS:-} ".#{{package}}-{{target}}")
	for bin in "$out"/bin/*
	do
		name=$(basename "$bin")
		if [[ "$name" == *.exe ]]; then
			dest="build/${name%.exe}-{{target}}.exe"
		else
			dest="build/$name-{{target}}"
		fi
		install -m 755 "$bin" "$dest"
		echo "$dest"
	done

# Like _nix-build-collect bark, but embeds a specific bark-web version (any
# ref on the bark-web repo: a vX.Y.Z tag, a branch, or a commit) instead of
# the flake.lock pin, through the BARK_WEB_VERSION env var (which requires
# an impure build). Builds for this machine's target unless given another.
nix-build-bark-web-version version target=HOST_TARGET:
	BARK_WEB_VERSION={{version}} NIX_BUILD_FLAGS=--impure \
		just _nix-build-collect bark {{target}}

nix-build-bark-all:
	#!/usr/bin/env bash
	set -euo pipefail
	for target in \
		x86_64-unknown-linux-gnu \
		x86_64-unknown-linux-musl \
		aarch64-unknown-linux-musl \
		armv7-unknown-linux-musleabihf \
		x86_64-apple-darwin \
		aarch64-apple-darwin \
		x86_64-pc-windows-gnu
	do
		just _nix-build-collect bark "$target"
	done
	just _nix-build-checksums

# The linux bark artifacts only, used by the nightly release.
nix-build-bark-linux:
	#!/usr/bin/env bash
	set -euo pipefail
	for target in \
		x86_64-unknown-linux-gnu \
		x86_64-unknown-linux-musl \
		aarch64-unknown-linux-musl \
		armv7-unknown-linux-musleabihf
	do
		just _nix-build-collect bark "$target"
	done
	just _nix-build-checksums

nix-build-server-all:
	#!/usr/bin/env bash
	set -euo pipefail
	for target in \
		x86_64-unknown-linux-gnu \
		x86_64-unknown-linux-musl
	do
		just _nix-build-collect bark-server "$target"
	done
	just _nix-build-checksums

nix-build-all: nix-build-bark-all nix-build-server-all

# Like nix-build-all, but without the bark cachix cache
[doc("nix-build-all without the bark cachix cache, to check a release against what the sources produce")]
nix-build-all-no-cachix:
	NIX_BUILD_FLAGS="--option substituters https://cache.nixos.org --option accept-flake-config false ${NIX_BUILD_FLAGS:-}" \
		just nix-build-all

# Regenerates build/SHA256SUMS over all collected artifacts. Removed first so
# the glob can't pick up a stale copy and hash the file into itself; LC_ALL=C
# so the ordering doesn't depend on the locale.
_nix-build-checksums:
	#!/usr/bin/env bash
	set -euo pipefail
	cd build
	rm -f SHA256SUMS
	LC_ALL=C sha256sum * > SHA256SUMS
	cat SHA256SUMS
