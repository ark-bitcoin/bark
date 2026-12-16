FROM docker.io/ubuntu:26.04

# Everything that runs a build or a CI helper needing real tools does so
# inside the nix devShells (jobs wrap their commands in the contrib/ci-env scripts),
# so the packages here only cover what runs outside any shell: the runner's
# checkout and before_script (git, sudo), registry pushes (podman, buildah,
# qemu-user-static, passt), repo mirroring (openssh-client) and the nix
# install itself (curl, xz-utils).
RUN apt-get update && apt-get install -y --no-install-recommends \
	ca-certificates \
	curl \
	git \
	xz-utils \
	sudo \
	podman \
	buildah \
	openssh-client \
	qemu-user-binfmt \
	passt \
	&& rm -rf /var/lib/apt/lists/*

ENV RUST_BACKTRACE=full \
	CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_DEBUG=true \
	DEBIAN_FRONTEND=noninteractive \
	PATH=/home/nixuser/.nix-profile/bin:/home/nixuser/.nix-profile/sbin:/home/nixuser/.nix-profile/lib:/nix/var/nix/profiles/default/bin:$PATH \
	NIX_PATH=/nix/var/nix/profiles/per-user/nixuser/channels \
	NIX_PROFILES="/nix/var/nix/profiles/default /nixuser/.nix-profile"
RUN echo '* soft nproc 65535' >> /etc/security/limits.conf && \
	echo '* hard nproc 65535' >> /etc/security/limits.conf

RUN mkdir -p /nix && \
	groupadd -r nixbld -g 30000 && \
	for i in $(seq 1 32); do \
		useradd -r -u $((30000 + i)) -g nixbld -G nixbld -M -N nixbld$i; \
	done

RUN useradd -m -s /bin/bash -g nixbld -G nixbld nixuser
RUN echo "nixuser ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers.d/nixuser && chmod 0440 /etc/sudoers.d/nixuser
USER nixuser
WORKDIR /home/nixuser

RUN mkdir -p ~/.config/containers && \
	echo '{"default":[{"type":"insecureAcceptAnything"}],"transports":{"docker":{"":[{"type":"insecureAcceptAnything"}]},"docker-archive":{"":[{"type":"insecureAcceptAnything"}]}}}' > ~/.config/containers/policy.json
RUN sudo mkdir -p /etc/containers && \
	echo '[storage]'      | sudo tee    /etc/containers/storage.conf && \
	echo 'driver = "vfs"' | sudo tee -a /etc/containers/storage.conf
# Pinned, not `curl https://nixos.org/nix/install | bash`: that URL 302s to
# whatever release is current, so the image took an unreviewed script on every
# rebuild. The installer self-verifies its tarball, but against a hash embedded
# in the script -- so the script is the trust anchor and the one thing that was
# unchecked. Holding the hash here makes a changed upstream file fail the build.
# To bump: set NIX_VERSION, then
#   curl -sL https://releases.nixos.org/nix/nix-$NIX_VERSION/install.sha256
ARG NIX_VERSION=2.35.6
ARG NIX_INSTALLER_SHA256=6f7bf206efb54cd4941fb274930dbc74fdfc16fcb06757ef261c8d7d69cfd60e
RUN curl -fsSL -o /tmp/nix-install "https://releases.nixos.org/nix/nix-${NIX_VERSION}/install" && \
	echo "${NIX_INSTALLER_SHA256}  /tmp/nix-install" | sha256sum -c - && \
	bash /tmp/nix-install --daemon && \
	rm -f /tmp/nix-install && \
	sudo chown -R nixuser:nixbld /nix && \
	. /etc/profile.d/nix.sh && \
	nix-env --version

RUN mkdir -p ~/.config/nix && \
	echo "experimental-features = nix-command flakes" >> ~/.config/nix/nix.conf

RUN mkdir -p /nix/var/nix/profiles/per-user/nixuser/channels

# Normalize source paths in rustc metadata so this pre-built target/
# (at /home/nixuser/bark) is fingerprint-compatible with what CI produces
# from $CI_PROJECT_DIR (typically /builds/ark-bitcoin/bark). Uses
# CARGO_BUILD_RUSTFLAGS rather than RUSTFLAGS so wasm builds still pick
# up target.wasm32-unknown-unknown.rustflags from .cargo/config.toml
# (env RUSTFLAGS would override that and drop the getrandom cfg).
# Local devs never set these vars, so their builds are unaffected. Keep
# in sync with .gitlab-ci.yml.
ENV CARGO_BUILD_RUSTFLAGS="--remap-path-prefix=/builds/ark-bitcoin/bark=/build --remap-path-prefix=/home/nixuser/bark=/build"
ENV CARGO_INCREMENTAL=0
ENV NIX_CONFIG="accept-flake-config = true"
RUN echo "extra-trusted-users = nixuser" | sudo tee -a /etc/nix/nix.conf && \
	echo "extra-substituters = https://bark.cachix.org" | sudo tee -a /etc/nix/nix.conf && \
	echo "extra-trusted-public-keys = bark.cachix.org-1:Iaihe4ABbOQz1CHBoYUZS/sHVAcISasJZ+lL3I4gRB0=" | sudo tee -a /etc/nix/nix.conf && \
	echo "max-jobs = 4" | sudo tee -a /etc/nix/nix.conf && \
	echo "cores = 8" | sudo tee -a /etc/nix/nix.conf

RUN echo "clone bark" && \
	git clone -b master https://gitlab.com/ark-bitcoin/bark.git

# Build the devShells and pre-build the nix release packages, and pin them as
# GC roots. Release jobs rebuild only what changed since (the dependency
# derivations stay valid as long as the Cargo.tomls/lock don't change), so
# this keeps tag pipelines fast. Everything goes into one nix build, so
# max-jobs can overlap independent builds (the shells' daemons, the release
# packages' single-threaded LTO links); the loop after it only adds the GC
# root links.
RUN echo "build nix devShells and release packages and pin as GC roots" && \
	. /etc/profile.d/nix.sh && \
	cd ~/bark && \
	nix flake archive && \
	mkdir -p /home/nixuser/.nix-gc-roots && \
	shells="default ci msrv-lib" && \
	pkgs="bark-x86_64-unknown-linux-gnu \
		bark-x86_64-unknown-linux-musl \
		bark-aarch64-unknown-linux-musl \
		bark-armv7-unknown-linux-musleabihf \
		bark-x86_64-apple-darwin \
		bark-aarch64-apple-darwin \
		bark-x86_64-pc-windows-gnu \
		bark-server-x86_64-unknown-linux-gnu \
		bark-server-x86_64-unknown-linux-musl" && \
	nix build --no-link \
		$(for shell in $shells; do echo ".#devShells.x86_64-linux.$shell"; done) \
		$(for pkg in $pkgs; do echo ".#$pkg"; done) && \
	for shell in $shells; do \
		nix build ".#devShells.x86_64-linux.$shell" --out-link "/home/nixuser/.nix-gc-roots/dev-$shell"; \
	done && \
	for pkg in $pkgs; do \
		nix build ".#$pkg" --out-link "/home/nixuser/.nix-gc-roots/$pkg"; \
	done

# CI uses memcached and builds its own test archives, so neither the local
# sccache directory nor the archives belong in the image.
RUN echo "build bark" && \
	. /etc/profile.d/nix.sh && \
	cd ~/bark && \
	nix develop .#msrv-lib --command bash -c "just build-msrv-lib" && \
	nix develop .#ci       --command bash -c "just ci-warmup && (sccache --stop-server || true)" && \
	rm -rf ~/.cache/sccache target/ci/*.tar.zst
