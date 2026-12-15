{ system, pkgs, lib, fenix, slog-tools, buildShell, rustTargetWasm,
}:
let
	bitcoinVersion = "32.1";
	lightningVersion = "26.06.10";
	holdPluginRevision = "efc7d5f50470ed9d87b2b3b9c99c049da72de91a";
	esploraElectrsRevision = "ef4417921511610fe8c9663020ce7b835cb1f14a";
	mempoolElectrsRevision = "v3.3.0";
	# cosignerd v0.2.0
	cosignerdRevision = "4a6e87ecaff7c792f32ebeaec52bb78139ff619e";

	isDarwin = pkgs.stdenv.hostPlatform.isDarwin;

	rustToolchain = buildShell.rustToolchain;
	# this toolchain is used to build the internal tools
	rustBuildToolchain = fenix.packages.${system}.combine [
		rustToolchain.rustc
		rustToolchain.cargo
		rustToolchain.rust-src
		rustToolchain.llvm-tools
		rustToolchain.rust-std
	];
	rustPlatform = pkgs.makeRustPlatform {
		cargo = rustBuildToolchain;
		rustc = rustBuildToolchain;
	};

	postgresql = pkgs.postgresql_17;

	bitcoin = pkgs.bitcoind.overrideAttrs (old: {
		version = bitcoinVersion;
		src = pkgs.fetchurl {
			urls = [ "https://bitcoincore.org/bin/bitcoin-core-${bitcoinVersion}/bitcoin-${bitcoinVersion}.tar.gz" ];
			sha256 = "sha256-pfL2HjLPf3kGQcnsMGo8iMp7WlVpRpVrHzX/1+J4E/k=";
		};
		# nixpkgs' bitcoind gpg-verifies the release SHA256SUMS in preUnpack,
		# but its checksum files are pinned to the nixpkgs version, which our
		# version pin above rewires to URLs that don't match those hashes. The
		# source is already pinned by sha256 here, so skip the verification.
		preUnpack = "";
		cmakeFlags = (old.cmakeFlags or []) ++ [
			"-DENABLE_IPC=OFF"
		];
		doCheck = false;
	});

	hal = rustPlatform.buildRustPackage rec {
		pname = "hal";
		version = "0.11.0";
		src = pkgs.fetchCrate {
			inherit pname version;
			sha256 = "sha256-itPsD6C4buTloUFa1YH1ebCCTRlCIHuZiGANifgrHbA=";
		};
		cargoHash = "sha256-iSiqz62jZlZDQS95k+2o1jae0oCItB/RhHUpWvE05pY=";
	};

	esploraElectrs = rustPlatform.buildRustPackage rec {
		pname = "esplora-electrs";
		version = "99.99.99";
		src = pkgs.fetchFromGitHub {
			owner = "Blockstream";
			repo = "electrs";
			rev = esploraElectrsRevision;
			hash = "sha256-EO5LXZANwIME0Y4XknQSSmx3X7dQ/ny9fp1ldkloPvk=";
		};

		nativeBuildInputs = [ rustPlatform.bindgenHook ];
		buildInputs = [ pkgs.llvmPackages.clang ];
		doCheck = false;
		cargoLock.lockFile = "${src}/Cargo.lock";
		cargoLock.outputHashes = {
			"electrum-client-0.8.0" = "sha256-HDRdGS7CwWsPXkA1HdurwrVu4lhEx0Ay8vHi08urjZ0=";
			"electrumd-0.1.0" = "sha256-Js4gc/XvokWpPGQGPnWcak2Bt6DNQcosT3CkY841z2c==";
			"jsonrpc-0.12.0" = "sha256-lSNkkQttb8LnJej4Vfe7MrjiNPOuJ5A6w5iLstl9O1k=";
		};
	};

	mempoolElectrs = rustPlatform.buildRustPackage rec {
		pname = "mempool-electrs";
		version = "99.99.99";
		src = pkgs.fetchFromGitHub {
			owner = "mempool";
			repo = "electrs";
			rev = mempoolElectrsRevision;
			hash = "sha256-oxeD/z+jCe1dG9tmgYy5AUJKCuX3QNErR5gIARhhoZY=";
		};

		nativeBuildInputs = [ rustPlatform.bindgenHook ];
		buildInputs = [ pkgs.llvmPackages.clang ];
		doCheck = false;
		cargoLock.lockFile = "${src}/Cargo.lock";
		cargoLock.outputHashes = {
			"electrum-client-0.8.0" = "sha256-HDRdGS7CwWsPXkA1HdurwrVu4lhEx0Ay8vHi08urjZ0=";
		};
	};

	clightning = (if isDarwin then null else pkgs.clightning.overrideAttrs (old: {
		version = lightningVersion;
		src = pkgs.fetchurl {
			url = "https://github.com/ElementsProject/lightning/releases/download/v${lightningVersion}/clightning-v${lightningVersion}.zip";
			hash = "sha256-SRRWHm0QjazKAYPX5rOxwiTFgFl93Ls5cpnvWw/MMjA=";
		};
		makeFlags = [ "VERSION=v${lightningVersion}" ];
		postPatch = (old.postPatch or "") + ''
			chmod +x devtools/blockreplace.py
			patchShebangs devtools/blockreplace.py
			# The v26.06.10 release zip has timestamps in the future, which
			# makes make rerun ./configure forever.
			find . -exec touch -h -d @1 {} +
		'';
		preInstall = ''
			mkdir -p $out/libexec/c-lightning/plugins/
			touch $out/libexec/c-lightning/plugins/clnrest
		'';
	}));

	cln-grpc = rustPlatform.buildRustPackage rec {
		pname = "cln-grpc";
		version = "99.99.99";
		src = pkgs.fetchFromGitHub {
			owner = "ElementsProject";
			repo = "lightning";
			rev = "v${lightningVersion}";
			hash = "sha256-NMy7nr2xfP7JX2QY/zYvnxWQYtyhcb2uvqGljyTgYjM=";
		};
		buildAndTestSubdir = "plugins/grpc-plugin";
		nativeBuildInputs = [ rustBuildToolchain pkgs.protobuf ];
		buildInputs = (if isDarwin then [ pkgs.darwin.apple_sdk.frameworks.Security ] else []);
		doCheck = false;
		cargoLock.lockFile = "${src}/Cargo.lock";
		cargoHash = "sha256-UOhoqVs7nxZ98v2lJrAOc/qT8bcSPHekloUObI7wuJc=";
		postUnpack = ''
			rm ${src.name}/configure
		'';
	};

	hold-invoice = rustPlatform.buildRustPackage rec {
		pname = "hold-invoice";
		version = holdPluginRevision;
		src = pkgs.fetchFromGitLab {
			owner = "ark-bitcoin";
			repo = "hold";
			rev = holdPluginRevision;
			hash = "sha256-alFEXDfurp0jZdt4jH6YnaVvsSmv4eXwiWs0TU88Se4=";
		};
		nativeBuildInputs = [ rustBuildToolchain pkgs.protobuf rustPlatform.bindgenHook pkgs.go pkgs.git pkgs.perl ];
		buildInputs = [
			pkgs.sqlite
			postgresql
		] ++ (if isDarwin then [
			pkgs.darwin.apple_sdk.frameworks.Security
		] else []);
		doCheck = false;
		cargoLock.lockFile = "${src}/Cargo.lock";
	};

	cln-plugins = pkgs.linkFarm "plugins" {
		"cln-grpc" = "${cln-grpc}/bin/cln-grpc";
		"hold" = "${hold-invoice}/bin/hold";
	};

	# The daemons of the cosignerd release the snot crates in Cargo.lock come
	# from: a lock bump that leaves cosignerdRevision behind fails here.
	cosignerdPackages = let
		cargoLock = builtins.fromTOML (builtins.readFile ../Cargo.lock);
		locked = (lib.findFirst (p: p.name == "snot-protocol") null cargoLock.package).version;
		daemons = (builtins.getFlake "gitlab:ark-bitcoin/cosignerd/${cosignerdRevision}").packages.${system};
	in assert lib.assertMsg (daemons.cosignerd.version == locked)
		"cosignerd ${cosignerdRevision} is ${daemons.cosignerd.version}, Cargo.lock has ${locked}";
		daemons;

	env = buildShell.env // {
		POSTGRES_BINS = "${postgresql}/bin";
		BITCOIND_EXEC = "${bitcoin}/bin/bitcoind";
		ESPLORA_ELECTRS_EXEC = "${esploraElectrs}/bin/electrs";
		MEMPOOL_ELECTRS_EXEC = "${mempoolElectrs}/bin/electrs";
		LIGHTNINGD_EXEC = if isDarwin then null else "${clightning}/bin/lightningd";
		LIGHTNINGD_DOCKER_IMAGE = if isDarwin then "docker.io/secondark/cln-hold:v${lightningVersion}-${builtins.substring 0 7 holdPluginRevision}" else null;
		LIGHTNINGD_PLUGIN_DIR = if isDarwin then "/plugins" else "${cln-plugins}";
		TOR_EXEC = "${pkgs.tor}/bin/tor";
		COSIGNERD_EXEC = "${cosignerdPackages.cosignerd}/bin/cosignerd";
		REGISTRYD_EXEC = "${cosignerdPackages.registryd}/bin/registryd";
		# For CC crate to compile C code to WASM
		CC_wasm32_unknown_unknown = "${pkgs.llvmPackages.clang-unwrapped}/bin/clang";
		AR_wasm32_unknown_unknown = "${pkgs.llvmPackages.bintools-unwrapped}/bin/llvm-ar";
		CFLAGS_wasm32_unknown_unknown = "--target=wasm32-unknown-unknown";
	};

in {
	inherit env;

	shell = pkgs.mkShell (env // {
		# extend our build shell
		inputsFrom = [ buildShell.shell ];

		packages = [
			(fenix.packages.${system}.combine [
				rustToolchain.rustc
				rustToolchain.cargo
				rustToolchain.rust-src
				rustToolchain.llvm-tools
				rustToolchain.rust-std
				rustToolchain.rust-analyzer
				rustTargetWasm
			])

			slog-tools

			# for development
			hal

			# for all tests
			pkgs.cargo-nextest

			# for CI advisory scans against Cargo.lock (RustSec db)
			pkgs.cargo-audit

			# for inspecting tokio runtime tasks (paired with the
			# `tokio-console` cargo feature on bark-server)
			pkgs.tokio-console

			# for integration tests
			postgresql
			bitcoin
			clightning
			pkgs.python3 # for clightning
			esploraElectrs
			mempoolElectrs
			pkgs.tor

			# For CI images
			pkgs.coreutils
			pkgs.which
			pkgs.git
			pkgs.glab
			pkgs.gnugrep

			# for rust-bitcoinkernel build
			pkgs.cmake
			pkgs.boost.dev

			# for WASM development
			pkgs.wasm-pack
			pkgs.wabt
			pkgs.firefox
			pkgs.geckodriver
			# pinned to the wasm-bindgen version in Cargo.lock (the test
			# runner errors out on version mismatch).
			pkgs.wasm-bindgen-cli_0_2_114

		] ++ (
			if isDarwin then [
				pkgs.docker
			] else [
				# doesn't work on darwin
				pkgs.cargo-llvm-cov
			]
		);

	});
}
