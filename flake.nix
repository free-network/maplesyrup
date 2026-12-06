{
  description = "maplesyrup: Matrix <-> Freenet River and Radica bridge";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  # Radica's own JS, as an independent peer for the e2e tests (tests/radica/peer.mjs).
  inputs.radica = { url = "github:scobru/radica/ca8547f9"; flake = false; };
  # The Reed-Solomon code Radica's UI chunks big files with (its ui/package-lock.json pin).
  inputs.freenet-blob = { url = "github:scobru/freenet-blob/6164cc59e267358c1766fa0955c58d99e58a23eb"; flake = false; };

  outputs = { self, nixpkgs, radica, freenet-blob }:
    let
      # nixpkgs 26.11 dropped x86_64-darwin.
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      src = pkgs: pkgs.lib.fileset.toSource {
        root = ./.;
        # The example config is parsed by a unit test.
        fileset = pkgs.lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./src ./migrations ./tests ./radica-wasm ./maplesyrup.example.toml ];
      };

      # freenet-core node (nixpkgs' `freenet` is the unrelated Java Freenet 0.7).
      freenet = pkgs: pkgs.rustPlatform.buildRustPackage rec {
        pname = "freenet";
        version = "0.2.171";
        src = pkgs.fetchCrate {
          inherit pname version;
          hash = "sha256-u2a7/zqeMTsDysD49/yFbWkUt7j4u4aghFq0E0LcxSY=";
        };
        cargoHash = "sha256-eQaAc6FAh3W6BdAHCDF/F3TEZB0Jypb2md7rQ6Dxnuc=";
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = [ pkgs.openssl pkgs.zstd pkgs.sqlite pkgs.jemalloc ];
        env.JEMALLOC_OVERRIDE = "${pkgs.jemalloc}/lib/libjemalloc.so";
        doCheck = false;
        meta.mainProgram = "freenet";
      };

      # Radica's attester/ and shared/ code with attester's npm dependencies installed, as bridge-matrix/'s
      # Dockerfile lays them out.
      radicaJs = pkgs: let
        modules = pkgs.importNpmLock.buildNodeModules { npmRoot = "${radica}/attester"; nodejs = pkgs.nodejs; };
      in pkgs.runCommand "radica-js" { } ''
        mkdir -p $out/ui/src
        cp -r ${radica}/attester ${radica}/shared ${radica}/donate-app $out/
        cp -r ${radica}/ui/src/wasm $out/ui/src/
        cp -r ${freenet-blob} $out/freenet-blob
        chmod -R u+w $out/attester
        ln -s ${modules}/node_modules $out/attester/node_modules
      '';

      maplesyrup = pkgs: pkgs.rustPlatform.buildRustPackage {
        pname = "maplesyrup";
        version = "0.1.0";
        src = src pkgs;
        cargoLock.lockFile = ./Cargo.lock;
        # sqlx's migrate! proc-macro links SQLite on the build host.
        buildInputs = [ pkgs.sqlite ];
        # Unit tests only; the e2e suite is checks.e2e.
        cargoTestFlags = [ "--lib" "--bins" ];
        meta.mainProgram = "maplesyrup";
      };

      # Full integration suite against a real freenet node and continuwuity, once on SQLite and
      # once on Postgres. Everything runs on loopback inside the build sandbox.
      e2e = pkgs: (maplesyrup pkgs).overrideAttrs (old: {
        pname = "maplesyrup-e2e";
        nativeCheckInputs = [ (freenet pkgs) pkgs.matrix-continuwuity pkgs.postgresql pkgs.nodejs ];
        doCheck = true;
        checkPhase = ''
          runHook preCheck
          export HOME=$TMPDIR
          export FREENET_BIN=${pkgs.lib.getExe (freenet pkgs)}
          export CONTINUWUITY_BIN=${pkgs.matrix-continuwuity}/bin/conduwuit
          export RADICA_JS=${radicaJs pkgs}
          export RUST_LOG=warn
          # continuwuity's HTTP clients refuse to start without CA roots.
          export SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt

          echo "== e2e on SQLite"
          cargo test --offline --release --features e2e --test e2e -j $NIX_BUILD_CORES

          echo "== e2e on Postgres"
          initdb -D $TMPDIR/pg -U postgres --auth=trust >/dev/null
          pg_ctl -D $TMPDIR/pg -o "-k $TMPDIR -p 54329 -c listen_addresses=127.0.0.1" -w start
          trap 'pg_ctl -D $TMPDIR/pg -m immediate stop' EXIT
          MAPLESYRUP_TEST_POSTGRES=postgres://postgres@127.0.0.1:54329 \
            cargo test --offline --release --features e2e --test e2e -j $NIX_BUILD_CORES
          runHook postCheck
        '';
        installPhase = "touch $out";
      });
    in
    {
      packages = forAll (pkgs: {
        default = maplesyrup pkgs;
        maplesyrup = maplesyrup pkgs;
        freenet = freenet pkgs;
        radica-js = radicaJs pkgs;
      });

      checks = forAll (pkgs: {
        build = maplesyrup pkgs;
        e2e = e2e pkgs;
      } // pkgs.lib.optionalAttrs pkgs.stdenv.isLinux {
        # The NixOS module in a VM: homeserver, Freenet node and bridge on one machine.
        nixos = import ./nix/vm-test.nix { inherit self pkgs; freenet = freenet pkgs; };
      });

      nixosModules.default = import ./nix/module.nix self;
      nixosModules.maplesyrup = self.nixosModules.default;

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ (maplesyrup pkgs) ];
          packages = [ (freenet pkgs) pkgs.matrix-continuwuity pkgs.postgresql pkgs.nodejs pkgs.rust-analyzer pkgs.clippy pkgs.rustfmt ];
          RADICA_JS = radicaJs pkgs;
          FREENET_BIN = pkgs.lib.getExe (freenet pkgs);
          CONTINUWUITY_BIN = "${pkgs.matrix-continuwuity}/bin/conduwuit";
        };
      });
    };
}
