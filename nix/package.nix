{
  pkgs,
  lib,
  craneLib,
  # Upstream's apps/legacy submodule, which a GitHub fetch leaves empty.
  legacySource,
  gitRev ? null,
  ...
}:
let
  isLinux = pkgs.stdenv.hostPlatform.isLinux;
  # cargoSetupHook asks zstd-sys for a static system library in the CLI build.
  dioxusCli = pkgs.dioxus-cli.overrideAttrs (old: {
    buildInputs = (old.buildInputs or [ ]) ++ [ (pkgs.zstd.override { enableStatic = true; }) ];
  });
  # Upstream's wrapper arguments, adjusted the same way for the daemon and the
  # app: the existing external YouTube downloader joins their PATH, they start
  # with umask 077, and the dlopen path is pinned so libraries inherited from a
  # host app cannot override Nix glibc/libm.
  withForkWrapper =
    script:
    assert lib.assertMsg (
      let
        plain = builtins.unsafeDiscardStringContext script;
      in
      lib.hasInfix (builtins.unsafeDiscardStringContext (lib.makeBinPath [ pkgs.ffmpeg ])) plain
      && lib.hasInfix "--prefix LD_LIBRARY_PATH :" plain
      && lib.hasInfix "--prefix PATH :" plain
    ) "upstream's wrapper arguments changed; update nix/package.nix";
    builtins.replaceStrings
      [
        (lib.makeBinPath [ pkgs.ffmpeg ])
        "--prefix LD_LIBRARY_PATH :"
        "--prefix PATH :"
      ]
      [
        (lib.makeBinPath [
          pkgs.ffmpeg
          pkgs.yt-dlp
        ])
        "--set LD_LIBRARY_PATH"
        "--run 'umask 077' --prefix PATH :"
      ]
      script;
  # Upstream's recipes, built from this fork's own tree (it carries upstream
  # history), so evaluation imports no fetched source except the app's input.
  upstreamKopuzd = pkgs.callPackage ../packaging/nix/kopuzd.nix { inherit craneLib gitRev; };
  kopuzd = upstreamKopuzd.overrideAttrs (old: {
    postInstall = withForkWrapper old.postInstall;
  });
  # Upstream's recipe builds the app from a runCommand-pinned copy of its
  # source, and crane would read that copy during evaluation (import from
  # derivation) to vendor crates and to strip the tree for its dependency build.
  # The app's own lock names every crate it needs, so vendor from it directly and
  # build the dependencies from the pinned tree itself. Evaluation stays free of
  # builds; the cost is that the dependency layer follows source changes.
  legacyVendorDir = craneLib.vendorCargoDeps { cargoLock = "${legacySource}/Cargo.lock"; };
  legacyCraneLib = craneLib // {
    buildDepsOnly =
      args:
      craneLib.buildDepsOnly (
        args
        // {
          cargoVendorDir = legacyVendorDir;
          dummySrc = args.src;
        }
      );
    mkCargoDerivation =
      args: craneLib.mkCargoDerivation (args // { cargoVendorDir = legacyVendorDir; });
  };
  upstreamLegacy = pkgs.callPackage ../packaging/nix/crane.nix {
    inherit gitRev kopuzd;
    craneLib = legacyCraneLib;
    # This nixpkgs wraps GApps programs with a C wrapper, which has no --run
    # for the umask below.
    wrapGAppsHook3 = pkgs.wrapGAppsHook3.override { makeWrapper = pkgs.makeShellWrapper; };
    appSrc = legacySource;
    dioxus-cli = dioxusCli;
  };
  legacy = upstreamLegacy.overrideAttrs (old: {
    version = "${old.version}-qobuz";
    __intentionallyOverridingVersion = true;
    # Assembled below without the target archive.
    doInstallCargoArtifacts = false;
    KOPUZ_GIT_COMMIT = if gitRev == null then "qobuz-fork" else gitRev;
    # Darwin has no wrapper here; the app is wrapped when assembled below.
    preFixup = if isLinux then withForkWrapper old.preFixup else old.preFixup;
  });
  # Lint the legacy workspace as the package builds it: the pinned source (its
  # contract crates are this tree's local paths, with the Qobuz changes), the
  # vendored dependencies and crane's dependency artifacts. Not --locked, as in
  # the build: pinning rewrites the app's manifests.
  legacyClippy = upstreamLegacy.overrideAttrs (old: {
    pname = "kopuz-legacy-clippy";
    doInstallCargoArtifacts = false;
    doNotPostBuildInstallCargoBinaries = true;
    dontFixup = true;
    preFixup = "";
    # crane expands buildPhaseCargoCommand into buildPhase when the derivation is
    # created, so overriding it afterwards changes nothing (the check still ran
    # `dx build`). Replace buildPhase itself.
    buildPhase = ''
      runHook preBuild
      export CARGO_TARGET_DIR="$PWD/target"
      (cd apps/legacy && tailwindcss -i tailwind.css -o kopuz/assets/tailwind.css --minify)
      cargo clippy --offline --manifest-path apps/legacy/Cargo.toml \
        --workspace --all-targets -- -D warnings
      runHook postBuild
    '';
    installPhase = "mkdir -p $out; touch $out/passed";
    postInstall = "";
  });
  # The fork's own sources changed behavior in the daemon crates: run their Qobuz
  # tests against the whole tree. CMake build trees retain absolute sandbox paths
  # in inherited Cargo artifacts, so discard the relocated Opus one.
  source = ../.;
  cargoVendorDir = craneLib.vendorCargoDeps { src = source; };
  clearOpusCMakeCache = builtins.readFile ./clear-opus-cmake-cache.sh;
  qobuzTests = upstreamKopuzd.overrideAttrs (old: {
    inherit cargoVendorDir;
    pname = "kopuz-qobuz-tests";
    src = source;
    doInstallCargoArtifacts = false;
    # Nothing to install: the check is the test run.
    doNotPostBuildInstallCargoBinaries = true;
    preBuild = (old.preBuild or "") + clearOpusCMakeCache;
    # rustls-platform-verifier initializes its trust store when Client is built,
    # including for loopback fixture tests. The sandbox has no host /etc/ssl.
    SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
    buildPhase = ''
      runHook preBuild
      cargo test --release --offline --frozen \
        -p kopuz-server -p kopuz-daemon -p kopuz-db \
        --lib --test normalized qobuz
      runHook postBuild
    '';
    installPhase = "mkdir -p $out; touch $out/passed";
    postInstall = "";
    preFixup = "";
    dontFixup = true;
  });
in
pkgs.runCommand legacy.name
  {
    inherit (legacy) pname version;
    meta = legacy.meta // {
      description = "Kopuz with native Qobuz sources, lossless playback and word-synced lyrics";
      homepage = "https://github.com/dweee/kopuz";
      mainProgram = "kopuz";
    };
    nativeBuildInputs = [
      pkgs.removeReferencesTo
      pkgs.makeWrapper
    ];
    passthru = (legacy.passthru or { }) // {
      qobuzEnabled = true;
      inherit qobuzTests legacyClippy;
      buildPackage = legacy;
      inherit (kopuzd) RUSTY_V8_ARCHIVE;
    };
    # Crane's derivations also carry large target archives and vendored crate
    # sources. Keep them available for development builds, but out of runtime
    # closures.
    disallowedReferences = [
      legacy
      kopuzd
      legacy.cargoVendorDir
      kopuzd.cargoVendorDir
    ];
  }
  ''
    mkdir -p "$out"
    # The daemon first: on Darwin the app's bin/ links to it instead.
    cp -R ${kopuzd}/. "$out/"
    chmod -R u+w "$out"
    cp -Rn ${legacy}/. "$out/"
    chmod -R u+w "$out"
    # Point the copies at themselves rather than at the derivations they came from.
    find "$out" -type l | while read -r link; do
      target=$(readlink "$link")
      case "$target" in
        ${kopuzd}*) ln -sfn "$out''${target#${kopuzd}}" "$link" ;;
        ${legacy}*) ln -sfn "$out''${target#${legacy}}" "$link" ;;
      esac
    done
    grep -rlIF -e ${legacy} -e ${kopuzd} "$out" | while read -r file; do
      substituteInPlace "$file" \
        --replace-quiet ${legacy} "$out" \
        --replace-quiet ${kopuzd} "$out"
    done
    # Rust panic locations retain Cargo's vendor path. These are diagnostics,
    # not runtime assets; avoid retaining the entire source trees.
    find "$out" -type f -exec remove-references-to \
      -t ${legacy.cargoVendorDir} -t ${kopuzd.cargoVendorDir} '{}' +
    ${lib.optionalString isLinux ''
      ln -s kopuz-legacy "$out/bin/kopuz"
      # Preserve an explicitly supplied trust store; otherwise also work on hosts
      # without a conventional /etc/ssl directory.
      sed -i '2i export SSL_CERT_FILE="''${SSL_CERT_FILE:-${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt}"' \
        "$out/bin/kopuz-legacy" "$out/bin/kopuzd"
    ''}
    ${lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ''
      mkdir -p "$out/Applications"
      mv "$out/bin/kopuz-legacy.app" "$out/Applications/Kopuz.app"
      rm "$out/bin/kopuz-legacy"
      binary=$(find "$out/Applications/Kopuz.app/Contents/MacOS" -maxdepth 1 -type f -print -quit)
      test -n "$binary"
      makeWrapper "$binary" "$out/bin/kopuz" \
        --run 'umask 077' \
        --prefix PATH : ${
          lib.makeBinPath [
            pkgs.ffmpeg
            pkgs.yt-dlp
          ]
        }
    ''}
  ''
