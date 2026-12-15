{
  pkgs,
  lib,
  craneLib,
  gitRev ? null,
  ...
}:
let
  isLinux = pkgs.stdenv.hostPlatform.isLinux;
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
  # history), so evaluation imports no fetched source.
  upstreamKopuzd = pkgs.callPackage ../packaging/nix/kopuzd.nix { inherit craneLib gitRev; };
  kopuzd = upstreamKopuzd.overrideAttrs (old: {
    postInstall = withForkWrapper old.postInstall;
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
  # Upstream's GPUI app (apps/kopuz) has kopuzd and kopuzctl linked beside it, so
  # it carries this fork's wrapped daemon. It is Linux-only upstream (gpui compiles
  # its Metal shaders with xcrun, which the Darwin sandbox lacks), so Darwin ships
  # the daemon alone, as upstream's own `default` does.
  app =
    if isLinux then
      pkgs.callPackage ../packaging/nix/kopuz.nix { inherit craneLib gitRev kopuzd; }
    else
      kopuzd;
in
app.overrideAttrs (old: {
  version = "${old.version}-qobuz";
  __intentionallyOverridingVersion = true;
  passthru = (old.passthru or { }) // {
    qobuzEnabled = true;
    inherit qobuzTests;
    buildPackage = kopuzd;
    inherit (kopuzd) RUSTY_V8_ARCHIVE;
  };
  meta = old.meta // {
    description = "Kopuz with native Qobuz sources, lossless playback and word-synced lyrics";
    homepage = "https://github.com/dweee/kopuz";
    mainProgram = if isLinux then "kopuz" else "kopuzd";
  };
})
