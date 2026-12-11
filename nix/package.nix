{
  lib,
  rustPlatform,
  pkg-config,
  cmake,
  perl,
  sqlite,
  zstd,
  gateCrane,
  site ? null,
}:
let
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../src
    ];
  };
  common = {
    inherit src;
    pname = "gate";
    version = "0.1.0";
    cargoVendorDir = gateCrane.vendorCargoDeps {
      inherit src;
      # Pingora 0.9.1 builds its own ServerConfig and exposes no resumption setting.
      overrideVendorCargoPackage =
        p: drv:
        if p.name == "rustls" then
          drv.overrideAttrs (old: {
            patches = (old.patches or [ ]) ++ [ ./no-server-resumption.patch ];
          })
        else
          drv;
    };
    nativeBuildInputs = [
      pkg-config
      cmake
      perl
    ];
    buildInputs = [
      sqlite
      zstd
    ];
    strictDeps = true;
  };
in
gateCrane.buildPackage (
  common
  // {
    cargoArtifacts = gateCrane.buildDepsOnly common;
    postPatch = lib.optionalString (site != null) "cp ${site} src/site.rs";
    meta.mainProgram = "gate";
    meta.platforms = lib.platforms.linux;
  }
)
