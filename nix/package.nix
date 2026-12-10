{
  lib,
  rustPlatform,
  pkg-config,
  cmake,
  perl,
  openssl,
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
    cargoVendorDir = gateCrane.vendorCargoDeps { inherit src; };
    nativeBuildInputs = [
      pkg-config
      cmake
      perl
    ];
    buildInputs = [
      openssl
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
