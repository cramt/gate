# Rust syntax used by the site renderer. All configuration strings pass through string.
{ lib }:
let
  # Rust requires these Unicode formatting characters to be escaped in source.
  directionCodes = [
    "202a"
    "202b"
    "202c"
    "202d"
    "202e"
    "2066"
    "2067"
    "2068"
    "2069"
  ];
  from = [
    "\\"
    "\""
  ]
  ++ map (n: builtins.fromJSON ("\"\\u" + n + "\"")) directionCodes;
  to = [
    "\\\\"
    "\\\""
  ]
  ++ map (n: "\\u{" + n + "}") directionCodes;
  string =
    value:
    if builtins.match "[^[:cntrl:]]*" value == null then
      throw "gate: control character in string"
    else
      "\"" + builtins.replaceStrings from to value + "\"";
  indent = value: "    " + builtins.replaceStrings [ "\n" ] [ "\n    " ] value;
  block =
    open: close: entries:
    if entries == [ ] then
      open + close
    else
      open + "\n" + indent (lib.concatMapStringsSep "\n" (entry: entry + ",") entries) + "\n" + close;
in
{
  inherit string;
  array = block "&[" "]";
  struct =
    name: fields: block (name + " {") "}" (lib.mapAttrsToList (key: value: key + ": " + value) fields);
}
