app_identity_value() {
  awk -F'"' -v key="static let $1" 'index($0, key) { print $2; exit }' "$2"
}

require_value() {
  if [[ $2 != "$3" ]]; then
    echo "${0##*/}: $1 is $2, expected $3." >&2
    return 1
  fi
}

validate_macos_versions() {
  local version=$1 major seen=" "
  shift
  for major in "$@"; do
    if [[ ! $major =~ ^[1-9][0-9]*$ ]]; then
      echo "${0##*/}: invalid macOS major version '$major'." >&2
      return 1
    fi
    if [[ $major =~ ^([1-9]|1[0-9]|2[0-5])$ ]]; then
      echo "${0##*/}: cwru-ovpn $version supports macOS 26 or later." >&2
      return 1
    fi
    if [[ $seen == *" $major "* ]]; then
      echo "${0##*/}: duplicate macOS deployment target $major." >&2
      return 1
    fi
    seen+="$major "
  done
}

sha256_of() {
  shasum -a 256 < "$1" | awk '{print $1}'
}

pinned_checkout() {
  local pin=$1 override=$2 candidate
  shift 2
  if [[ -n $override ]]; then set -- "$override"; fi
  for candidate in "$@"; do
    if git -C "$candidate" cat-file -e "$pin^{commit}" 2>/dev/null; then
      (cd -P "$candidate" && pwd)
      return
    fi
  done
  echo "Could not find pinned commit $pin in $*." >&2
  return 1
}

locate_dependencies() {
  source "$root/scripts/dependency-pins.env"
  OPENVPN3_DIR=$(pinned_checkout "$OPENVPN3_PINNED_COMMIT" "${OPENVPN3_DIR:-}" "$root/openvpn3" "$root/../openvpn3")
  ASIO_DIR=$(pinned_checkout "$ASIO_PINNED_COMMIT" "${ASIO_DIR:-}" "$root/../asio" "$root/asio")
  export OPENVPN3_DIR ASIO_DIR
}

verify_dependency_trees() {
  local checkout digest
  checkout=$(git -C "$OPENVPN3_DIR" rev-parse HEAD)
  require_value "OpenVPN 3 commit" "$checkout" "$OPENVPN3_PINNED_COMMIT"
  checkout=$(git -C "$ASIO_DIR" rev-parse HEAD)
  require_value "Asio commit" "$checkout" "$ASIO_PINNED_COMMIT"
  digest=$(python3 "$root/scripts/tree-sha256.py" "$OPENVPN3_DIR" .git)
  require_value "patched OpenVPN 3 tree digest" "$digest" "$OPENVPN3_TREE_SHA256"
  digest=$(python3 "$root/scripts/tree-sha256.py" "$ASIO_DIR" .git)
  require_value "Asio tree digest" "$digest" "$ASIO_TREE_SHA256"
}

third_party_path() {
  local directory=$1
  [[ $directory == /* ]] || directory=$PWD/$directory
  if [[ $directory == *$'\n'* || $directory == *$'\r'* ]]; then
    echo "${0##*/}: the third-party build root and source cache must not contain a line break." >&2
    return 1
  fi
  printf '%s\n' "$directory"
}

third_party_build_root() {
  third_party_path "${CWRU_OVPN_THIRD_PARTY_BUILD_ROOT:-$root/.build/third-party}"
}

set_third_party_paths() {
  build_root=$(third_party_build_root)
  archive_cache=$(third_party_path "${CWRU_OVPN_THIRD_PARTY_SOURCE_CACHE:-$build_root/sources}")
  export build_root archive_cache
}

with_third_party_lock() {
  mkdir -p "$build_root"
  /usr/bin/lockf -k "$build_root/.lock" "$@"
}

copy_third_party_prefix() {
  local target="$build_root/macos$1" destination=$2 digest expected
  if [[ ! -d $target/prefix || ! -f $target/prefix-sha256.txt ]]; then
    echo "Run ./scripts/test.sh t1 without sudo first." >&2
    return 1
  fi
  cp -R "$target/prefix" "$destination"
  digest=$(python3 "$root/scripts/tree-sha256.py" "$destination")
  expected=$(cat "$target/prefix-sha256.txt")
  require_value "third-party prefix digest" "$digest" "$expected"
}

swiftpm_environment() {
  local work=$1 toolchain
  mkdir -p "$work"/{home,modules,clang,cache,config,security}
  swift_env=(env "HOME=$work/home" "SWIFTPM_MODULECACHE_OVERRIDE=$work/modules" "CLANG_MODULE_CACHE_PATH=$work/clang")
  swift_options=(--disable-sandbox --package-path "$root" --cache-path "$work/cache" --config-path "$work/config"
                 --security-path "$work/security" --scratch-path "$work/build" --manifest-cache local)
  toolchain=${DEVELOPER_DIR:-$(xcode-select -p)}
  local macros="$toolchain/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib"
  local frameworks="$toolchain/Library/Developer/Frameworks" interop="$toolchain/Library/Developer/usr/lib"
  testing_options=()
  if [[ -f $macros && -d $frameworks && -d $interop ]]; then
    testing_options=(-Xswiftc -load-plugin-library -Xswiftc "$macros" -Xlinker -rpath -Xlinker "$frameworks"
                     -Xlinker -rpath -Xlinker "$interop")
  fi
}
