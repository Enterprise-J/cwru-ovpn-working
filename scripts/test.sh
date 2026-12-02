#!/usr/bin/env bash
set -euo pipefail
root=$(cd -P "$(dirname "$0")/.." && pwd)
source "$root/scripts/common.sh"
tier=${1-t1}
case "$#:$tier" in
  0:t1|1:t1|1:t2|1:t3) ;;
  *) echo "Usage: $0 [t1|t2|t3]" >&2; exit 1 ;;
esac
if [[ $tier == t3 && $EUID != 0 ]]; then
  echo "Run the privileged tests with sudo -E." >&2
  exit 1
fi
set_third_party_paths
host=$(sw_vers -productVersion)
export CWRU_OVPN_MACOS_DEPLOYMENT_TARGET=${CWRU_OVPN_MACOS_DEPLOYMENT_TARGET:-${host%%.*}.0}
major=${CWRU_OVPN_MACOS_DEPLOYMENT_TARGET%%.*}
if [[ $tier == t3 ]]; then
  work=$(mktemp -d /private/var/root/cwru-ovpn-tests.XXXXXX)
  export TMPDIR="$work"
else
  mkdir -p "$root/.build"
  work=$(mktemp -d "$root/.build/tests.XXXXXX")
fi
trap 'rm -rf "$work"' EXIT
swiftpm_environment "$work"
swift_run() {
  local command=$1
  shift
  "${swift_env[@]}" swift "$command" "${swift_options[@]}" "$@"
}

build_step() {
  "$@" 2>&1 | tee -a "$work/build.log"
}

build_and_copy_prefix() {
  with_third_party_lock /bin/bash -ec '
    source "$1" "$2"
    copy_third_party_prefix "$2" "$3"
  ' build-third-party-libs.sh "$root/scripts/build-third-party-libs.sh" "$major" "$prefix"
}

prefix="$work/prefix"
export CWRU_OVPN_THIRD_PARTY_PREFIX="$prefix" CWRU_OVPN_STATIC_THIRD_PARTY=1
if [[ $tier != t3 ]]; then locate_dependencies; fi
case $tier in
  t1)
    verify_dependency_trees
    cmp "$OPENVPN3_DIR/openvpn/crypto/data_epoch.cpp" "$root/Sources/COpenVPN3/data_epoch.cpp"
    build_step build_and_copy_prefix

    native=(-std=c++20 -DASIO_STANDALONE -DUSE_ASIO -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST -isystem "$OPENVPN3_DIR")
    includes=(-isystem "$ASIO_DIR/include" -isystem "$prefix/include")
    build_step xcrun clang++ "${native[@]}" "${includes[@]}" "$root/Tests/Native/CertificateUsage.cpp" -o "$work/certificate-usage"
    "$work/certificate-usage"
    build_step xcrun clang++ "${native[@]}" -DUSE_OPENSSL -isystem "$OPENVPN3_DIR/openvpn/crypto" "${includes[@]}" \
      "$root/Tests/Native/DataEpoch.cpp" "$root/Sources/COpenVPN3/data_epoch.cpp" \
      "$prefix/lib/libssl.a" "$prefix/lib/libcrypto.a" -o "$work/data-epoch"
    "$work/data-epoch"
    build_step swift_run build --build-tests ${testing_options[@]+"${testing_options[@]}"}
    bin=$(swift_run build --show-bin-path)
    "$bin/BridgeChecks"
    swift_run test --skip-build --skip PrivilegedTests --skip HarnessTests ${testing_options[@]+"${testing_options[@]}"}
    build_step swift_run build -c release
    awk -v root="$root/" '/warning:/ {
      path = index($0, root) == 1 ? substr($0, length(root) + 1) : $0
      if (match(path, /^Sources\/COpenVPN3\/[^:]+:[0-9]+(:[0-9]+)?: warning:/) && substr(path, 1, RLENGTH) !~ /\/\.\.\//) next
      count++
    }
    END { if (count) { print count " build warning(s) outside Sources/COpenVPN3/." > "/dev/stderr"; exit 1 } }' "$work/build.log"
    ;;
  t2)
    build_and_copy_prefix
    swift_run build --product SessionHarness
    bin=$(swift_run build --show-bin-path)
    export CWRU_OVPN_HARNESS="$bin/SessionHarness"
    swift_run test --filter HarnessTests ${testing_options[@]+"${testing_options[@]}"}
    ;;
  t3)
    copy_third_party_prefix "$major" "$prefix"
    export CWRU_OVPN_ROUTE_PROBE="$work/route_probe"
    xcrun clang -Wall -Wextra -Werror "$root/Tests/Gates/route_probe.c" -o "$CWRU_OVPN_ROUTE_PROBE"
    swift_run test --filter PrivilegedTests ${testing_options[@]+"${testing_options[@]}"}
    ;;
esac
echo "Validation passed."
