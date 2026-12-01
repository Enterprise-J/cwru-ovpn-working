#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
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
host=$(sw_vers -productVersion)
export CWRU_OVPN_MACOS_DEPLOYMENT_TARGET=${CWRU_OVPN_MACOS_DEPLOYMENT_TARGET:-${host%%.*}.0}
major=${CWRU_OVPN_MACOS_DEPLOYMENT_TARGET%%.*}
mkdir -p "$root/.build"
work=$(mktemp -d "$root/.build/tests.XXXXXX")
trap 'rm -rf "$work"' EXIT
export CWRU_OVPN_THIRD_PARTY_BUILD_ROOT=${CWRU_OVPN_THIRD_PARTY_BUILD_ROOT:-$root/.build/third-party}
export CWRU_OVPN_THIRD_PARTY_PREFIX="$CWRU_OVPN_THIRD_PARTY_BUILD_ROOT/macos$major/prefix" CWRU_OVPN_STATIC_THIRD_PARTY=1
swiftpm_environment "$work"
swift_run() {
  local command=$1
  shift
  "${swift_env[@]}" swift "$command" "${swift_options[@]}" "$@"
}

validate() {
  locate_dependencies
  cmp "$OPENVPN3_DIR/openvpn/crypto/data_epoch.cpp" "$root/Sources/COpenVPN3/data_epoch.cpp"
  "$root/scripts/build-third-party-libs.sh" "$major"
  local prefix="$CWRU_OVPN_THIRD_PARTY_PREFIX"
  case $tier in
    t1)
      local native=(-std=c++20 -DASIO_STANDALONE -DUSE_ASIO -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST
                    -isystem "$OPENVPN3_DIR" -isystem "$ASIO_DIR/include" -isystem "$prefix/include")
      xcrun clang++ "${native[@]}" "$root/Tests/Native/CertificateUsage.cpp" -o "$work/certificate-usage"
      "$work/certificate-usage"
      xcrun clang++ "${native[@]}" -DUSE_OPENSSL -isystem "$OPENVPN3_DIR/openvpn/crypto" \
        "$root/Tests/Native/DataEpoch.cpp" "$root/Sources/COpenVPN3/data_epoch.cpp" \
        "$prefix/lib/libssl.a" "$prefix/lib/libcrypto.a" -o "$work/data-epoch"
      "$work/data-epoch"
      swift_run build
      swift_run test --skip PrivilegedTests --skip HarnessTests ${testing_options[@]+"${testing_options[@]}"}
      swift_run build -c release
      ;;
    t2)
      swift_run build --product SessionHarness
      local bin
      bin=$(swift_run build --show-bin-path)
      export CWRU_OVPN_HARNESS="$bin/SessionHarness"
      swift_run test --filter HarnessTests ${testing_options[@]+"${testing_options[@]}"}
      ;;
    t3)
      export CWRU_OVPN_ROUTE_PROBE="$work/route_probe"
      xcrun clang -Wall -Wextra -Werror "$root/Tests/Gates/route_probe.c" -o "$CWRU_OVPN_ROUTE_PROBE"
      swift_run test --filter PrivilegedTests ${testing_options[@]+"${testing_options[@]}"}
      ;;
  esac
}

validate 2>&1 | tee "$work/validation.log"
awk '/warning:/ && !/^([^:]*\/)?Sources\/COpenVPN3\/[^:]+:[0-9]+(:[0-9]+)?: warning:/ { count++ }
     END { if (count) { print count " build warning(s) outside Sources/COpenVPN3/." > "/dev/stderr"; exit 1 } }' "$work/validation.log"
echo "Validation passed."
