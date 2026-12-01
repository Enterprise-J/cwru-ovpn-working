#!/usr/bin/env bash
set -euo pipefail
script=${BASH_SOURCE[0]}
root=$(cd "$(dirname "$script")/.." && pwd)
source "$root/scripts/common.sh"
source "$root/scripts/dependency-pins.env"
if [[ $script == "$0" ]]; then
  with_third_party_lock /bin/bash -c 'file=$1; shift; source "$file"' "${script##*/}" "$root/scripts/build-third-party-libs.sh" "$@"
  exit
fi
build_root=$(cd "${CWRU_OVPN_THIRD_PARTY_BUILD_ROOT:-$root/.build/third-party}" && pwd)
require_value architecture "$(uname -m)" arm64
if (( $# == 0 )); then
  set -- "$(sw_vers -productVersion | cut -d. -f1)"
fi
version=$(app_identity_value version "$root/Sources/Model/AppIdentity.swift")
validate_macos_versions "$version" "$@"
force=${CWRU_OVPN_FORCE_THIRD_PARTY_REBUILD:-0}
case $force in 0|1) ;; *) echo "CWRU_OVPN_FORCE_THIRD_PARTY_REBUILD must be 0 or 1." >&2; exit 1 ;; esac
archive_cache=${CWRU_OVPN_THIRD_PARTY_SOURCE_CACHE:-$build_root/sources}
mkdir -p "$archive_cache"
archive_cache=$(cd "$archive_cache" && pwd)
openssl_file="openssl-$OPENSSL_VERSION.tar.gz"
lz4_file="lz4-$LZ4_VERSION.tar.gz"
openssl_url="https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/$openssl_file"
lz4_url="https://github.com/lz4/lz4/archive/refs/tags/v$LZ4_VERSION.tar.gz"
work="$build_root/staging"
rm -rf "$work"
mkdir -m 700 "$work"
trap 'rm -rf "$work"' EXIT

prepare_archive() {
  local file=$1 url=$2 pin=$3
  if [[ ! -f $archive_cache/$file ]]; then
    (
      download=$(mktemp "$archive_cache/$file.XXXXXX")
      trap 'rm -f "$download"' EXIT
      curl -fLsS --connect-timeout 20 --max-time 600 "$url" -o "$download"
      require_value "$file digest" "$(sha256_of "$download")" "$pin"
      mv "$download" "$archive_cache/$file"
    )
  fi
  cp "$archive_cache/$file" "$work/$file"
  require_value "$file digest" "$(sha256_of "$work/$file")" "$pin"
}

prepare_archive "$openssl_file" "$openssl_url" "$OPENSSL_SHA256"
prepare_archive "$lz4_file" "$lz4_url" "$LZ4_SHA256"
sdk=$(xcrun --sdk macosx --show-sdk-path)
sdk_version=$(xcrun --sdk macosx --show-sdk-version)
sdk_build=$(xcrun --sdk macosx --show-sdk-build-version)
clang=$(xcrun --sdk macosx --find clang)
clangxx=$(xcrun --sdk macosx --find clang++)
ar=$(xcrun --sdk macosx --find ar)
ranlib=$(xcrun --sdk macosx --find ranlib)
tools=(CC="$clang" CXX="$clangxx" AR="$ar" RANLIB="$ranlib")
"$clang" --version > "$work/compiler"
clang_digest=$(sha256_of "$work/compiler")
cat "$script" "$root/scripts/"{common.sh,tree-sha256.py,dependency-pins.env} > "$work/inputs"
script_digest=$(sha256_of "$work/inputs")
SOURCE_DATE_EPOCH=$(python3 -c 'import sys, tarfile; print(int(tarfile.open(sys.argv[1]).next().mtime))' "$work/$openssl_file")
export SOURCE_DATE_EPOCH ZERO_AR_DATE=1
jobs=$(getconf _NPROCESSORS_ONLN)

for major in "$@"; do
  target="$build_root/macos$major"
  prefix="$target/prefix"
  export MACOSX_DEPLOYMENT_TARGET="$major.0"
  cat > "$work/metadata" <<META
deployment_target=$MACOSX_DEPLOYMENT_TARGET
arch=arm64
sdk_version=$sdk_version
sdk_build_version=$sdk_build
clang_version_sha256=$clang_digest
build_script_sha256=$script_digest
openssl_target=darwin64-arm64-cc
source_date_epoch=$SOURCE_DATE_EPOCH
openssl_archive=$openssl_file
openssl_url=$openssl_url
openssl_sha256=$OPENSSL_SHA256
lz4_archive=$lz4_file
lz4_url=$lz4_url
lz4_sha256=$LZ4_SHA256
META
  if [[ $force == 0 && -f $target/prefix-sha256.txt && -f $prefix/include/openssl/ssl.h && -f $prefix/include/lz4.h &&
        -f $prefix/lib/libssl.a && -f $prefix/lib/libcrypto.a && -f $prefix/lib/liblz4.a ]] &&
     cmp -s "$target/build-metadata.txt" "$work/metadata"; then
    digest=$(python3 "$root/scripts/tree-sha256.py" "$prefix")
    if [[ $digest == "$(cat "$target/prefix-sha256.txt")" ]]; then
      echo "Reusing target-specific third-party libraries for macOS $major.0"
      continue
    fi
  fi

  echo "Building target-specific third-party libraries for macOS $major.0"
  stage="$work/macos$major"
  mkdir -p "$stage"/{openssl,lz4,prefix/include,prefix/lib}
  tar -xzf "$work/$openssl_file" --strip-components 1 -C "$stage/openssl"
  tar -xzf "$work/$lz4_file" --strip-components 1 -C "$stage/lz4"
  flags="-mmacosx-version-min=$major.0 -isysroot $sdk"
  (
    cd "$stage/openssl"
    env "${tools[@]}" CFLAGS="$flags" CXXFLAGS="$flags" LDFLAGS="$flags" \
      ./Configure darwin64-arm64-cc no-apps no-autoload-config no-docs no-dso no-module no-shared no-tests \
      --prefix=/usr --libdir=lib --openssldir=/var/empty
    make -j "$jobs"
    make DESTDIR="$stage/install" install_sw
  )
  make -C "$stage/lz4/lib" -j "$jobs" "${tools[@]}" CFLAGS="-O3 $flags" liblz4.a
  cp -R "$stage/install/usr/include/openssl" "$stage/prefix/include/"
  install -m 644 "$stage/lz4/lib/"{lz4,lz4hc,lz4frame,lz4frame_static}.h "$stage/prefix/include/"
  install -m 644 "$stage/install/usr/lib/"{libssl,libcrypto}.a "$stage/lz4/lib/liblz4.a" "$stage/prefix/lib/"
  python3 "$root/scripts/tree-sha256.py" "$stage/prefix" > "$stage/prefix-sha256.txt"
  mkdir -p "$target"
  rm -f "$target/build-metadata.txt"
  rm -rf "$prefix"
  mv "$stage/prefix" "$stage/prefix-sha256.txt" "$target/"
  cp "$work/metadata" "$target/build-metadata.txt"
done
