#!/usr/bin/env bash
# Entry point of the AESChat container.
# Usage: aeschat <command> [arguments...]
set -euo pipefail

SRC_DIR="${AESCHAT_SRC_DIR:-/src}"
BUILD_DIR="${AESCHAT_BUILD_DIR:-/build}"

configure_and_build() {
    if [[ ! -f "${BUILD_DIR}/CMakeCache.txt" ]]; then
        cmake -S "${SRC_DIR}" -B "${BUILD_DIR}" -G Ninja \
            -DCMAKE_BUILD_TYPE="${AESCHAT_BUILD_TYPE:-RelWithDebInfo}" \
            -DCMAKE_CXX_COMPILER_LAUNCHER=ccache
    fi
    cmake --build "${BUILD_DIR}"
}

usage() {
    cat <<'USAGE'
AESChat container

Commands:
  server [options]   run the relay server         (aeschat-server --help)
  client [options]   run the terminal client      (aeschat-client --help)
  gen-key [file] [aes|2aes]
                     generate a random key (2aes: two keys K1 || K2),
                     print it or write it to file
  test [ctest args]  (re)build and run all tests, e.g. "test -LE crypto"
  build              (re)build the project from the sources in /src
  shell              open a bash shell
  help               show this message

Any other command is executed as is, e.g. "ctest --test-dir /build -L core".
USAGE
}

command="${1:-help}"
[[ $# -gt 0 ]] && shift

case "${command}" in
    server)
        exec "${BUILD_DIR}/server/aeschat-server" "$@"
        ;;
    client)
        exec "${BUILD_DIR}/client/aeschat-client" "$@"
        ;;
    gen-key)
        args=(--gen-key)
        if [[ $# -gt 0 && "$1" != "-" ]]; then
            args+=(--key-file "$1")
        fi
        if [[ $# -gt 1 ]]; then
            args+=(--algo "$2")
        fi
        exec "${BUILD_DIR}/client/aeschat-client" "${args[@]}"
        ;;
    build)
        configure_and_build
        ;;
    test)
        configure_and_build
        exec ctest --test-dir "${BUILD_DIR}" --output-on-failure "$@"
        ;;
    shell)
        exec bash
        ;;
    help | -h | --help)
        usage
        ;;
    *)
        exec "${command}" "$@"
        ;;
esac
