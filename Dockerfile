# syntax=docker/dockerfile:1
#
# AESChat: build environment + runtime in one image.
#
#   docker compose build                      # build the image (compiles everything)
#   docker compose run --rm aeschat test      # run the tests
#   docker compose up -d server               # start the relay server
#   docker compose run --rm client --nick alice --key-file /keys/chat.key
#
# See docs/docker.md for details.

FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

# Toolchain and system libraries:
#  - g++-14:      C++23 (std::expected, <print>, ...)
#  - cmake/ninja: build system (CMake >= 3.24 required)
#  - git:         FetchContent downloads FTXUI and GoogleTest
#  - Boost:       Asio (header-only) + Program_options
#  - ccache:      fast rebuilds of the image
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        g++-14 \
        cmake \
        ninja-build \
        git \
        ca-certificates \
        ccache \
        libboost-dev \
        libboost-program-options-dev \
        gdb \
        tzdata \
    && rm -rf /var/lib/apt/lists/*

ENV CXX=g++-14 \
    CC=gcc-14 \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    TERM=xterm-256color \
    CCACHE_DIR=/ccache \
    AESCHAT_SRC_DIR=/src \
    AESCHAT_BUILD_DIR=/build

COPY docker/entrypoint.sh /usr/local/bin/aeschat
# Strip Windows line endings in case the file was checked out with CRLF.
RUN sed -i 's/\r$//' /usr/local/bin/aeschat && chmod +x /usr/local/bin/aeschat

WORKDIR /src
COPY . /src

# Configure + build (FTXUI and GoogleTest are fetched here).
# The ccache directory is a BuildKit cache, so rebuilding the image after a
# change in the sources only recompiles what changed.
RUN --mount=type=cache,target=/ccache \
    aeschat build

EXPOSE 5555

ENTRYPOINT ["aeschat"]
CMD ["help"]
