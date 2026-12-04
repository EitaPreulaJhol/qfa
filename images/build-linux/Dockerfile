# Toolchain for Linux kernel and out-of-tree module builds run by qfa.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential bc bison flex cpio kmod rsync python3 git \
      libelf-dev libssl-dev dwarves zstd xz-utils ca-certificates \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
WORKDIR /
