# Build-time-only image used to create synthetic test fixtures and the demo
# evidence. Needs FUSE (ntfs-3g) so it runs with --device /dev/fuse and
# CAP_SYS_ADMIN. It is never part of the running application.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-pil ntfs-3g mtools dosfstools e2fsprogs exfatprogs fdisk \
      ewf-tools faketime attr gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64 sqlite3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /work
ENTRYPOINT ["python3"]
