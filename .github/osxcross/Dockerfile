# The upstream image is a scratch filesystem, not a runnable Ubuntu image.
FROM ghcr.io/crazy-max/osxcross:26.5-r1-ubuntu AS osxcross
FROM ubuntu:26.04
ARG QT_VERSION
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates clang lld llvm cmake ninja-build make g++ git \
    python3 python3-venv python3-pip file curl xz-utils \
    libxml2-dev libssl-dev zlib1g-dev libbz2-dev liblzma-dev \
    libgl1 libegl1 libxkbcommon0 libdbus-1-3 libfontconfig1 \
    libfreetype6 libglib2.0-0t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=osxcross /osxcross /osxcross
ENV PATH=/osxcross/bin:/opt/aqt/bin:$PATH
ENV LD_LIBRARY_PATH=/osxcross/lib
RUN python3 -m venv /opt/aqt \
    && pip install --no-cache-dir 'git+https://github.com/miurahr/aqtinstall.git@8c3695d4a4e1ceabf6a74dc6c79681656dc6b74b'
RUN test -n "$QT_VERSION" \
    && aqt install-qt linux desktop "$QT_VERSION" linux_gcc_64 -O /opt/qt-host \
    && aqt install-qt mac desktop "$QT_VERSION" clang_64 -O /opt/qt-target \
    && for dir in /opt/qt-host /opt/qt-target; do \
        cfg=$(find "$dir" -path '*/lib/cmake/Qt6/Qt6Config.cmake' -print -quit); \
        test -n "$cfg"; \
        ln -s "${cfg%/lib/cmake/Qt6/Qt6Config.cmake}" "$dir/current"; \
    done
# Keep the same Mach-O audit interface as on native macOS.
RUN set -eux; \
    for tool in lipo otool; do \
        bin=$(find /osxcross/bin -maxdepth 1 -name "x86_64-apple-darwin*-$tool" -print -quit); \
        test -n "$bin"; \
        ln -s "$bin" "/usr/local/bin/$tool"; \
    done; \
    command -v o64-clang; command -v oa64-clang; \
    file /opt/qt-host/current/libexec/moc; \
    /opt/qt-host/current/libexec/moc -v
