FROM ghcr.io/greenbone/asset-identity:latest AS asset_identity
FROM ghcr.io/greenbone/gvm-auth-lib:latest AS gvm_auth
FROM debian:stable-slim AS build

ARG DEBIAN_FRONTEND=noninteractive
ARG FEATURE_TOGGLE

# Install
COPY . /source
RUN sh /source/.github/install-dependencies.sh \
  /source/.github/build-dependencies.list \
  && rm -rf /var/lib/apt/lists/*
RUN cmake -DCMAKE_BUILD_TYPE=Release ${FEATURE_TOGGLE} -B/build /source \
  && DESTDIR=/install cmake --build /build -j$(nproc) -- install

FROM debian:stable-slim

ARG DEBIAN_FRONTEND=noninteractive

RUN --mount=type=bind,source=.github,target=/source/ \
  sh /source/install-dependencies.sh \
  /source/runtime-dependencies.stable.list \
  && rm -rf /var/lib/apt/lists/*

COPY --from=gvm_auth /install/ /
COPY --from=asset_identity /install/ /
COPY --from=build /install/ /

RUN ldconfig
