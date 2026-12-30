# syntax=docker/dockerfile:1

# Builds the server as one statically linked binary and puts it in a
# minimal image. The release workflow uses the same file for the binaries
# it publishes, so the image and the downloads hold the same build:
#
#   docker build -t rustscale .                                # the image
#   docker build --target binary --output type=local,dest=out .   # only the binary

# Keep in step with rust-toolchain.toml; the workflow passes that file's
# version.
ARG RUST_VERSION=1.97

# Keep in step with the Node version CI builds the console with.
ARG NODE_VERSION=22

# The admin console's files, which the server binary embeds. They are the
# same on every platform, so this stage runs on the builder's own.
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-alpine AS console
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --ignore-scripts
COPY web/ ./
RUN npm run build

# Alpine, so the binary links against musl and needs no shared libraries.
FROM rust:${RUST_VERSION}-alpine AS build
WORKDIR /src
COPY . .
COPY --from=console /web/dist /console
# The image names its toolchain by the full version in RUST_VERSION, which
# rust-toolchain.toml's shorter one does not match: without this, rustup
# would download the toolchain a second time.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,sharing=locked \
    RUSTUP_TOOLCHAIN="$RUST_VERSION" RUSTSCALE_WEB_DIST=/console \
    cargo build --release --locked --package rustscale-server --bin rustscale \
    && install -D target/release/rustscale /out/rustscale
# The directories the default config writes to, owned by the user the
# image runs as.
RUN install -d -o 65532 -g 65532 -m 0750 /rootfs/var/lib/rustscale /rootfs/var/run/rustscale \
    && install -d /rootfs/etc/rustscale

FROM scratch AS binary
COPY --from=build /out/rustscale /rustscale

# No shell and no package manager: CA certificates, time zones and an
# unprivileged user, nothing else.
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /rootfs/ /
COPY --from=build /out/rustscale /usr/local/bin/rustscale
USER 65532:65532
# The database and the Noise key. Losing them logs every node out.
VOLUME /var/lib/rustscale
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/rustscale"]
CMD ["serve"]
