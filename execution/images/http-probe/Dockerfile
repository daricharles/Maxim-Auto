# cs-http-probe image recipe (reviewed template; nothing here is built or pushed by the app).
#
# Both binaries are static and the final stage is `scratch`: no shell, no package manager, no
# libc files, nothing to execute but the two programs. Pins are REQUIRED build arguments with no
# default: a build without BUILDER_IMAGE (a digest-pinned reference) fails instead of falling
# back to a mutable tag. The resulting image digest is what gets recorded in the approved list;
# nothing in this file claims a digest.
#
#   docker build --no-cache --provenance=false --sbom=false \
#                --build-arg BUILDER_IMAGE=<name>@sha256:<64 hex> \
#                --build-arg SOURCE_DATE_EPOCH=0 \
#                -o type=image,name=cs-http-probe:local,rewrite-timestamp=true .
#
# A reproducible image id needs ALL of: a digest-pinned builder, SOURCE_DATE_EPOCH, no
# provenance/SBOM attestations (they embed build-time data), and rewrite-timestamp=true. Without
# them two builds of the same sources give different ids. Rebuild on the reviewed builder and
# compare ids before recording one in an approved list.
ARG BUILDER_IMAGE
FROM ${BUILDER_IMAGE} AS build
ARG SOURCE_DATE_EPOCH
COPY probe.c cs-umask-exec.c /src/
WORKDIR /src
RUN gcc -O2 -Wall -Wextra -Werror -static -o /out-cs-http-probe probe.c \
 && gcc -O2 -Wall -Wextra -Werror -static -o /out-cs-umask-exec cs-umask-exec.c \
 && touch -d "@${SOURCE_DATE_EPOCH}" /out-cs-http-probe /out-cs-umask-exec

FROM scratch
COPY --from=build --chmod=0555 /out-cs-umask-exec /usr/local/bin/cs-umask-exec
COPY --from=build --chmod=0555 /out-cs-http-probe /usr/local/bin/cs-http-probe
USER 65532:65532
# The creation broker supplies the entrypoint from its closed map (http-probe-v1 ->
# ["/usr/local/bin/cs-umask-exec", "/usr/local/bin/cs-http-probe"]); the planned argument is the
# single target URL. No ENTRYPOINT/CMD is baked, so nothing runs unless the broker says so.
