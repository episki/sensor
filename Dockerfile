# Image for container hosts, built by GoReleaser from the release binary.
#
# The container sees itself, not the host: without osqueryi and host mounts
# `run` reports the container's own facts. For a host's inventory install the
# deb/rpm on the host. Bundling a pinned osqueryi with host mounts is a TODO.
# The same image is the Kubernetes collector (`k8s`, packaging/helm).
#
# TODO: pin the base image by digest in CI (renovate/dependabot).
FROM gcr.io/distroless/static-debian12:nonroot
# GoReleaser (dockers_v2) puts each platform's binary under $TARGETPLATFORM/.
ARG TARGETPLATFORM
COPY ${TARGETPLATFORM}/episki-sensor /usr/bin/episki-sensor
COPY --chown=65532:65532 --chmod=0700 packaging/docker/state /var/lib/episki-sensor
ENV EPISKI_SENSOR_STATE_DIR=/var/lib/episki-sensor
VOLUME ["/var/lib/episki-sensor"]
USER 65532:65532
ENTRYPOINT ["/usr/bin/episki-sensor"]
CMD ["run"]
