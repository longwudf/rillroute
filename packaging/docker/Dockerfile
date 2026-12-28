FROM scratch
ARG TARGETARCH
ARG TARGETVARIANT
COPY --chmod=0555 bin/${TARGETARCH}${TARGETVARIANT}/rillroute /usr/bin/rillroute
COPY --chown=65532:65532 packaging/openwrt/config.yaml /etc/rillroute/config.yaml
COPY --chown=65532:65532 packaging/docker/state/ /var/lib/rillroute/
USER 65532:65532
WORKDIR /var/lib/rillroute
ENTRYPOINT ["/usr/bin/rillroute","-d","/var/lib/rillroute","-f","/etc/rillroute/config.yaml"]
