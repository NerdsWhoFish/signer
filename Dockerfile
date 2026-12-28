FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

RUN apk add --no-cache ca-certificates=20261020-r0 gnupg=2.5.22-r0 \
    && addgroup -g 10001 signer \
    && adduser -D -H -h /run/signer -u 10001 -G signer signer \
    && mkdir -p /run/signer /var/lib/signer \
    && chown 10001:10001 /run/signer /var/lib/signer \
    && chmod 0700 /run/signer /var/lib/signer

ARG TARGETPLATFORM
COPY --chmod=0555 ${TARGETPLATFORM}/signer /usr/bin/signer

USER 10001:10001
ENV HOME=/run/signer TMPDIR=/run/signer
EXPOSE 2222/tcp
ENTRYPOINT ["/usr/bin/signer"]
CMD ["--help"]
