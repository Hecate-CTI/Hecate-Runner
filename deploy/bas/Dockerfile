# Build with a context containing only this file and the Sandcat binary.
FROM alpine@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
RUN apk add --no-cache strace curl iproute2 && \
    # Durable named copies of busybox so Image stays php-fpm/nginx/etc. (not a
    # symlink that execs away to /bin/sh and loses ParentImage identity).
    for name in php-fpm php-cgi apache2 httpd nginx; do cp -f /bin/busybox "/usr/sbin/$name"; done && \
    for name in gunicorn uwsgi; do cp -f /bin/busybox "/usr/bin/$name"; done
COPY --chmod=0555 sandcat /usr/local/bin/sandcat
USER 65534:65534
WORKDIR /tmp
ENTRYPOINT ["/usr/bin/strace", "-f", "-qq", "-ttt", "-s", "8192", "-e", "trace=execve,execveat", "-e", "signal=none", "-o", "/tmp/hecate-exec.trace", "/usr/local/bin/sandcat"]
