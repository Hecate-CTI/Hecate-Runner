# Build with a context containing only this file and the Sandcat binary.
FROM alpine@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
RUN apk add --no-cache strace curl iproute2 bash python3 && \
    # Named copies of bash (not busybox applets, not exec-away symlinks) so
    # Image stays /usr/sbin/php-fpm etc. while still honoring `prog -c '...'`.
    for name in php-fpm php-cgi apache2 httpd nginx; do cp -f /bin/bash "/usr/sbin/$name"; done && \
    for name in gunicorn uwsgi; do cp -f /bin/bash "/usr/bin/$name"; done
COPY --chmod=0555 sandcat /usr/local/bin/sandcat
USER 65534:65534
WORKDIR /tmp
ENTRYPOINT ["/usr/bin/strace", "-f", "-qq", "-ttt", "-s", "8192", "-e", "trace=execve,execveat,open,openat,creat,unlink,unlinkat,rename,renameat,renameat2,connect", "-e", "signal=none", "-o", "/tmp/hecate-exec.trace", "/usr/local/bin/sandcat"]
