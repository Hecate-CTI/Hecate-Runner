# Build with a context containing only this file and the Sandcat binary.
FROM alpine@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
RUN apk add --no-cache strace curl iproute2
RUN printf '#!/bin/sh\nexec /bin/sh "$@"\n' > /usr/local/bin/hecate-worker-wrapper && \
    chmod 0755 /usr/local/bin/hecate-worker-wrapper && \
    ln -s /usr/local/bin/hecate-worker-wrapper /usr/sbin/php-fpm && \
    ln -s /usr/local/bin/hecate-worker-wrapper /usr/sbin/php-cgi && \
    ln -s /usr/local/bin/hecate-worker-wrapper /usr/sbin/apache2 && \
    ln -s /usr/local/bin/hecate-worker-wrapper /usr/sbin/httpd && \
    ln -s /usr/local/bin/hecate-worker-wrapper /usr/sbin/nginx && \
    ln -s /usr/local/bin/hecate-worker-wrapper /usr/bin/gunicorn && \
    ln -s /usr/local/bin/hecate-worker-wrapper /usr/bin/uwsgi
COPY --chmod=0555 sandcat /usr/local/bin/sandcat
USER 65534:65534
WORKDIR /tmp
ENTRYPOINT ["/usr/bin/strace", "-f", "-qq", "-ttt", "-s", "8192", "-e", "trace=execve,execveat", "-e", "signal=none", "-o", "/tmp/hecate-exec.trace", "/usr/local/bin/sandcat"]
