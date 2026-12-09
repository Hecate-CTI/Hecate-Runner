FROM alpine@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
RUN apk add --no-cache python3 openssl && \
    mkdir -p /opt/hecate-target && \
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout /opt/hecate-target/key.pem \
      -out /opt/hecate-target/cert.pem \
      -days 3650 -subj "/CN=hecate-bas-target" \
      -addext "subjectAltName=DNS:hecate-bas-target,DNS:localhost,IP:127.0.0.1" && \
    chmod 0444 /opt/hecate-target/cert.pem /opt/hecate-target/key.pem
COPY --chmod=0555 server.py /opt/hecate-target/server.py
USER 65534:65534
WORKDIR /opt/hecate-target
ENTRYPOINT ["python3", "-I", "/opt/hecate-target/server.py"]
