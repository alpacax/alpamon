# Builds and serves the test repositories for client_matrix.py. Bump the digest by hand.
FROM debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6
RUN apt-get update \
  && apt-get install -y --no-install-recommends apt-utils ca-certificates createrepo-c curl gnupg gpgv python3 \
  && rm -rf /var/lib/apt/lists/*
