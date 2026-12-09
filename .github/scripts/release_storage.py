"""Single-request S3 storage for the release publisher's OIDC credentials."""

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import os
import re
from urllib.parse import quote

from mirror_packages import INDEX_CACHE, POOL_CACHE, S3Error, verify_write_once


MAX_PUT_BYTES = 5 * 1024**3
MAX_POINTER_BYTES = 4096
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


class ReleaseBucket:
    def __init__(self, name):
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", name):
            raise ValueError("Invalid release bucket name")
        self.name = name
        self.region = os.environ["AWS_REGION"]
        self.host = f"s3.{self.region}.amazonaws.com"
        self.access_key = os.environ["AWS_ACCESS_KEY_ID"]
        self.secret_key = os.environ["AWS_SECRET_ACCESS_KEY"]
        self.session_token = os.environ["AWS_SESSION_TOKEN"]

    def sign(self, method, uri, headers):
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        day = timestamp[:8]
        headers.update({"host": self.host, "x-amz-date": timestamp,
                        "x-amz-security-token": self.session_token})
        signed = ";".join(sorted(headers))
        canonical_headers = "".join(f"{name}:{headers[name]}\n" for name in sorted(headers))
        canonical = "\n".join((method, uri, "", canonical_headers, signed, headers["x-amz-content-sha256"]))
        scope = f"{day}/{self.region}/s3/aws4_request"
        to_sign = "\n".join(("AWS4-HMAC-SHA256", timestamp, scope, hashlib.sha256(canonical.encode()).hexdigest()))
        key = ("AWS4" + self.secret_key).encode()
        for part in (day, self.region, "s3", "aws4_request"):
            key = hmac.digest(key, part.encode(), "sha256")
        signature = hmac.digest(key, to_sign.encode(), "sha256").hex()
        headers["authorization"] = (f"AWS4-HMAC-SHA256 Credential={self.access_key}/{scope}, "
                                    f"SignedHeaders={signed}, Signature={signature}")

    @contextmanager
    def request(self, method, key, *, body=None, expected=(), **headers):
        uri = quote(f"/{self.name}/{key}", safe="/-_.~")
        headers.setdefault("x-amz-content-sha256", EMPTY_SHA256)
        self.sign(method, uri, headers)
        connection = http.client.HTTPSConnection(self.host, timeout=60)
        try:
            connection.request(method, uri, body=body, headers=headers)
            with connection.getresponse() as response:
                if response.status != 200 and response.status not in expected:
                    raise S3Error(f"S3 {method} for {key} failed (HTTP {response.status})")
                yield response
        finally:
            connection.close()

    def put(self, key, body, size, sha256, condition, *, pointer=False):
        if size > MAX_PUT_BYTES:
            raise ValueError(f"{key} exceeds the 5 GiB single PUT limit")
        headers = {
            "content-length": str(size),
            "content-type": "application/json" if pointer else "application/octet-stream",
            "cache-control": INDEX_CACHE if pointer else POOL_CACHE,
            "x-amz-content-sha256": sha256,
            "x-amz-checksum-sha256": base64.b64encode(bytes.fromhex(sha256)).decode(),
            condition[0]: condition[1],
        }
        with self.request("PUT", key, body=body, expected=(409, 412), **headers) as response:
            return response.status

    def put_immutable(self, key, path, sha256):
        for _ in range(3):
            with path.open("rb") as stream:
                status = self.put(key, stream, path.stat().st_size, sha256, ("if-none-match", "*"))
            if status == 200:
                return
            if status == 412:
                with self.request("HEAD", key, **{"x-amz-checksum-mode": "ENABLED"}) as response:
                    stored_checksum = response.getheader("x-amz-checksum-sha256")

                def read_digest():
                    with self.request("GET", key) as response:
                        return hashlib.file_digest(response, "sha256").hexdigest()

                verify_write_once(key, sha256, stored_checksum, read_digest)
                return
        raise S3Error(f"S3 kept returning HTTP 409 for {key}")

    def get_pointer(self, key, *, allow_missing=False):
        # Prefix-scoped listing can make S3 respond with 403 for an absent key.
        with self.request("GET", key, expected=(403, 404) if allow_missing else ()) as response:
            if response.status != 200:
                return None
            etag = response.getheader("ETag")
            if not etag:
                raise S3Error(f"S3 did not return an ETag for {key}")
            return response.read(MAX_POINTER_BYTES + 1), etag

    def put_pointer(self, key, body, etag=None):
        condition = ("if-none-match", "*") if etag is None else ("if-match", etag)
        return self.put(key, body, len(body), hashlib.sha256(body).hexdigest(), condition, pointer=True)
