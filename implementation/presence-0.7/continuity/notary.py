"""One-shot private TLSNotary witness. The durable public artifact is its signed pair of hashes."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from toolchain import executable
from protocol import HOST, VERSION, encoded, unique_json


def send(sock, obj):
    data = encoded(obj)
    sock.sendall(struct.pack(">I", len(data)) + data)


def read_exact(sock, size):
    buf = bytearray()
    while len(buf) < size:
        data = sock.recv(size - len(buf))
        if not data:
            raise ValueError("Incomplete notary message")
        buf.extend(data)
    return bytes(buf)


def receive(sock):
    (size,) = struct.unpack(">I", read_exact(sock, 4))
    if size > 4096:
        raise ValueError("Invalid notary message")
    return unique_json(read_exact(sock, size))


def exchange(mode, sock, host, wire=b""):
    sock.setblocking(True)
    command = [
        executable("paper-presence-tls", "PAPER_PRESENCE_TLS"),
        mode,
        str(sock.fileno()),
        host,
    ]
    try:
        result = subprocess.run(
            command,
            input=wire,
            stdout=subprocess.PIPE,
            pass_fds=(sock.fileno(),),
            check=True,
            timeout=320,
        )
        return unique_json(result.stdout)
    finally:
        sock.settimeout(330)


def signing_key(path):
    if path is None:
        return Ed25519PrivateKey.generate()
    return Ed25519PrivateKey.from_private_bytes(path.read_bytes())


def personal_notary_key(state):
    path = state / "continuity-notary.key"
    if not path.exists():
        # Publish a fully written, private key even if two comparisons start together.
        with tempfile.NamedTemporaryFile(dir=state) as staged:
            staged.write(Ed25519PrivateKey.generate().private_bytes_raw())
            staged.flush()
            try:
                os.link(staged.name, path)
            except FileExistsError:
                pass
    public = signing_key(path).public_key().public_bytes_raw().hex()
    (state / "continuity-notary-public-key.txt").write_text(public + "\n")
    return path, public


@contextmanager
def local_witness(key_file, trusted_key):
    command = [sys.executable, __file__, "--port", "0", "--key-file", str(key_file)]
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as server:
        try:
            ready = server.stdout.readline()
            if not ready:
                raise ValueError("Local notary could not start")
            info = unique_json(ready)
            if info["notary_key"] != trusted_key:
                raise ValueError("Local notary identity changed")
            yield "127.0.0.1", info["port"]
        finally:
            server.terminate()


def witness(sock, key):
    provider = receive(sock)["provider"]
    host = HOST[provider]
    nonce = secrets.token_hex(16)
    challenge = {"kind": VERSION + "/challenge", "provider": provider, "nonce": nonce}
    send(sock, {"body": challenge, "signature": key.sign(encoded(challenge)).hex()})
    record = exchange("witness", sock, host)
    record.update(kind=VERSION, attempt=nonce, provider=provider)
    send(sock, {"body": record, "signature": key.sign(encoded(record)).hex()})


def capture(provider, model, key, a, b, address, trusted_key, on_request):
    from protocol import request_bytes

    with socket.create_connection(address, timeout=330) as sock:
        send(sock, {"provider": provider})
        challenge = receive(sock)
        body = challenge["body"]
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_key)).verify(
            bytes.fromhex(challenge["signature"]), encoded(body)
        )
        if body["kind"] != VERSION + "/challenge" or body["provider"] != provider:
            raise ValueError("Wrong notary authorization")
        nonce = body["nonce"]
        wire = request_bytes(provider, model, nonce, key, a, b)
        on_request()
        private = exchange("prove", sock, HOST[provider], wire)
        receipt = receive(sock)
    return wire, private, receipt


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--listen", default="127.0.0.1")
    p.add_argument("--port", type=int, default=7047)
    p.add_argument(
        "--key-file",
        type=Path,
        help="Private raw 32-byte Ed25519 key. Omit for an ephemeral test witness.",
    )
    args = p.parse_args()
    key = signing_key(args.key_file)
    with socket.create_server((args.listen, args.port)) as listener:
        print(
            json.dumps(
                {
                    "notary_key": key.public_key().public_bytes_raw().hex(),
                    "port": listener.getsockname()[1],
                }
            ),
            flush=True,
        )
        sock, _ = listener.accept()
        with sock:
            sock.settimeout(330)
            witness(sock, key)
