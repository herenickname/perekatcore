"""Local DNS-over-HTTPS origin used by test_managed.py (python3-h2 for HTTP/2)."""

import json
import tempfile
import socket
import ssl
import sys
from pathlib import Path


def answer(query, ip):
    header = query[:2] + bytes.fromhex("81800001000100000000")
    record = bytes.fromhex("c00c000100010000001e0004") + socket.inet_aton(ip)
    return header + query[12:] + record


def serve(sock, protocol, ip):
    if sock.selected_alpn_protocol() != protocol:
        raise ValueError("unexpected negotiated ALPN")
    if protocol == "http/1.1":
        stream = sock.makefile("rb")
        assert stream.readline().startswith(b"POST /dns-query HTTP/1.1")
        headers = {}
        while line := stream.readline().strip():
            k, v = line.split(b":", 1)
            headers[k.lower()] = v.strip()
        body = answer(stream.read(int(headers[b"content-length"])), ip)
        sock.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode()
            + body
        )
        return
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import DataReceived, RequestReceived, StreamEnded

    conn = H2Connection(config=H2Configuration(client_side=False))
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())
    query = bytearray()
    while data := sock.recv(65535):
        for event in conn.receive_data(data):
            if isinstance(event, RequestReceived):
                assert dict(event.headers)[b":path"] == b"/dns-query"
            elif isinstance(event, DataReceived):
                query.extend(event.data)
            elif isinstance(event, StreamEnded):
                conn.send_headers(
                    event.stream_id,
                    [(":status", "200"), ("content-type", "application/dns-message")],
                )
                conn.send_data(event.stream_id, answer(query, ip), end_stream=True)
                sock.sendall(conn.data_to_send())
                return
        sock.sendall(conn.data_to_send())


if __name__ == "__main__":
    config, protocol, ip = sys.argv[1:]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls = json.loads(Path(config).read_text())["identity"]["tls"]
    # Python's test HTTPS origin accepts filesystem names for its server key.
    with tempfile.TemporaryDirectory() as folder:
        cert, key = Path(folder) / "node.crt", Path(folder) / "node.key"
        cert.write_text(tls["certificate"])
        key.write_text(tls["private_key"])
        ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols([protocol])
    with socket.create_server(("", 8443)) as listener:
        while True:
            raw, _ = listener.accept()
            with raw, ctx.wrap_socket(raw, server_side=True) as sock:
                sock.settimeout(3)
                serve(sock, protocol, ip)
