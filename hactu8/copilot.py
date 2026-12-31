"""Forward console requests to the private Copilot Unix socket."""

import http.client
import socket
from urllib.parse import quote


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str):
        super().__init__("localhost", timeout=180)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def forward(socket_path: str, method: str, path: str, query: bytes, body: bytes, headers: dict):
    target = "/api/copilot/" + quote(path, safe="/")
    if query:
        target += "?" + query.decode("ascii")
    connection = UnixConnection(socket_path)
    try:
        connection.request(method, target, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.getheader("content-type", "application/json"), response.read()
    finally:
        connection.close()
