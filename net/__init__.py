import socket


class NetworkError(Exception):
    pass


def tcp_open(host, port, timeout=3.0):
    try:
        with socket.create_connection((host, port), timeout):
            return True
    except OSError:
        return False
