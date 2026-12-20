"""Start local stand-ins on 127.0.0.1 so you can try ssh-reach without touching a real server.

usage: python examples/demo_servers.py [seconds]

  127.0.0.1:2222   answers like sshd (sends an SSH-2.0 banner)
  127.0.0.1:2200   accepts and then closes at once (like sshd under MaxStartups throttling)
  127.0.0.1:8022   accepts and says nothing (like a web or TLS server)

Then, in another terminal:  ssh-reach 127.0.0.1 --alt-ports
"""

from __future__ import annotations

import socket
import sys
import threading
import time

BANNER = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"


def serve(port: int, mode: str) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(16)
    held: list[socket.socket] = []
    while True:
        conn, _ = s.accept()
        if mode == "ssh":
            conn.sendall(BANNER)
            held.append(conn)
        elif mode == "close":
            conn.close()
        else:
            held.append(conn)


def main() -> None:
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 300
    for port, mode in ((2222, "ssh"), (2200, "close"), (8022, "silent")):
        threading.Thread(target=serve, args=(port, mode), daemon=True).start()
    print(f"demo servers on 127.0.0.1:2222 (ssh), :2200 (close), :8022 (silent) for {seconds:g}s")
    time.sleep(seconds)


if __name__ == "__main__":
    main()
