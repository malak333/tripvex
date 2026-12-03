#!/usr/bin/env python3
"""Shared-segment hub for the lab on Linux hosts.

Each VM's segment NIC is a QEMU `dgram` netdev that sends its Ethernet frames
as UDP datagrams to this hub on 127.0.0.1 and receives on its own port. The hub
repeats every frame to every other VM, like an Ethernet hub. It stays on the
loopback interface, so nothing on the segment leaves the host.

    seghub.py <hub_port> <vm_port>...
"""
import socket
import sys


def main():
    hub = int(sys.argv[1])
    peers = [("127.0.0.1", int(p)) for p in sys.argv[2:]]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("127.0.0.1", hub))
    while True:
        frame, src = s.recvfrom(65535)
        for p in peers:
            if p != src:
                try:
                    s.sendto(frame, p)
                except OSError:
                    pass  # that VM is not up yet


if __name__ == "__main__":
    main()
