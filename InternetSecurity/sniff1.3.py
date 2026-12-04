#!/usr/bin/env python3
import os
import sys
import socket
from scapy.all import IP, ICMP, sr1

def traceroute(target, max_hops=30, timeout=2, tries=3):
    dst = socket.gethostbyname(target)   # resolve once so every probe uses the same IP
    print(f"Traceroute to {target} ({dst}), max {max_hops} hops")

    for ttl in range(1, max_hops + 1):
        #pkt = IP(dst=dst, ttl=ttl) / ICMP(id=os.getpid() & 0xffff)
        #pkt = IP(dst=dst, ttl=ttl) / ICMP() / (b"X" * 56)
        pkt = IP(dst=dst, ttl=ttl) / ICMP(id=os.getpid() & 0xffff, seq=ttl) / (b"X" * 56)
        #pkt = IP(dst=dst, ttl=ttl) / ICMP()

        for _ in range(tries):
            reply = sr1(pkt, timeout=timeout, verbose=0)
            if reply is not None:
                break

        if reply is None:
            print(f"{ttl:2d}  *")
            continue

        print(f"{ttl:2d}  {reply.src}")
        icmp_type = reply[ICMP].type

        if icmp_type == 0:      # echo reply: destination reached
            print(f"Reached destination: {ttl} hops ({ttl - 1} routers in between)")
            return
        if icmp_type == 3:      # destination unreachable
            print(f"Destination unreachable (code {reply[ICMP].code})")
            return

    print("Destination not reached within max hops")