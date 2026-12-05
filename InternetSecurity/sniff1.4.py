#!/usr/bin/env python3

from scapy.all import *

def process_packet(pkt):
    if IP in pkt and ICMP in pkt and pkt[ICMP].type == 8:

        print(f"Request: {pkt[IP].src} -> {pkt[IP].dst}")

        ip = IP(
            src=pkt[IP].dst,
            dst=pkt[IP].src
        )

        icmp = ICMP(
            type=0,
            id=pkt[ICMP].id,
            seq=pkt[ICMP].seq
        )

        reply = ip / icmp / pkt[ICMP].payload

        send(reply, verbose=False)

        print(f"Reply:   {ip.src} -> {ip.dst}")
        print("--------------------------------")

sniff(
    iface="br-6e1911b114fc",
    filter="icmp",
    prn=process_packet,
    store=False
)