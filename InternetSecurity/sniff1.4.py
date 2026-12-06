#!/usr/bin/env python3

from scapy.all import *

def process_packet(pkt):
    if IP in pkt and ICMP in pkt and pkt[ICMP].type == 8: #Echo Request

        print(f"Request: {pkt[IP].src} -> {pkt[IP].dst}")

        ip = IP(
            src=pkt[IP].dst,
            dst=pkt[IP].src
        )

        icmp = ICMP(
            type=0, #Echo Reply
            id=pkt[ICMP].id,
            seq=pkt[ICMP].seq
        )

        reply = ip / icmp / pkt[ICMP].payload

        send(reply, verbose=False) # send: Layer 3 IP Packet; sendp: Layer 2 Ethernet Frame

        print(f"Reply:   {ip.src} -> {ip.dst}")
        print("--------------------------------")

sniff(
    iface="br-6e1911b114fc",
    filter="icmp",
    prn=process_packet,
    store=False
)