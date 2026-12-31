## Internet Security: A Hands-on Approach
- Section 1: Course Overview, Lab Setup, and Network Basics
  1. Course Overview (Part I)
  2. Course Overview (Part II)
    - https://seedsecuritylabs.org
  3. Lab Exercises and Setup
  4. Network Basics: IP Addresses
    - Class A: 8+24, 8 is the network address, starting 0, have 2^24 mathines
      -                           |<--      Host ID       -->
      - 0.0.0.0         = 00000000.00000000.00000000.00000000
      - 127.255.255.255 = 01111111.11111111.11111111.11111111
    - Class B: 16+16, 16 is the network address, starting 10, have 2^16 mathines
      -                                    |<--  Host ID  -->
      - 128.0.0.0       = 10000000.00000000.00000000.00000000
      - 191.255.255.255 = 10111111.11111111.11111111.11111111
    - Class C: 24+8, 24 is the network address, starting 110, have 2^8 mathines
      -                                            | Host ID>
      - 192.0.0.0       = 11000000.00000000.00000000.00000000
      - 223.255.255.255 = 11011111.11111111.11111111.11111111
    - Class D: 28 bits: multicast group id, starting 1110
      -                       |<--     Address Range      -->
      - 224.0.0.0       = 11100000.00000000.00000000.00000000
      - 239.255.255.255 = 11101111.11111111.11111111.11111111
    - Class E: reserved, starting 1111
      -                       |<--     Address Range      -->
      - 240.0.0.0       = 11110000.00000000.00000000.00000000
      - 255.255.255.255 = 11111111.11111111.11111111.11111111
    - CIDR: Classless Inter-Domain Routing
    - Private IP Address
      - 10.0.0.0/8
      - 172.16.0.0/12
      - 192.168.0.0/16
    - Lookback Address
      - 127.0.0.0/8
      - commonly used: 127.0.0.1
  5. NAT and Summary
- Section 2: Packet Sniffing and Spoofing
  6. Introduction
  7. Socket Programming and Sending Packets
     - 准确地说，Docker 容器不是 VM 里面再运行的一个完整 Linux 内核，而是 VM 的 Linux 内核通过 Namespaces、cgroups 等机制隔离出来的一组进程。
  8. Receiving Packets
  9. Packet Sniffing
  10. Sniffing Using PCAP
    - PCAP original coming from tcpdump
    - Linux: libpcap
    - Windows: WinPcap and Npcap
    - pcap configuration => filter => start sniffing
      - compile filter
      - set filter
  11. Sniffing Using Scapy
    - powerful modules or programs for packet manipulation
    - Iterate through layers
    - <Ether type=IPv4 | <IP frag=0 proto=udp | <UDP | <Raw load='hello' |>>>>
    - pkt.haslayer(UDP)
    - pkt[UDP], pkt.getlayer(UDP)
    - pkt.payload.payload
    - ls(IP), help(IP)
    - wireshark
  12. Packet Spoofing
    - Spoofing packet using raw socket
    - Constructing Raw packets
  13. Packet Spoofing Using Scapy
    - Constructing Packets
    - Layer Stacking
  14. Scapy v.s. C
    - Hybrid Approach: Python + C
    - speed: scapy vs c =  1: 1000
  15. Byte Order
    - Network Order
    - htons, 
  16. Summary and Lab Exercise
  17. Lab Exercise 
    - [Sniffing & Spoofing](https://seedsecuritylabs.org/Labs_20.04/Networking/Sniffing_Spoofing/)
    - hostname -I
    - docker compose up -d
    - docker compose down
    - docker ps
    - docker exec -it ab /bin/bash
    - docker exec -it hostA-10.9.0.5 /bin/bash
    - tcpdump -i eth0 -n
    - ssh seed
    - ![lab network](./labnetwork.svg)
    - tcpdump -i eth0 -n
    - network interface name: is the concatenation of br- and the ID of the network created by Docker.
    - seed@VM:~/Labsetup-arm$ ifconfig
        br-6e1911b114fc: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
                inet 10.9.0.1  netmask 255.255.255.0  broadcast 10.9.0.255
                inet6 fe80::201c:6ff:fee1:6c9f  prefixlen 64  scopeid 0x20<link>
                ether 22:1c:06:e1:6c:9f  txqueuelen 0  (Ethernet)
                RX packets 0  bytes 0 (0.0 B)
                RX errors 0  dropped 0  overruns 0  frame 0
                TX packets 0  bytes 0 (0.0 B)
                TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0
    - network list vs container list
      - docker network ls
      - docker ps
    - Detaching the VM from A Network: ip route
      - sudo ip addr flush br-<nnn>
    - Packet Sniffing and Spoofing Lab
      - Lab Task Set 1: Using Scapy to Sniff and Spoof Packets
        - ssh seed
        - cd Labsetup-arm
        - docker compose up -d
        - docker ps
        - docker network ls
        - chmod a+x sniff1.1.py
        - sudo ./sniff1.1.py 
        - >>> from scapy.all import *
        - >>> a = IP()
        - >>> a.dst = '10.9.0.1'
        - >>> b = ICMP()
        - >>> p = a/b
        - >>> send(p)

        - Sent 1 packets.
        - >>> 
        '''
          ###[ Ethernet ]###
            dst       = 3a:fe:2e:8d:57:8e
            src       = b2:b3:3a:2d:c4:9a
            type      = IPv4
          ###[ IP ]###
              version   = 4
              ihl       = 5
              tos       = 0x0
              len       = 84
              id        = 2971
              flags     = DF
              frag      = 0
              ttl       = 64
              proto     = icmp
              chksum    = 0x1af7
              src       = 10.9.0.5
              dst       = 10.9.0.1
              \options   \
          ###[ ICMP ]###
                  type      = echo-request
                  code      = 0
                  chksum    = 0xf61c
                  id        = 0xffcd
                  seq       = 0x1
                  unused    = b''
          ###[ Raw ]###
                    load      = b'S\x19\x12k\x00\x00\x00\x00\xd4\xbc\t\x00\x00\x00\x00\x00\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f !"#$%&\'()*+,-./01234567'

          --------------------------------
          ###[ Ethernet ]###
            dst       = b2:b3:3a:2d:c4:9a
            src       = 3a:fe:2e:8d:57:8e
            type      = IPv4
          ###[ IP ]###
              version   = 4
              ihl       = 5
              tos       = 0x0
              len       = 84
              id        = 3873
              flags     = 
              frag      = 0
              ttl       = 64
              proto     = icmp
              chksum    = 0x5771
              src       = 10.9.0.1
              dst       = 10.9.0.5
              \options   \
          ###[ ICMP ]###
                  type      = echo-reply
                  code      = 0
                  chksum    = 0xfe1c
                  id        = 0xffcd
                  seq       = 0x1
                  unused    = b''
          ###[ Raw ]###
                    load      = b'S\x19\x12k\x00\x00\x00\x00\xd4\xbc\t\x00\x00\x00\x00\x00\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f !"#$%&\'()*+,-./01234567'

          --------------------------------
        '''
        - Task 1.3: Traceroute
          - sniff1.3.py
              '''
              With Scapy's default IP()/ICMP() probe (ID 0, no payload), intermediate routers returned time-exceeded messages, but no echo reply from 8.8.8.8 was received. Setting either a non-zero ICMP ID or adding a 56-byte payload allowed the traceroute to finish at hop 11. This suggests something along the path or in the network setup handles bare echo packets differently, although these tests do not identify where.
              '''
        - Task 1.4: Sniffing and-then Spoofing
          - from host A: 10.9.0.5
            '''
              root@ab40441ba737:/# ping -c 4 1.2.3.4
              PING 1.2.3.4 (1.2.3.4) 56(84) bytes of data.
              64 bytes from 1.2.3.4: icmp_seq=1 ttl=64 time=20.1 ms
              From 142.124.38.84 icmp_seq=1 Destination Net Unreachable
              64 bytes from 1.2.3.4: icmp_seq=2 ttl=64 time=6.16 ms
              From 142.124.38.84 icmp_seq=2 Destination Net Unreachable

              --- 1.2.3.4 ping statistics ---
              2 packets transmitted, 2 received, +2 errors, 0% packet loss, time 1002ms
              rtt min/avg/max/mdev = 6.160/13.131/20.103/6.971 ms
              root@ab40441ba737:/# ping -c 4 10.9.0.99
              PING 10.9.0.99 (10.9.0.99) 56(84) bytes of data.
              From 10.9.0.5 icmp_seq=1 Destination Host Unreachable
              From 10.9.0.5 icmp_seq=2 Destination Host Unreachable
              From 10.9.0.5 icmp_seq=3 Destination Host Unreachable
              From 10.9.0.5 icmp_seq=4 Destination Host Unreachable

              --- 10.9.0.99 ping statistics ---
              4 packets transmitted, 0 received, +4 errors, 100% packet loss, time 3088ms
              pipe 4
              root@ab40441ba737:/# ping -c 4 8.8.8.8  
              PING 8.8.8.8 (8.8.8.8) 56(84) bytes of data.
              64 bytes from 8.8.8.8: icmp_seq=1 ttl=113 time=12.7 ms
              64 bytes from 8.8.8.8: icmp_seq=1 ttl=64 time=16.6 ms (DUP!)
              64 bytes from 8.8.8.8: icmp_seq=2 ttl=64 time=6.54 ms
              64 bytes from 8.8.8.8: icmp_seq=2 ttl=113 time=12.1 ms (DUP!)
              64 bytes from 8.8.8.8: icmp_seq=3 ttl=64 time=6.15 ms
              64 bytes from 8.8.8.8: icmp_seq=3 ttl=113 time=7.53 ms (DUP!)
              64 bytes from 8.8.8.8: icmp_seq=4 ttl=64 time=6.85 ms

              --- 8.8.8.8 ping statistics ---
              4 packets transmitted, 4 received, +3 duplicates, 0% packet loss, time 3010ms
              rtt min/avg/max/mdev = 6.148/9.798/16.641/3.755 ms
              root@ab40441ba737:/# 
            '''
          - from VM
              '''
                seed@VM:~/Labsetup-arm$ sudo python3 sniff1.4.py
                [sudo: authenticate] Password:     
                Request: 10.9.0.5 -> 1.2.3.4
                Reply:   1.2.3.4 -> 10.9.0.5
                --------------------------------
                Request: 10.9.0.5 -> 1.2.3.4
                Reply:   1.2.3.4 -> 10.9.0.5
                --------------------------------
                Request: 10.9.0.5 -> 8.8.8.8
                Reply:   8.8.8.8 -> 10.9.0.5
                --------------------------------
                Request: 10.9.0.5 -> 8.8.8.8
                Reply:   8.8.8.8 -> 10.9.0.5
                --------------------------------
                Request: 10.9.0.5 -> 8.8.8.8
                Reply:   8.8.8.8 -> 10.9.0.5
                --------------------------------
                Request: 10.9.0.5 -> 8.8.8.8
                Reply:   8.8.8.8 -> 10.9.0.5
                --------------------------------

              '''
        - ICMP Type	含义
          - 0	Echo Reply
          - 3	Destination Unreachable
          - 5	Redirect
          - 8	Echo Request
          - 11	Time Exceeded
      - Lab Task Set 2: Writing Programs to Sniff and Spoof Packets
        - Task 2.1: Writing Packet Sniffing Program
        - [Programming with pcap](https://www.tcpdump.org/pcap.html)
          - Getting Started: The format of a pcap application
          - Setting the device
          - Opening the device for sniffing

            ```
            pcap_t *pcap_open_live(char *device, int snaplen, int promisc, int to_ms, char *ebuf)

            #include <pcap.h>
            ...
            pcap_t *handle;

            handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
            if (handle == NULL) {
              fprintf(stderr, "Couldn't open device %s: %s\n", dev, errbuf);
              return(2);
            }
            ```
          - promiscuous vs. non-promiscuous sniffing
            ```
            if (pcap_datalink(handle) != DLT_EN10MB) {
              fprintf(stderr, "Device %s doesn't provide Ethernet headers - not supported\n", dev);
              return(2);
            }
            ```
          - Filtering traffic
            ```
            int pcap_compile(pcap_t *p, struct bpf_program *fp, char *str, int optimize, bpf_u_int32 netmask)
            ```
            ```
              #include <pcap.h>
              ...
              pcap_t *handle;		/* Session handle */
              char dev[] = "rl0";		/* Device to sniff on */
              char errbuf[PCAP_ERRBUF_SIZE];	/* Error string */
              struct bpf_program fp;		/* The compiled filter expression */
              char filter_exp[] = "port 23";	/* The filter expression */
              bpf_u_int32 mask;		/* The netmask of our sniffing device */
              bpf_u_int32 net;		/* The IP of our sniffing device */

              if (pcap_lookupnet(dev, &net, &mask, errbuf) == -1) {
                fprintf(stderr, "Can't get netmask for device %s\n", dev);
                net = 0;
                mask = 0;
              }
              handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
              if (handle == NULL) {
                fprintf(stderr, "Couldn't open device %s: %s\n", dev, errbuf);
                return(2);
              }
              if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
                fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
                return(2);
              }
              if (pcap_setfilter(handle, &fp) == -1) {
                fprintf(stderr, "Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle));
                return(2);
              }            
            ```
          - The actual sniffing
            ```
              #include <pcap.h>
              #include <stdio.h>

              int main(int argc, char *argv[])
              {
                pcap_t *handle;			/* Session handle */
                char *dev;			/* The device to sniff on */
                char errbuf[PCAP_ERRBUF_SIZE];	/* Error string */
                struct bpf_program fp;		/* The compiled filter */
                char filter_exp[] = "port 23";	/* The filter expression */
                bpf_u_int32 mask;		/* Our netmask */
                bpf_u_int32 net;		/* Our IP */
                struct pcap_pkthdr header;	/* The header that pcap gives us */
                const u_char *packet;		/* The actual packet */

                /* Define the device */
                dev = pcap_lookupdev(errbuf);
                if (dev == NULL) {
                  fprintf(stderr, "Couldn't find default device: %s\n", errbuf);
                  return(2);
                }
                /* Find the properties for the device */
                if (pcap_lookupnet(dev, &net, &mask, errbuf) == -1) {
                  fprintf(stderr, "Couldn't get netmask for device %s: %s\n", dev, errbuf);
                  net = 0;
                  mask = 0;
                }
                /* Open the session in promiscuous mode */
                handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
                if (handle == NULL) {
                  fprintf(stderr, "Couldn't open device %s: %s\n", dev, errbuf);
                  return(2);
                }
                /* Compile and apply the filter */
                if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
                  fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
                  return(2);
                }
                if (pcap_setfilter(handle, &fp) == -1) {
                  fprintf(stderr, "Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle));
                  return(2);
                }
                /* Grab a packet */
                packet = pcap_next(handle, &header);
                /* Print its length */
                printf("Jacked a packet with length of [%d]\n", header.len);
                /* And close the session */
                pcap_close(handle);
                return(0);
              }
            ```            
            ```
              int pcap_loop(pcap_t *p, int cnt, pcap_handler callback, u_char *user)
            ```
            
            |Variable|Location (in bytes)|
            |-|-|
            |sniff_ethernet|X|
            |sniff_ip|X+SIZE_ETHERNET|
            |sniff_tcp|X+SIZE_ETHERNET+{IP header length}|
            |payload|X+SIZE_ETHERNET+{IP header length}+{TCP header length}|
          - install libpcap dev
            - sudo apt update
            - sudo apt install -y gcc libpcap-dev
          - add project to orca
          - add two projects minute book and payroll ot orca
          - created two bots for above two projects
          - testing worker with bot
          - use orca to call comfyui from iphone
          - create comfyui operator bot dedicate for image2image job
          - create pikachu bot to handle local private file 
          - working on VoxCPM integration with iphone
          - fix pi model list exclude openai model
          - voxCPM added emotion control, cfg=3.0
          - review first year T2
          - finialize benchmark workflow, review and update 8 bots soul and memorry
          - fix comfyui bot alter input image path issue
          - add a browser Operator bot using ego lite browser
          - add cua-driver call system app like caculator
          - add poteto bot to keep you ahead on AI
          - add Language tutor for doulingo
          - doulingo words rating done
          - re-org bank statement and credit card statement 
          - start to design local accounting system
          - prepare reduce payroll and secretary's soul and memorry
          - initial corperate folder and files created
          
