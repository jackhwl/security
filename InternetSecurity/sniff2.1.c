
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>

void got_packet(u_char *args,
                const struct pcap_pkthdr *header,
                const u_char *packet)
{
    printf("Got a packet\n");
}

int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "icmp";
    bpf_u_int32 net = PCAP_NETMASK_UNKNOWN;

    // Step 1: Open live pcap session
    handle = pcap_open_live(
        "br-6e1911b114fc",
        BUFSIZ, 1, 1000, errbuf
    );

    if (handle == NULL) {
        fprintf(stderr, "%s\n", errbuf);
        return EXIT_FAILURE;
    }

    // Step 2: Compile and apply BPF filter
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        pcap_perror(handle, "Compile error");
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    if (pcap_setfilter(handle, &fp) != 0) {
        pcap_perror(handle, "Filter error");
        pcap_freecode(&fp);
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    // Step 3: Capture packets
    printf("Listening for ICMP packets...\n");

    pcap_loop(handle, -1, got_packet, NULL);

    pcap_freecode(&fp);
    pcap_close(handle);

    return 0;
}
