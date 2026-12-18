#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "ft_ip.h"
#include "utils.h"

int create_ip_header(uint8_t *packet, const size_t packet_len,
                     const size_t data_len, const uint8_t tos,
                     const uint8_t ttl, const uint8_t protocol,
                     const struct in_addr dest, const uint8_t *opts,
                     const size_t opts_len) {
    if (packet == NULL)
        return -1;
    if (opts_len > MAX_IPOPTLEN || opts_len % 4 != 0)
        return -1;
    if (opts_len > 0 && opts == NULL)
        return -1;

    const size_t hdr_len = IP_MIN_HDR_LEN + opts_len;
    if (packet_len < hdr_len || hdr_len + data_len > UINT16_MAX)
        return -1;

    struct iphdr *ip = (struct iphdr *)packet;

    memset(ip, 0, IP_MIN_HDR_LEN);
    ip->version = 4;
    ip->ihl = hdr_len / 4;
    ip->tos = tos;
    ip->tot_len = htons((uint16_t)(hdr_len + data_len));
    ip->id = htons(getpid());
    ip->frag_off = htons(IP_DF);
    ip->ttl = ttl;
    ip->protocol = protocol;
    ip->saddr = 0; // 0 => kernel fills the right source address
    ip->daddr = dest.s_addr;

    if (opts_len > 0)
        memcpy(packet + IP_MIN_HDR_LEN, opts, opts_len);

    // checksum covers the header AND the options
    ip->check = 0;
    ip->check = checksum(packet, hdr_len);
    return (int)hdr_len;
}

size_t ip_build_rr_option(uint8_t *opt, const size_t opt_size,
                          const struct in_addr src) {
    if (opt == NULL || opt_size < MAX_IPOPTLEN)
        return 0;

    memset(opt, 0, MAX_IPOPTLEN); // trailing 0 bytes = IPOPT_EOL padding
    opt[IPOPT_OPTVAL] = IPOPT_RR; // type = 7
    opt[IPOPT_OLEN] = 3 + 4 * IP_RR_MAX_ADDRS; // option length = 39
    opt[IPOPT_OFFSET] = IPOPT_MINOFF;          // pointer = 4 (first free slot)

    memcpy(&opt[opt[IPOPT_OFFSET] - 1], &src, sizeof(src));
    opt[IPOPT_OFFSET] += sizeof(src);
    return MAX_IPOPTLEN; // 40 -> 39 + 1 Byte padding
}
