#ifndef FT_PING_COM_H
#define FT_PING_COM_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ft_ping.h"

typedef struct REPLY {
    uint16_t seq;      // icmp sequence number (from icmp header)
    uint8_t ttl;       // ip ttl value (from ip header)
    bool ttl_exceeded; // true if icmp type is ICMP_TIME_EXCEEDED
    size_t icmp_len; // icmp packet length minus icmp header (from icmp header)
    struct in_addr from; // source address (from ip header)
    struct in_addr ttl_exceed_from;
    struct timeval
        sent_tv; // timestamp copied from the payload of the icmp packet
    bool has_time;
    uint8_t route[MAX_IPOPTLEN]; // raw record-route option (max 40 bytes)
    size_t route_len; // 0 if no record-route option, otherwise the length of
                      // the option
    uint8_t dump[IP_MIN_HDR_LEN +
                 ICMP_HDR_LEN]; // ip header + icmp header (for verbose output)
} REPLY;

typedef struct ROUTE {
    uint8_t _type;    // option type code (1 Byte)
    uint8_t _length;  // option length (1 Byte)
    uint8_t _pointer; // pointer to the next available slot (1 Byte)
    uint8_t _route_data[IP_RR_MAX_ADDRS *
                        sizeof(struct in_addr)]; // 1 Byte for each address (max
                                                 // 9 addresses)
    // 1 Byte for each address and one end byte for padding (max 40 bytes)
} ROUTE;

int handle_reply(FT_PING *s_ping, int sockfd);

#endif