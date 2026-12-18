#include "ft_ping_com.h"
#include "protocols/ft_ip.h"
#include "utils.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static uint8_t recv_buf[IP_MAXPACKET];

static int recv_failed(void) {
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
        return 0;
    fprintf(stderr, "ft_ping: %s\n", strerror(errno));
    return -1;
}

static TARGET *find_target(TARGET *s_targets, const struct in_addr *addr) {
    if (s_targets == NULL || addr == NULL)
        return NULL;

    TARGET *target = s_targets;
    while (target != NULL) {
        if (target->s_dest.sin_addr.s_addr == addr->s_addr &&
            target->_pending_replies > 0)
            return target;
        target = target->_next;
    }
    return NULL;
}

static ROUTE build_route(const uint8_t *route_data, const size_t route_len) {
    ROUTE route = {0};
    if (route_data == NULL || route_len < 3)
        return route;

    route._type = route_data[0];
    route._length = route_data[1];
    route._pointer = route_data[2];

    size_t max_addr_count = (route_len - 3) / sizeof(struct in_addr);
    if (max_addr_count > IP_RR_MAX_ADDRS)
        max_addr_count = IP_RR_MAX_ADDRS;

    memcpy(route._route_data, &route_data[3],
           max_addr_count * sizeof(struct in_addr));

    return route;
}

static void print_verbose_dump(const uint8_t *dump, const size_t dump_len) {
    struct ip ip;
    struct icmphdr icmp;

    if (dump == NULL || dump_len < sizeof(ip))
        return;
    memcpy(&ip, dump, sizeof(ip));
    size_t hlen = (size_t)ip.ip_hl * 4;

    if (ip.ip_hl < 5 || dump_len < hlen + sizeof(icmp))
        return;
    memcpy(&icmp, dump + hlen, sizeof(icmp));

    uint16_t len = ntohs(ip.ip_len);
    uint16_t off = ntohs(ip.ip_off);

    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip.ip_src, src, sizeof(src));
    inet_ntop(AF_INET, &ip.ip_dst, dst, sizeof(dst));

    printf("IP Hdr Dump:\n ");
    for (size_t i = 0; i < sizeof(ip); i += 2) // dump brut, mots de 16 bits
        printf("%02x%02x ", dump[i], dump[i + 1]);
    printf("\n");
    printf("Vr HL TOS  Len   ID Flg  off TTL Pro  cks      Src      Dst     "
           "Data\n");
    printf(" %1x  %1x  %02x %04x %04x   %1x %04x  %02x  %02x %04x %s  %s ",
           ip.ip_v, ip.ip_hl, ip.ip_tos, len, ntohs(ip.ip_id), off >> 13,
           off & IP_OFFMASK, ip.ip_ttl, ip.ip_p, ntohs(ip.ip_sum), src, dst);
    printf("\n");
    printf("ICMP: type %u, code %u, size %u, id 0x%04x, seq 0x%04x", icmp.type,
           icmp.code, (unsigned)(len - hlen), ntohs(icmp.un.echo.id),
           ntohs(icmp.un.echo.sequence));
}

static void on_reply(FT_PING *s_ping, const REPLY *reply) {
    double ms = 0;

    if (reply->has_time) {
        struct timeval now;
        gettimeofday(&now, NULL);
        ms = (now.tv_sec - reply->sent_tv.tv_sec) * 1000.0 +
             (now.tv_usec - reply->sent_tv.tv_usec) / 1000.0;
    }

    TARGET *target = find_target(s_ping->s_targets, &reply->from);

    if (target == NULL)
        return;

    if (reply->ttl_exceeded) {
        printf("%zu bytes from %s: Time to live exceeded",
               reply->icmp_len + sizeof(struct icmphdr),
               inet_ntoa(reply->ttl_exceed_from));
        if (s_ping->s_settings._verbose) {
            printf("\n");
            print_verbose_dump(reply->dump, sizeof(reply->dump));
        }
    } else {
        printf("%zu bytes from %s: icmp_seq=%u ttl=%u",
               reply->icmp_len + sizeof(struct icmphdr), inet_ntoa(reply->from),
               reply->seq, reply->ttl);
    }

    target->s_statistic._has_rtt = reply->has_time;
    bool dup =
        reply->ttl_exceeded ? false : seq_test(s_ping->_received, reply->seq);

    if (dup) {
        target->s_statistic._duplicates++;
    } else {
        target->_pending_replies--;
        seq_set(s_ping->_received, reply->seq);
        target->s_statistic._received++;
        target->s_statistic._ttl_exceeded += reply->ttl_exceeded ? 1 : 0;
    }

    if (reply->has_time && reply->ttl_exceeded == false) {
        STATISTIC *stats = &target->s_statistic;
        if (stats->_received == 1 || ms < stats->_min_rtt)
            stats->_min_rtt = ms;
        if (ms > stats->_max_rtt)
            stats->_max_rtt = ms;
        stats->_sum_rtt += ms;
        stats->_sum_sq_rtt += ms * ms;
        printf(" time=%.3f ms", ms);
    }
    if (dup && reply->ttl_exceeded == false)
        printf(" (DUP!)");

    if (s_ping->s_settings._route && reply->ttl_exceeded == false) {
        /* -R option is set, print the route if available*/
        ROUTE route = build_route(reply->route, reply->route_len);

        size_t route_count = 0;
        if (route._pointer >= IPOPT_MINOFF) {
            route_count = ((size_t)route._pointer - IPOPT_MINOFF) /
                          sizeof(struct in_addr);
        }

        if (route_count > 0) {
            if (memcmp(target->_routes, route._route_data,
                       sizeof(route._route_data)) != 0) {
                memcpy(target->_routes, route._route_data,
                       sizeof(route._route_data));
                printf("\nRR: ");
                for (size_t i = 0; i < route_count; ++i) {
                    struct in_addr addr;
                    char buf[INET_ADDRSTRLEN]; // get the ip addr xxx.xxx.xxx.xx
                    char host[NI_MAXHOST];     // get the name if possible

                    memcpy(&addr, &route._route_data[i * sizeof(addr)],
                           sizeof(addr));
                    inet_ntop(AF_INET, &addr, buf, sizeof(buf));
                    struct sockaddr_in sa = {.sin_family = AF_INET,
                                             .sin_addr = addr};
                    if (getnameinfo((struct sockaddr *)&sa, sizeof(sa), host,
                                    sizeof(host), NULL, 0, NI_NAMEREQD) == 0)
                        printf("\t%s (%s)", host,
                               buf); // buf = inet_ntop(...)
                    else
                        printf("\t%s", buf);

                    if (i + 1 < route_count)
                        printf("\n");
                }
            }
            if (dup) {
                printf("\t (same route)");
            }
        }
    }
    putchar('\n');
    if (!dup && target->s_statistic._received == s_ping->s_settings._count) {
        print_statistics(target);
    }
}

static size_t find_rr_option(const uint8_t *opts, size_t opts_len,
                             uint8_t *out) {
    for (size_t i = 0; opts != NULL && i < opts_len;) {
        if (opts[i] == IPOPT_EOL)
            break;
        if (opts[i] == IPOPT_NOP) {
            i++;
            continue;
        }
        if (i + 1 >= opts_len)
            break;
        size_t olen = opts[i + 1];
        if (olen < 2 || i + olen > opts_len)
            break;
        if (opts[i] == IPOPT_RR) {
            if (olen > MAX_IPOPTLEN)
                return 0;
            memcpy(out, opts + i, olen);
            return olen;
        }
        i += olen;
    }
    return 0;
}

static int parse_icmp(const uint8_t *icmp, size_t len, bool check_id,
                      REPLY *reply) {
    struct icmphdr header;

    if (len < sizeof(header))
        return -1;
    memcpy(&header, icmp, sizeof(header));
    if (header.type != ICMP_ECHOREPLY && header.type != ICMP_TIME_EXCEEDED)
        return -1;
    // i need to get the icmp header from the original packet if type is
    // ICMP_TIME_EXCEEDED
    if (header.type == ICMP_TIME_EXCEEDED) {
        struct ip iph;
        memcpy(&iph, icmp + sizeof(header), sizeof(iph));
        reply->ttl_exceeded = (header.type == ICMP_TIME_EXCEEDED);
        memcpy(&header, icmp + sizeof(header) + iph.ip_hl * 4,
               sizeof(header)); // get the icmp header from the original packet
        reply->from =
            iph.ip_dst; // set the from address to the original packet's source
    }
    if (check_id && ntohs(header.un.echo.id) != (getpid() & 0xFFFF))
        return -1;
    if (checksum((void *)icmp, len) != 0)
        return -1;

    if (reply->ttl_exceeded == false) {
        reply->icmp_len = len;
        reply->seq = ntohs(header.un.echo.sequence);
        reply->has_time = reply->icmp_len >= sizeof(struct timeval);
        if (reply->has_time)
            memcpy(&reply->sent_tv, icmp + sizeof(header),
                   sizeof(struct timeval));
    }
    reply->icmp_len = len - sizeof(header);
    return 0;
}

static int handle_root_reply(FT_PING *s_ping, int sockfd) {
    struct sockaddr_in from;
    struct iovec iov = {.iov_base = recv_buf, .iov_len = sizeof(recv_buf)};
    struct msghdr msg = {
        .msg_name = &from,
        .msg_namelen = sizeof(from),
        .msg_iov = &iov,
        .msg_iovlen = 1,
    };

    ssize_t n = recvmsg(sockfd, &msg, 0);
    if (n < 0)
        return recv_failed();
    if (msg.msg_flags & MSG_TRUNC)
        return 0;

    struct ip iph;
    if ((size_t)n < sizeof(iph))
        return 0;
    memcpy(&iph, recv_buf, sizeof(iph));

    size_t hlen = iph.ip_hl * 4;
    if (hlen < sizeof(iph) || hlen > (size_t)n || iph.ip_p != IPPROTO_ICMP)
        return 0;

    REPLY reply;
    memset(&reply, 0, sizeof(reply));
    if (parse_icmp(recv_buf + hlen, (size_t)n - hlen, true, &reply) < 0)
        return 0;

    reply.ttl = iph.ip_ttl;
    if (!reply.ttl_exceeded) {
        reply.from = iph.ip_src;
    } else {
        reply.ttl_exceed_from = iph.ip_src;

        if (s_ping->s_settings._verbose) {
            memcpy(&reply.dump, recv_buf + hlen + ICMP_HDR_LEN,
                   sizeof(reply.dump));
        }
    }

    reply.route_len =
        find_rr_option(recv_buf + sizeof(iph), hlen - sizeof(iph), reply.route);

    on_reply(s_ping, &reply);
    return 0;
}

static int handle_user_reply(FT_PING *s_ping, int sockfd) {
    struct sockaddr_in from;
    union {
        char cmsgbuf[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(int)) +
                     CMSG_SPACE(MAX_IPOPTLEN)];
        struct cmsghdr align;
    } u_ctrl;
    struct iovec iov = {.iov_base = recv_buf, .iov_len = sizeof(recv_buf)};
    struct msghdr msg = {
        .msg_name = &from,
        .msg_namelen = sizeof(from),
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = u_ctrl.cmsgbuf,
        .msg_controllen = sizeof(u_ctrl.cmsgbuf),
    };

    ssize_t n = recvmsg(sockfd, &msg, 0);
    if (n < 0)
        return recv_failed();
    if (msg.msg_flags & MSG_TRUNC)
        return 0;

    int ttl = -1;
    const uint8_t *opts = NULL;
    size_t opts_len = 0;

    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level != IPPROTO_IP)
            continue;
        if (cmsg->cmsg_type == IP_TTL &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
            memcpy(&ttl, CMSG_DATA(cmsg), sizeof(ttl));
        } else if (cmsg->cmsg_type == IP_OPTIONS) {
            opts = CMSG_DATA(cmsg);
            opts_len = cmsg->cmsg_len - CMSG_LEN(0);
        }
    }

    REPLY reply;
    memset(&reply, 0, sizeof(reply));
    if (parse_icmp(recv_buf, (size_t)n, false, &reply) < 0)
        return 0;

    reply.ttl = ttl < 0 ? 0 : (uint8_t)ttl;
    reply.from = from.sin_addr;
    reply.route_len = find_rr_option(opts, opts_len, reply.route);

    on_reply(s_ping, &reply);
    return 0;
}

int handle_reply(FT_PING *s_ping, int sockfd) {
    if (s_ping->s_settings._root)
        return handle_root_reply(s_ping, sockfd);
    else
        return handle_user_reply(s_ping, sockfd);
}
