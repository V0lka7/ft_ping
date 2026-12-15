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
// static uint8_t send_buf[IP_MAXPACKET];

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

static void on_reply(FT_PING *s_ping, const REPLY *r) {
    double ms = 0;

    if (r->has_time) {
        struct timeval now;
        gettimeofday(&now, NULL);
        ms = (now.tv_sec - r->sent_tv.tv_sec) * 1000.0 +
             (now.tv_usec - r->sent_tv.tv_usec) / 1000.0;
    }

    TARGET *target = find_target(s_ping->s_targets, &r->from);

    if (target == NULL)
        return;

    target->s_statistic._has_rtt = r->has_time;
    uint8_t mask = (uint8_t)(1u << (r->seq % 8));
    bool dup = s_ping->_received[r->seq / 8] & mask;

    if (dup) {
        printf("duplicate reply from %s: icmp_seq=%u ttl=%u\n",
               inet_ntoa(r->from), r->seq, r->ttl);
        target->s_statistic._duplicates++;
        return;
    }

    target->_pending_replies--;
    s_ping->_received[r->seq / 8] |= mask;
    target->s_statistic._received++;

    printf("%zu bytes from %s: icmp_seq=%u ttl=%u",
           r->icmp_len + sizeof(struct icmphdr), inet_ntoa(r->from), r->seq,
           r->ttl);
    if (r->has_time) {
        STATISTIC *stats = &target->s_statistic;
        if (stats->_received == 1 || ms < stats->_min_rtt)
            stats->_min_rtt = ms;
        if (ms > stats->_max_rtt)
            stats->_max_rtt = ms;
        stats->_sum_rtt += ms;
        stats->_sum_sq_rtt += ms * ms;
        printf(" time=%.3f ms", ms);
    }
    putchar('\n');

    if (s_ping->s_settings._route && !target->_route_showed &&
        r->route_len >= 3) {
        // route[2] = pointeur (1-based) vers le prochain slot libre
        size_t end = r->route[2] > 0 ? (size_t)r->route[2] - 1 : 0;
        if (end > r->route_len)
            end = r->route_len;
        printf("RR:");
        for (size_t j = 3; j + 4 <= end; j += 4) {
            struct in_addr addr;
            char buf[INET_ADDRSTRLEN];
            memcpy(&addr, &r->route[j], sizeof(addr));
            inet_ntop(AF_INET, &addr, buf, sizeof(buf));
            char host[NI_MAXHOST];
            struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr = addr};

            if (getnameinfo((struct sockaddr *)&sa, sizeof(sa), host,
                            sizeof(host), NULL, 0, NI_NAMEREQD) == 0)
                printf("\t%s (%s)\n", host, buf); // buf = inet_ntop(...)
            else
                printf("\t%s\n", buf);
        }
        if (end < 7)
            putchar('\n');
        target->_route_showed = true;
    }
    if (target->s_statistic._received == s_ping->s_settings._count) {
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
            if (olen > IP_MAX_OPTS_LEN)
                return 0;
            memcpy(out, opts + i, olen);
            return olen;
        }
        i += olen;
    }
    return 0;
}

static int parse_icmp(const uint8_t *icmp, size_t len, bool check_id,
                      REPLY *r) {
    struct icmphdr h;

    if (len < sizeof(h))
        return -1;
    memcpy(&h, icmp, sizeof(h));
    if (h.type != ICMP_ECHOREPLY)
        return -1;
    if (check_id && ntohs(h.un.echo.id) != (getpid() & 0xFFFF))
        return -1;
    if (checksum((void *)icmp, len) != 0)
        return -1;

    r->seq = ntohs(h.un.echo.sequence);
    r->icmp_len = len - sizeof(h);
    r->has_time = r->icmp_len >= sizeof(struct timeval);
    if (r->has_time)
        memcpy(&r->sent_tv, icmp + sizeof(h), sizeof(struct timeval));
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

    REPLY r;
    memset(&r, 0, sizeof(r));
    if (parse_icmp(recv_buf + hlen, (size_t)n - hlen, true, &r) < 0)
        return 0;

    r.ttl = iph.ip_ttl;
    r.from = iph.ip_src;
    r.route_len =
        find_rr_option(recv_buf + sizeof(iph), hlen - sizeof(iph), r.route);

    on_reply(s_ping, &r);
    return 0;
}

static int handle_user_reply(FT_PING *s_ping, int sockfd) {
    struct sockaddr_in from;
    union {
        char cmsgbuf[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(int)) +
                     CMSG_SPACE(IP_MAX_OPTS_LEN)];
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

    REPLY r;
    memset(&r, 0, sizeof(r));
    if (parse_icmp(recv_buf, (size_t)n, false, &r) < 0)
        return 0;

    r.ttl = ttl < 0 ? 0 : (uint8_t)ttl;
    r.from = from.sin_addr;
    r.route_len = find_rr_option(opts, opts_len, r.route);

    on_reply(s_ping, &r);
    return 0;
}

int handle_reply(FT_PING *s_ping, int sockfd) {
    if (s_ping->s_settings._root)
        return handle_root_reply(s_ping, sockfd);
    else
        return handle_user_reply(s_ping, sockfd);
}
