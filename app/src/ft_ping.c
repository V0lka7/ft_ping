#include "ft_ping.h"
#include "protocols/ft_icmp.h"
#include "protocols/ft_ip.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

void clears_targets(TARGET *head) {
    TARGET *node;

    while (head) {
        node = head;
        head = head->_next;
        free(node);
    }
}

int resolve_dns(FT_PING *s_ping, TARGET *target) {
    if (s_ping == NULL || target == NULL)
        return -1;

    if (dns_loopback(s_ping, target) == 0)
        return 0;
    struct addrinfo hints;
    struct addrinfo *res;

    memset(&hints, 0, sizeof(struct addrinfo));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_RAW;
    hints.ai_protocol = IPPROTO_ICMP;

    int ret = getaddrinfo(target->_target_name, NULL, &hints, &res);
    if (ret != 0) {
        fprintf(stderr, "ping: unknown host\n");
        return 1;
    }

    struct sockaddr_in *sock_addr = (struct sockaddr_in *)res->ai_addr;
    inet_ntop(AF_INET, &(sock_addr->sin_addr), target->_target_ip,
              INET_ADDRSTRLEN);
    memcpy(&target->s_dest, sock_addr, sizeof(struct sockaddr_in));

    freeaddrinfo(res);
    return 0;
}

int dns_loopback(FT_PING *s_ping, TARGET *target) {
    if (s_ping == NULL || target == NULL)
        return -1;

    TARGET *tmp = s_ping->s_targets;
    while (tmp != s_ping->s_current_target) {
        if (strcmp(tmp->_target_name, target->_target_name) == 0 ||
            strcmp(tmp->_target_ip, target->_target_name) == 0) {
            strncpy(target->_target_ip, tmp->_target_ip, INET_ADDRSTRLEN - 1);
            memcpy(&target->s_dest, &tmp->s_dest, sizeof(struct sockaddr_in));
            return 0;
        }
        tmp = tmp->_next;
    }
    return -1;
}

static int get_host_ip(struct in_addr *src, const bool root) {
    char hostname[256];
    struct addrinfo hints;
    struct addrinfo *result, *rp;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = root ? SOCK_RAW : SOCK_DGRAM;
    hints.ai_flags = AI_PASSIVE;
    hints.ai_protocol = IPPROTO_ICMP;

    if (gethostname(hostname, sizeof(hostname)) == -1) {
        fprintf(stderr, "ft_ping: %s\n", strerror(errno));
        return -1;
    }
    int success = getaddrinfo(hostname, NULL, &hints, &result);
    if (success != 0) {
        fprintf(stderr, "ft_ping: getaddrinfo: %s\n", gai_strerror(success));
        return -1;
    }
    for (rp = result; rp != NULL; rp = rp->ai_next) {
        if (rp->ai_family == AF_INET) {
            struct sockaddr_in *addr = (struct sockaddr_in *)rp->ai_addr;
            *src = addr->sin_addr;
            freeaddrinfo(result);
            return 0;
        }
    }
    freeaddrinfo(result);
    return -1;
}

int create_socket(FT_PING *s_ping) {
    int sockfd;
    int broadcast = 1;

    if (!s_ping->s_settings._root) {
        sockfd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, IPPROTO_ICMP);
        if (sockfd < 0) {
            fprintf(stderr, "ft_ping: %s\n", strerror(errno));
            return -1;
        }
        if (setsockopt(sockfd, SOL_SOCKET, SO_BROADCAST, &broadcast,
                       sizeof(broadcast)) == -1) {
            fprintf(stderr, "ft_ping: %s\n", strerror(errno));
            close(sockfd);
            return -1;
        }

        if (s_ping->s_packet_settings._tos != DEFAULT_TOS) {
            if (setsockopt(sockfd, IPPROTO_IP, IP_TOS,
                           &s_ping->s_packet_settings._tos,
                           sizeof(s_ping->s_packet_settings._tos)) == -1) {
                fprintf(stderr, "ft_ping: %s\n", strerror(errno));
                close(sockfd);
                return -1;
            }

            bool rcv_tos = true;
            if (setsockopt(sockfd, IPPROTO_IP, IP_RECVTOS, &rcv_tos,
                           sizeof(rcv_tos)) == -1) {
                fprintf(stderr, "ft_ping: %s\n", strerror(errno));
                close(sockfd);
                return -1;
            }
        }
        if (s_ping->s_packet_settings._ttl != DEFAULT_TTL) {
            if (setsockopt(sockfd, IPPROTO_IP, IP_TTL,
                           &s_ping->s_packet_settings._ttl,
                           sizeof(s_ping->s_packet_settings._ttl)) == -1) {
                fprintf(stderr, "ft_ping: %s\n", strerror(errno));
                close(sockfd);
                return -1;
            }
            bool recv_ttl = true;
            if (setsockopt(sockfd, IPPROTO_IP, IP_RECVTTL, &recv_ttl,
                           sizeof(recv_ttl)) == -1) {
                fprintf(stderr, "ft_ping: %s\n", strerror(errno));
                close(sockfd);
                return -1;
            }
        }

        // Enable receiving error messages
        bool recv_err = true;
        if (setsockopt(sockfd, IPPROTO_IP, IP_RECVERR, &recv_err,
                       sizeof(recv_err)) == -1) {
            fprintf(stderr, "ft_ping: %s\n", strerror(errno));
            close(sockfd);
            return -1;
        }

        if (s_ping->s_settings._route) {
            struct in_addr src;
            uint8_t opt[MAX_IPOPTLEN]; /* 40 bytes max */
            if (get_host_ip(&src, s_ping->s_settings._root) == -1) {
                fprintf(stderr, "ft_ping: %s\n", strerror(errno));
                return -1;
            }
            ssize_t opt_len = ip_build_rr_option(opt, sizeof(opt), src);
            if (opt_len == -1)
                return -1;

            if (setsockopt(sockfd, IPPROTO_IP, IP_OPTIONS, opt,
                           (socklen_t)opt_len) == -1) {
                fprintf(stderr, "ft_ping: %s\n", strerror(errno));
                return -1;
            }
            int one = 1;
            if (setsockopt(sockfd, IPPROTO_IP, IP_RECVOPTS, &one,
                           sizeof(one)) == -1) {
                fprintf(stderr, "ft_ping: %s\n", strerror(errno));
                return -1;
            }
        }
        return sockfd;

    } else {
        sockfd = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK, IPPROTO_ICMP);

        if (sockfd < 0) {
            fprintf(stderr, "ft_ping: %s\n", strerror(errno));
            return -1;
        }

        // Drop privileges to root user to avoid security issues
        if (setgid(0) == -1 || setuid(0) == -1) {
            fprintf(stderr, "ft_ping: %s\n", strerror(errno));
            close(sockfd);
            return -1;
        }
        if (setsockopt(sockfd, SOL_SOCKET, SO_BROADCAST, &broadcast,
                       sizeof(broadcast)) == -1) {
            fprintf(stderr, "ft_ping: %s\n", strerror(errno));
            close(sockfd);
            return -1;
        }
        if (setsockopt(sockfd, IPPROTO_IP, IP_HDRINCL, &(int){1},
                       sizeof(int)) == -1) {
            fprintf(stderr, "ft_ping: %s\n", strerror(errno));
            close(sockfd);
            return -1;
        }

        return sockfd;
    }
}

int create_target_packet(FT_PING *s_ping) {
    if (s_ping->s_settings._root) {
        s_ping->_ip_header = s_ping->_packet;
        s_ping->_icmp_header = s_ping->s_settings._route
                                   ? s_ping->_packet + IP_MAX_HDR_LEN
                                   : s_ping->_packet + IP_MIN_HDR_LEN;
    } else {
        s_ping->_ip_header = NULL;
        s_ping->_icmp_header = s_ping->_packet;
    }
    size_t icmp_buffer_size =
        IP_MAXPACKET - (size_t)(s_ping->_icmp_header - s_ping->_packet);
    if (init_icmp_packet(s_ping->_icmp_header, icmp_buffer_size,
                         s_ping->s_packet_settings._icmp_type) == -1) {
        return -1;
    }
    if (set_icmp_data(s_ping->_icmp_header, icmp_buffer_size,
                      s_ping->s_packet_settings._payload_size,
                      s_ping->s_packet_settings._pattern,
                      sizeof(s_ping->s_packet_settings._pattern)) == -1) {
        return -1;
    }

    if (s_ping->s_settings._root) {
        struct in_addr dest;
        uint8_t opt[MAX_IPOPTLEN]; /* 40 bytes max */
        ssize_t opt_len = 0;

        if (inet_pton(AF_INET, s_ping->s_current_target->_target_ip, &dest) !=
            1) {
            fprintf(stderr, "ft_ping: %s\n", strerror(errno));
            return -1;
        }
        if (s_ping->s_settings._route) {
            struct in_addr src;
            if (get_host_ip(&src, s_ping->s_settings._root) == -1) {
                fprintf(stderr, "ft_ping: %s\n", strerror(errno));
                return -1;
            }
            opt_len = ip_build_rr_option(opt, sizeof(opt), src);
            if (opt_len == -1) {
                return -1;
            }
        }
        if (create_ip_header(
                s_ping->_ip_header,
                IP_MAXPACKET - (size_t)(s_ping->_ip_header - s_ping->_packet),
                s_ping->s_packet_settings._payload_size + ICMP_HDR_LEN,
                s_ping->s_packet_settings._tos, s_ping->s_packet_settings._ttl,
                IPPROTO_ICMP, dest, s_ping->s_settings._route ? opt : NULL,
                (size_t)opt_len) == -1) {
            return -1;
        }
    }
    return 0;
}

int send_packet(int sockfd, FT_PING *s_ping) {
    TARGET *t = s_ping->s_current_target;
    const size_t icmp_len =
        ICMP_HDR_LEN + s_ping->s_packet_settings._payload_size;
    const size_t total_len =
        (size_t)(s_ping->_icmp_header - s_ping->_packet) + icmp_len;

    if (change_icmp_timeval(s_ping->_icmp_header, icmp_len,
                            s_ping->s_packet_settings._payload_size) == -1)
        return -1;
    if (change_icmp_sequence(s_ping->_icmp_header, icmp_len,
                             htons((uint16_t)t->_seq)) == -1)
        return -1;

    ssize_t n = sendto(sockfd, s_ping->_packet, total_len, 0,
                       (struct sockaddr *)&t->s_dest, sizeof(t->s_dest));
    if (n < 0) {
        fprintf(stderr, "ft_ping: %s\n", strerror(errno));
        return -1;
    }
    uint16_t seq = (uint16_t)t->_seq;
    seq_clr(s_ping->_received, seq);
    return 0;
}

static double nabs(double a) { return a < 0 ? -a : a; }

static double nsqrt(double a, double prec) {
    double x0, x1;

    if (a < 0 || a < prec)
        return 0;
    x1 = a / 2;
    do {
        x0 = x1;
        x1 = (x0 + a / x0) / 2;
    } while (nabs(x1 - x0) > prec);
    return x1;
}

void print_statistics(TARGET *target) {
    if (target == NULL)
        return;

    STATISTIC *stat = &target->s_statistic;

    printf("--- %s ft_ping statistics ---\n", target->_target_name);
    printf("%zu packets transmitted, %zu packets received, ", stat->_sent,
           stat->_received - stat->_ttl_exceeded);
    if (stat->_duplicates)
        printf("+%zu duplicates, ", stat->_duplicates);
    printf("%d%% packet loss",
           (int)(((stat->_sent - stat->_received + stat->_ttl_exceeded) * 100) /
                 stat->_sent));
    printf("\n");

    if (target->s_statistic._has_rtt && target->s_statistic._received > 0) {
        double total =
            (double)(stat->_received + stat->_duplicates - stat->_ttl_exceeded);
        double avg = stat->_sum_rtt / total;
        double vari = stat->_sum_sq_rtt / total - avg * avg;
        double stddev = nsqrt(vari, 0.0005);

        printf("round-trip min/avg/max/stddev = %.3f/%.3f/%.3f/%.3f ms\n",
               stat->_min_rtt, avg, stat->_max_rtt, stddev);
    }
}

bool check_all_targets_replied(FT_PING *s_ping) {
    if (s_ping == NULL)
        return false;

    TARGET *target = s_ping->s_targets;
    while (target != NULL) {
        if (target->s_statistic._sent < s_ping->s_settings._count ||
            target->_pending_replies > 0)
            return false;
        target = target->_next;
    }
    return true;
}
