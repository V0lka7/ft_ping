//===============================================================================iii=
// You will have to manage a simple IPv4 (address/hostname) as parameters

// You will have to manage FQDN without doing the DNS resolution in the packet
// return

// You are allowed to use all the functions of the printf family

//  -v -?

// Additional -f -l -n -w -W -p -r -s -T --ttl --ip-timestamp flags...

// the flags -V, –usage, –echo are not considered as bonus

// Of course two flags corresponding to the same feature (eg: -t and
// –type) are not considered as two bonuses
//================================================================================

#include "ft_ping.h"
#include "ft_ping_com.h"
#include "src/initialization/arguments_parser.h"

#include <argp.h>
#include <signal.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>
#include <unistd.h>

#include <sys/epoll.h>

#include <sys/time.h>

volatile int v_quit = 1;

enum {
    FD_SIG,            /* = 0, signalfd for SIGINT and SIGTERM */
    FD_TIMER,          /* = 1, timerfd for sending packets */
    FD_SOCKET,         /* = 2, send and receive */
    FD_TIMEOUT,        /* = 3, timeout for the whole program */
    FD_ANSWER_TIMEOUT, /* = 4, timeout for receiving answers */
    FD_EPOLL,          /* = 5, epoll fd for monitoring all fds */
    FD_COUNT           /* = 6, array size */
};

static int fd_list[FD_COUNT] = {-1, -1, -1, -1, -1, -1};

static void send_next_packet(FT_PING *s_ping);
static bool init_epoll_event(int fd, uint32_t events, struct epoll_event *ev);
static int init_signal_fd();
static void fd_close_all(void);
static int stop_timerfd(int tfd);
static int start_timerfd(double interval);
static int ensure_dns_resolution(FT_PING *s_ping);
static void print_target_header(FT_PING *s_ping);
static void quit(FT_PING *s_ping, int status, const char *str);
static void init_target(FT_PING *s_ping);

int main(int argc, char **argv) {
    FT_PING s_ping = {
        .s_settings = {._verbose = DEFAULT_VERBOSE,
                       ._route = DEFAULT_ROUTE,
                       ._interval = DEFAULT_INTERVAL,
                       ._count = DEFAULT_COUNT,
                       ._linger = DEFAULT_LINGER,
                       ._timeout = DEFAULT_TIMEOUT},
        .s_packet_settings = {._tos = DEFAULT_TOS,
                              ._ttl = DEFAULT_TTL,
                              ._route = DEFAULT_ROUTE,
                              ._payload_size = DEFAULT_PAYLOAD_SIZE,
                              ._pattern = {0}},
        .s_targets = NULL,
        .s_current_target = NULL,
        ._received = {0},
    };

    if (geteuid() != 0) {
        fprintf(stderr, "ft_ping: You must be root to use this program.\n");
        return 1;
    }

    if (argp_parse(&g_argp, argc, argv, ARGP_NO_EXIT, 0, &s_ping) != 0) {
        return 1;
    }
    if (help_activated) {
        return 0;
    }

    /* Initialize socket file descriptor, first to drop the root privileges */
    fd_list[FD_SOCKET] = create_socket();
    if (fd_list[FD_SOCKET] == -1)
        quit(&s_ping, 1, "create_socket");

    /* Initialize target list */
    init_target(&s_ping);

    /* Initialize signal file descriptor */
    fd_list[FD_SIG] = init_signal_fd();
    if (fd_list[FD_SIG] == -1)
        quit(&s_ping, 1, "init_signal_fd");

    /* Initialize timer file descriptor */
    fd_list[FD_TIMER] = start_timerfd(s_ping.s_settings._interval);
    if (fd_list[FD_TIMER] == -1) {
        quit(&s_ping, 1, "start_timerfd");
        return 1;
    }
    /* Initialize epoll file descriptor */
    fd_list[FD_EPOLL] = epoll_create1(EPOLL_CLOEXEC);
    if (fd_list[FD_EPOLL] == -1) {
        quit(&s_ping, 1, "epoll_create1");
        return 1;
    }

    /* Initialize timeout file descriptor (-w) */
    // this is the global timer
    if (s_ping.s_settings._timeout > -1) {
        fd_list[FD_TIMEOUT] = start_timerfd(s_ping.s_settings._timeout);
        if (fd_list[FD_TIMEOUT] == -1) {
            quit(&s_ping, 1, "start_timerfd");
            return 1;
        }
    }

    /* Initialize timeout file descriptor for answer timeout (-W) */
    // this is the timeout for the last packet sent
    if (s_ping.s_settings._linger > -1) {
        fd_list[FD_ANSWER_TIMEOUT] = start_timerfd(s_ping.s_settings._linger);
        if (fd_list[FD_ANSWER_TIMEOUT] == -1) {
            quit(&s_ping, 1, "start_timerfd");
            return 1;
        }
        stop_timerfd(fd_list[FD_ANSWER_TIMEOUT]); // stop the timer until the
                                                  // last packet is sent
    }

    struct epoll_event ev, events[FD_COUNT];
    bool ok = true;
    for (int i = 0; i < FD_COUNT; i++) {
        if (fd_list[i] == -1 || i == FD_EPOLL)
            continue;
        ok &= init_epoll_event(i, EPOLLIN, &ev);
    }
    if (!ok) {
        quit(&s_ping, 1, "init_epoll_event");
        return 1;
    }

    // Send the first packet immediately
    if (ensure_dns_resolution(&s_ping) == -1) {
        quit(&s_ping, 1, "ensure_dns_resolution");
    }
    if (create_target_packet(&s_ping) == -1) {
        quit(&s_ping, 1, "create_target_packet");
    }
    print_target_header(&s_ping);
    send_next_packet(&s_ping); // send first packet immediatly

    int nfds = -1;
    while (v_quit) {
        nfds = epoll_wait(fd_list[FD_EPOLL], events, FD_COUNT, -1);

        if (nfds == -1)
            quit(&s_ping, 1, "epoll_wait");

        for (int i = 0; i < nfds; i++) {
            switch (events[i].data.u32) {

            /* Handle signals Ctrl-C, Ctrl-\ */
            case FD_SIG: {
                struct signalfd_siginfo fdsi;
                ssize_t n = read(fd_list[FD_SIG], &fdsi, sizeof(fdsi));
                if (n != sizeof(fdsi)) { // read error
                    quit(&s_ping, 1, "read");
                }
                if (fdsi.ssi_signo == SIGINT || fdsi.ssi_signo == SIGTERM) {
                    print_statistics(s_ping.s_current_target);
                    v_quit = 0;
                }
                break;
            }

            /* Send next packet */
            case FD_TIMER: {
                uint64_t expirations;
                ssize_t n =
                    read(fd_list[FD_TIMER], &expirations, sizeof(expirations));
                if (n == sizeof(expirations))
                    send_next_packet(&s_ping);
                break;
            }

            case FD_TIMEOUT:
                print_statistics(s_ping.s_current_target);
                v_quit = 0;
                break;
            case FD_SOCKET:
                handle_reply(&s_ping, fd_list[FD_SOCKET]);
                if (s_ping.s_settings._count != 0 &&
                    check_all_targets_replied(&s_ping)) {
                    v_quit = 0;
                }
                break;
            case FD_ANSWER_TIMEOUT:
                print_statistics(s_ping.s_current_target);
                v_quit = 0;
                break;
            }
        }
    }

    clears_targets(s_ping.s_targets);
    fd_close_all();

    return 0;
}

static void send_next_packet(FT_PING *s_ping) {
    // static struct timeval *t1 = NULL, *t2 = NULL;
    // if (t1 == NULL || t2 == NULL) {
    //     t1 = (struct timeval *)malloc(sizeof(struct timeval));
    //     t2 = (struct timeval *)malloc(sizeof(struct timeval));
    //     if (t1 == NULL || t2 == NULL) {
    //         quit(s_ping, 1, "malloc");
    //     }
    //     gettimeofday(t1, NULL);
    // } else {
    //     gettimeofday(t2, NULL);
    //     double elapsed =
    //         (t2->tv_sec - t1->tv_sec) + (t2->tv_usec - t1->tv_usec) /
    //         1000000.0;
    //     printf("Elapsed time since last packet: %.6f seconds\n", elapsed);
    //     *t1 = *t2;
    // }

    if (s_ping->s_current_target == NULL)
        return;

    if (s_ping->s_current_target->_init == false) {
        if (ensure_dns_resolution(s_ping) == -1) {
            quit(s_ping, 1, "ensure_dns_resolution");
        }
        if (create_target_packet(s_ping) == -1) {
            quit(s_ping, 1, "create_target_packet");
        }
        print_target_header(s_ping);
    }

    if (send_packet(fd_list[FD_SOCKET], s_ping) == -1) {
        quit(s_ping, 1, "send_packet");
    }

    s_ping->s_current_target->_pending_replies++;
    s_ping->s_current_target->s_statistic._sent++;
    s_ping->s_current_target->_seq++;

    if (s_ping->s_settings._count != 0) {
        if (s_ping->s_current_target->s_statistic._sent ==
            s_ping->s_settings._count) {
            // move to next target
            // //maybe activate the timeout for the answer if -W is set
            if (s_ping->s_current_target->_next != NULL) {
                s_ping->s_current_target = s_ping->s_current_target->_next;
            } else {
                // stop the timerfd to prevent further packet sending
                stop_timerfd(fd_list[FD_TIMER]);
                start_timerfd(fd_list[FD_ANSWER_TIMEOUT]);
            }
        }
    }
}

static bool init_epoll_event(int idx, uint32_t events, struct epoll_event *ev) {
    int fd = fd_list[idx];

    if (ev == NULL)
        return false;

    ev->events = events;
    ev->data.u32 = (uint32_t)idx;

    if (epoll_ctl(fd_list[FD_EPOLL], EPOLL_CTL_ADD, fd, ev) == -1) {
        return false;
    }
    return true;
}

static int init_signal_fd() {
    sigset_t mask;
    int signal_fd;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);

    if (sigprocmask(SIG_BLOCK, &mask, NULL) == -1)
        return -1;
    signal_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (signal_fd == -1)
        return -1;
    return signal_fd;
}

static void fd_close_all(void) {
    for (int i = 0; i < FD_COUNT; i++) {
        if (fd_list[i] >= 0) {
            close(fd_list[i]);
            fd_list[i] = -1;
        }
    }
}

static int start_timerfd(double interval) {
    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (tfd == -1)
        return -1;

    time_t sec = (time_t)interval;
    long nsec = (long)((interval - (double)sec) * 1e9);

    /* {0,0} would DISARM the timer: clamp to 1 ns */
    if (sec == 0 && nsec < 1)
        nsec = 1;

    struct itimerspec its = {
        .it_value = {sec, nsec},    /* first tick */
        .it_interval = {sec, nsec}, /* then repeats */
    };
    if (timerfd_settime(tfd, 0, &its, NULL) == -1) {
        close(tfd);
        return -1;
    }
    return tfd;
}

static int stop_timerfd(int tfd) {
    struct itimerspec zero = {0};
    return timerfd_settime(tfd, 0, &zero, NULL);
}

static int ensure_dns_resolution(FT_PING *s_ping) {
    if (s_ping == NULL)
        return -1;

    if (s_ping->s_current_target == NULL)
        return -1;

    if (s_ping->s_current_target->_init == false) {
        int ret = resolve_dns(s_ping, s_ping->s_current_target);
        if (ret == -1) {
            return -1;
        } else if (ret == 0) {
            s_ping->s_current_target->_init = true;
        } else {
            v_quit = 0;
        }
    }
    return 0;
}

static void print_target_header(FT_PING *s_ping) {
    printf("FT_PING %s (%s): %zu data bytes",
           s_ping->s_current_target->_target_name,
           s_ping->s_current_target->_target_ip,
           s_ping->s_packet_settings._payload_size);
    if (s_ping->s_settings._verbose)
        printf(", id 0x%04x = %d", getpid() & 0xFFFF, getpid() & 0xFFFF);
    printf("\n");
}

static void quit(FT_PING *s_ping, int status, const char *str) {
#ifdef DEBUG
    if (errno != 0) {
        perror(str);
    }
#else
    (void)str;
#endif
    if (s_ping != NULL)
        clears_targets(s_ping->s_targets);
    fd_close_all();
    exit(status);
}

static void init_target(FT_PING *s_ping) {
    TARGET *target = s_ping->s_targets;
    while (target != NULL) {
        target->_pending_replies = 0;
        target->_route_showed = false;
        memset(target->_routes, 0, sizeof(target->_routes));
        target->_seq = 0;
        target->_init = false;
        target = target->_next;
    }
    s_ping->s_current_target = s_ping->s_targets;
    memset(&s_ping->s_current_target->s_statistic, 0, sizeof(STATISTIC));
    s_ping->s_current_target->_route_showed = false;
}
