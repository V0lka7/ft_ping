#include "greatest.h"
#include "protocols/ft_ip.h"
#include "utils.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <unistd.h>

#define BUF_SIZE 128
#define TEST_PROTO 1 // ICMP

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

static struct in_addr addr_of(const char *s) {
    struct in_addr a;
    inet_pton(AF_INET, s, &a);
    return a;
}

/* ------------------------------------------------------------------------ */
/* create_ip_header                                                         */
/* ------------------------------------------------------------------------ */

TEST create_null_packet(void) {
    ASSERT_EQ(-1, create_ip_header(NULL, BUF_SIZE, 0, 0, 64, TEST_PROTO,
                                   addr_of("1.1.1.1"), NULL, 0));
    PASS();
}

TEST create_opts_len_not_multiple_of_4(void) {
    uint8_t buf[BUF_SIZE], opts[8] = {0};
    ASSERT_EQ(-1, create_ip_header(buf, BUF_SIZE, 0, 0, 64, TEST_PROTO,
                                   addr_of("1.1.1.1"), opts, 3));
    PASS();
}

TEST create_opts_too_long(void) {
    uint8_t buf[BUF_SIZE], opts[48] = {0};
    ASSERT_EQ(-1, create_ip_header(buf, BUF_SIZE, 0, 0, 64, TEST_PROTO,
                                   addr_of("1.1.1.1"), opts, 44));
    PASS();
}

TEST create_opts_null_with_len(void) {
    uint8_t buf[BUF_SIZE];
    ASSERT_EQ(-1, create_ip_header(buf, BUF_SIZE, 0, 0, 64, TEST_PROTO,
                                   addr_of("1.1.1.1"), NULL, 4));
    PASS();
}

TEST create_buffer_too_small(void) {
    uint8_t buf[BUF_SIZE];
    ASSERT_EQ(-1, create_ip_header(buf, IP_MIN_HDR_LEN - 1, 0, 0, 64,
                                   TEST_PROTO, addr_of("1.1.1.1"), NULL, 0));
    PASS();
}

TEST create_total_len_overflow(void) {
    uint8_t buf[BUF_SIZE];
    ASSERT_EQ(-1, create_ip_header(buf, BUF_SIZE, UINT16_MAX, 0, 64, TEST_PROTO,
                                   addr_of("1.1.1.1"), NULL, 0));
    PASS();
}

TEST create_no_options(void) {
    uint8_t buf[BUF_SIZE];
    int ret = create_ip_header(buf, BUF_SIZE, 8, 0x10, 42, TEST_PROTO,
                               addr_of("9.9.9.9"), NULL, 0);
    ASSERT_EQ(IP_MIN_HDR_LEN, ret);

    const struct iphdr *ip = (const struct iphdr *)buf;
    ASSERT_EQ(4, ip->version);
    ASSERT_EQ(5, ip->ihl);
    ASSERT_EQ(0x10, ip->tos);
    ASSERT_EQ(IP_MIN_HDR_LEN + 8, ntohs(ip->tot_len));
    ASSERT_EQ((uint16_t)getpid(), ntohs(ip->id));
    ASSERT_EQ(htons(IP_DF), ip->frag_off);
    ASSERT_EQ(42, ip->ttl);
    ASSERT_EQ(TEST_PROTO, ip->protocol);
    ASSERT_EQ(0, ip->saddr);
    ASSERT_EQ(addr_of("9.9.9.9").s_addr, ip->daddr);
    ASSERT_EQ(0, checksum(buf, IP_MIN_HDR_LEN)); // valid checksum sums to 0
    PASS();
}

TEST create_with_options(void) {
    uint8_t buf[BUF_SIZE], opts[MAX_IPOPTLEN];
    struct in_addr src_addr = addr_of("192.168.0.1");

    ip_build_rr_option(opts, sizeof(opts), src_addr);

    int ret = create_ip_header(buf, BUF_SIZE, 16, 0, 64, TEST_PROTO,
                               addr_of("9.9.9.9"), opts, MAX_IPOPTLEN);
    ASSERT_EQ(IP_MAX_HDR_LEN, ret);

    const struct iphdr *ip = (const struct iphdr *)buf;
    ASSERT_EQ(15, ip->ihl);
    ASSERT_EQ(IP_MAX_HDR_LEN + 16, ntohs(ip->tot_len));
    ASSERT_MEM_EQ(opts, buf + IP_MIN_HDR_LEN, MAX_IPOPTLEN);
    ASSERT_EQ(0, checksum(buf, IP_MAX_HDR_LEN)); // checksum covers options
    PASS();
}

SUITE(ip_suite) {
    RUN_TEST(create_null_packet);
    RUN_TEST(create_opts_len_not_multiple_of_4);
    RUN_TEST(create_opts_too_long);
    RUN_TEST(create_opts_null_with_len);
    RUN_TEST(create_buffer_too_small);
    RUN_TEST(create_total_len_overflow);
    RUN_TEST(create_no_options);
    RUN_TEST(create_with_options);
}
