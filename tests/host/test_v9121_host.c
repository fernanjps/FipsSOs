/* Test the actual shell parser and its ioctl boundary without a live NIC. */
#include <assert.h>
#include <stddef.h>
#include "c_std_userland/sh/sh_fw.c"

static struct FwCtlReq last;
static unsigned calls;

int sh_ctl_ioctl(unsigned long req, void *arg) {
    assert(req == FIPSOS_IOCTL_FIREWALL_CTL);
    last = *(const struct FwCtlReq *)arg;
    ++calls;
    if (last.op == FW_OP_STATUS) {
        assert(last.data_len == sizeof(struct FwStatusResp));
        struct FwStatusResp *out = (void *)(uintptr_t)last.data_ptr;
        out->reserved = UINT64_MAX;
        out->rule_count = FW_MAX_RULES;
        out->rules[FW_MAX_RULES - 1].hits = UINT64_MAX;
    }
    return 0;
}

static void check_parsers(void) {
    uint8_t ip[4], prefix;
    uint16_t port;
    assert(parse_ipv4_cidr("any", ip, &prefix) && prefix == 0);
    assert(parse_ipv4_cidr("255.255.255.255/32", ip, &prefix));
    assert(prefix == 32 && memcmp(ip, "\xff\xff\xff\xff", 4) == 0);
    const char *bad[] = {NULL, "", "1.2", "1.2.3.4/", "1.2.3.4/33", "256.0.0.1",
                         "0.0.0.0/000", "1.2.3.4/8x", "1..2.3", "1.2.3.4.5"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        assert(!parse_ipv4_cidr(bad[i], ip, &prefix));
    assert(parse_port("any", &port) && !port);
    assert(parse_port("65535", &port) && port == 65535);
    assert(!parse_port("65536", &port) && !parse_port("-1", &port));
    assert(!parse_port("+5", &port) && !parse_port(" 5", &port));
    assert(!parse_port("18446744073709551616", &port));
    for (unsigned i = 0; i <= 33; ++i) {
        char cidr[24];
        snprintf(cidr, sizeof cidr, "10.0.2.15/%u", i);
        assert(parse_ipv4_cidr(cidr, ip, &prefix) == (i <= 32));
        if (i <= 32) assert(prefix == i);
    }
}

int main(void) {
    _Static_assert(offsetof(struct FwStatusResp, reserved) == 24, "conntrack ABI");
    _Static_assert(offsetof(struct FwCtlReq, data_ptr) == 24, "request ABI");
    check_parsers();
    char *policy[] = {"fw", "policy", "deny"};
    cmd_fw(3, policy);
    assert(calls == 1 && last.op == FW_OP_SET_POLICY && last.action == FW_ACT_DENY);
    policy[2] = "allow";
    cmd_fw(3, policy);
    assert(calls == 2 && last.action == FW_ACT_ALLOW);
    policy[2] = "invalid";
    cmd_fw(3, policy);
    assert(calls == 2);
    char *rule[] = {"fw", "add", "deny", "tcp", "192.168.1.1/24", "65535"};
    cmd_fw(6, rule);
    assert(calls == 3 && last.op == FW_OP_ADD && last.action == FW_ACT_DENY);
    assert(last.proto == FW_PROTO_TCP && last.src_prefix_len == 24 && last.dst_port == 65535);
    fw_status();
    assert(calls == 4 && last.op == FW_OP_STATUS);
    puts("[PASS] v9.12.1 firewall policy, CIDR, port bounds and 32-rule ABI");
    return 0;
}
