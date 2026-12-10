#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/*
 * Pre-compiled Dynamic LPM Trie XDP Filter with Per-CPU Drop Counters.
 * Updates prefixes at runtime via BPF map without clang recompilation.
 */

struct lpm_v4_key {
    __u32 prefixlen;
    __u8 data[4];
};

struct lpm_rule {
    __u8 mode; /* 1 = drop dst match, 2 = drop src match, 3 = drop both */
    __u8 pad[3];
};

enum stat_idx {
    STAT_TOTAL_IPV4 = 0,
    STAT_DROPPED = 1,
    STAT_PASSED = 2,
    STAT_DROPPED_BYTES = 3,
    STAT_MAX = 4,
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct lpm_v4_key);
    __type(value, struct lpm_rule);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} hijack_lpm SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, STAT_MAX);
} xdp_stats SEC(".maps");

static __always_inline void bump_stat(__u32 idx, __u64 delta) {
    __u64 *cnt = bpf_map_lookup_elem(&xdp_stats, &idx);
    if (cnt)
        *cnt += delta;
}

SEC("xdp")
int xdp_lpm_drop(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    bump_stat(STAT_TOTAL_IPV4, 1);

    struct lpm_v4_key dkey = { .prefixlen = 32 };
    __builtin_memcpy(dkey.data, &ip->daddr, 4);
    struct lpm_rule *drule = bpf_map_lookup_elem(&hijack_lpm, &dkey);
    if (drule && (drule->mode == 1 || drule->mode == 3)) {
        bump_stat(STAT_DROPPED, 1);
        bump_stat(STAT_DROPPED_BYTES, (__u64)(data_end - data));
        return XDP_DROP;
    }

    struct lpm_v4_key skey = { .prefixlen = 32 };
    __builtin_memcpy(skey.data, &ip->saddr, 4);
    struct lpm_rule *srule = bpf_map_lookup_elem(&hijack_lpm, &skey);
    if (srule && (srule->mode == 2 || srule->mode == 3)) {
        bump_stat(STAT_DROPPED, 1);
        bump_stat(STAT_DROPPED_BYTES, (__u64)(data_end - data));
        return XDP_DROP;
    }

    bump_stat(STAT_PASSED, 1);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
