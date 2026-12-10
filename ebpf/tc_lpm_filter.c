#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/*
 * TC (cls_bpf) LPM Trie Prefix Filter with Per-CPU Drop Counters.
 * Enables direct comparison of TC ingress/egress vs XDP vs iptables.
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
} tc_stats SEC(".maps");

static __always_inline void bump_stat(__u32 idx, __u64 delta) {
    __u64 *cnt = bpf_map_lookup_elem(&tc_stats, &idx);
    if (cnt)
        *cnt += delta;
}

SEC("tc")
int tc_lpm_drop(struct __sk_buff *skb) {
    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;

    bump_stat(STAT_TOTAL_IPV4, 1);

    struct lpm_v4_key dkey = { .prefixlen = 32 };
    __builtin_memcpy(dkey.data, &ip->daddr, 4);
    struct lpm_rule *drule = bpf_map_lookup_elem(&hijack_lpm, &dkey);
    if (drule && (drule->mode == 1 || drule->mode == 3)) {
        bump_stat(STAT_DROPPED, 1);
        bump_stat(STAT_DROPPED_BYTES, (__u64)skb->len);
        return TC_ACT_SHOT;
    }

    struct lpm_v4_key skey = { .prefixlen = 32 };
    __builtin_memcpy(skey.data, &ip->saddr, 4);
    struct lpm_rule *srule = bpf_map_lookup_elem(&hijack_lpm, &skey);
    if (srule && (srule->mode == 2 || srule->mode == 3)) {
        bump_stat(STAT_DROPPED, 1);
        bump_stat(STAT_DROPPED_BYTES, (__u64)skb->len);
        return TC_ACT_SHOT;
    }

    bump_stat(STAT_PASSED, 1);
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
