#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/*
 * XDP Control-Plane BGP (TCP/179) Parser & Rogue-Peer Guard + Optional Data-Plane LPM.
 *
 * Inspects TCP port 179 payloads for the 19-byte BGP common header:
 *   - 16-byte Marker (all 0xFF)
 *   - 2-byte Length
 *   - 1-byte Type (1=OPEN, 2=UPDATE, 3=NOTIFICATION, 4=KEEPALIVE, 5=ROUTE_REFRESH)
 *
 * Allows selective dropping of rogue peer BGP UPDATE packets (action=1) or all
 * BGP control-plane packets from a quarantined peer (action=2), while keeping
 * per-CPU kernel telemetry counters for every BGP message type.
 */

#define BGP_PORT 179
#define BGP_HDR_LEN 19

struct lpm_v4_key {
    __u32 prefixlen;
    __u8 data[4];
};

struct lpm_rule {
    __u8 mode;
    __u8 pad[3];
};

struct peer_rule {
    __u8 action; /* 1 = drop BGP UPDATE only, 2 = drop all TCP/179 from peer */
    __u8 pad[3];
};

enum bgp_stat_idx {
    BGP_STAT_TOTAL_TCP179 = 0,
    BGP_STAT_OPEN = 1,
    BGP_STAT_UPDATE = 2,
    BGP_STAT_NOTIFICATION = 3,
    BGP_STAT_KEEPALIVE = 4,
    BGP_STAT_ROUTE_REFRESH = 5,
    BGP_STAT_MALFORMED_OR_FRAG = 6,
    BGP_STAT_DROPPED_CTRL = 7,
    BGP_STAT_DROPPED_DATA = 8,
    BGP_STAT_MAX = 9,
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32); /* IPv4 saddr in network byte order */
    __type(value, struct peer_rule);
    __uint(max_entries, 256);
} rogue_bgp_peers SEC(".maps");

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
    __uint(max_entries, BGP_STAT_MAX);
} bgp_msg_stats SEC(".maps");

static __always_inline void bump_bgp_stat(__u32 idx) {
    __u64 *cnt = bpf_map_lookup_elem(&bgp_msg_stats, &idx);
    if (cnt)
        *cnt += 1;
}

static __always_inline int is_bgp_marker(const __u8 *m) {
    #pragma unroll
    for (int i = 0; i < 16; i++) {
        if (m[i] != 0xFF)
            return 0;
    }
    return 1;
}

SEC("xdp")
int xdp_bgp_ctrl_guard(struct xdp_md *ctx) {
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

    if (ip->ihl < 5)
        return XDP_PASS;

    __u32 ip_hdr_len = (__u32)ip->ihl * 4;
    if ((void *)ip + ip_hdr_len > data_end)
        return XDP_PASS;

    /* Optional data-plane LPM check first */
    struct lpm_v4_key dkey = { .prefixlen = 32 };
    __builtin_memcpy(dkey.data, &ip->daddr, 4);
    struct lpm_rule *drule = bpf_map_lookup_elem(&hijack_lpm, &dkey);
    if (drule && (drule->mode == 1 || drule->mode == 3)) {
        bump_bgp_stat(BGP_STAT_DROPPED_DATA);
        return XDP_DROP;
    }

    if (ip->protocol != IPPROTO_TCP)
        return XDP_PASS;

    struct tcphdr *tcp = (void *)ip + ip_hdr_len;
    if ((void *)(tcp + 1) > data_end)
        return XDP_PASS;

    if (tcp->source != bpf_htons(BGP_PORT) && tcp->dest != bpf_htons(BGP_PORT))
        return XDP_PASS;

    bump_bgp_stat(BGP_STAT_TOTAL_TCP179);

    __u32 src_ip = ip->saddr;
    struct peer_rule *prule = bpf_map_lookup_elem(&rogue_bgp_peers, &src_ip);
    if (prule && prule->action == 2) {
        bump_bgp_stat(BGP_STAT_DROPPED_CTRL);
        return XDP_DROP;
    }

    if (tcp->doff < 5)
        return XDP_PASS;

    __u32 tcp_hdr_len = (__u32)tcp->doff * 4;
    __u8 *payload = (__u8 *)tcp + tcp_hdr_len;

    /* Pure TCP ACK/SYN with no BGP payload */
    if ((void *)payload == data_end)
        return XDP_PASS;

    if ((void *)(payload + BGP_HDR_LEN) > data_end) {
        bump_bgp_stat(BGP_STAT_MALFORMED_OR_FRAG);
        return XDP_PASS;
    }

    if (!is_bgp_marker(payload)) {
        bump_bgp_stat(BGP_STAT_MALFORMED_OR_FRAG);
        return XDP_PASS;
    }

    __u8 bgp_type = payload[18];
    if (bgp_type >= 1 && bgp_type <= 5) {
        bump_bgp_stat((__u32)bgp_type);
    } else {
        bump_bgp_stat(BGP_STAT_MALFORMED_OR_FRAG);
    }

    if (prule && prule->action == 1 && bgp_type == 2) {
        /* Drop unauthorized BGP UPDATE while permitting KEEPALIVE/OPEN inspection */
        bump_bgp_stat(BGP_STAT_DROPPED_CTRL);
        return XDP_DROP;
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
