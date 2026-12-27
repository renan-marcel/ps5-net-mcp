/*
 * C shim for ps5-netd (FW 1.00-14.42).
 * Uses ONLY Phase-0 verified safe PS5 FreeBSD APIs:
 *  - getifaddrs() with PS5-calibrated if_data byte offsets (verified on FW 13.60)
 *  - sysctl PF_ROUTE NET_RT_DUMP (IPv4 routing table) & RTF_LLINFO (ARP neighbors)
 *  - libSceNetCtl.sprx on-demand via dlopen (connection type, RSSI, IP/GW/DNS/HTTP proxy)
 *  - Non-blocking TCP connect() + poll() RTT latency probe
 */
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

typedef struct Ps5NetIface {
    char name[16];
    char mac[24];
    char ipv4[24];
    uint32_t flags;
    uint32_t _pad;
    uint64_t mtu;
    uint64_t ibytes;
    uint64_t obytes;
    uint64_t ipackets;
    uint64_t opackets;
    uint64_t ierrors;
    uint64_t oerrors;
    uint64_t iqdrops;
    uint64_t imcasts;
    uint64_t omcasts;
} Ps5NetIface;

typedef struct Ps5NetCtlInfo {
    int32_t available;
    uint32_t device; /* 0 = wired, 1 = wireless */
    uint32_t mtu;
    uint32_t rssi_pct;
    uint32_t http_proxy_enabled;
    uint32_t http_proxy_port;
    char ip[24];
    char gateway[24];
    char primary_dns[24];
    char secondary_dns[24];
    char http_proxy_server[96];
} Ps5NetCtlInfo;

typedef struct Ps5NetRoute {
    uint16_t if_index;
    uint16_t _pad;
    uint32_t flags;
    char dst[24];
    char gateway[24];
    char netmask[24];
} Ps5NetRoute;

typedef struct Ps5NetArp {
    uint16_t if_index;
    uint16_t _pad;
    char ip[24];
    char mac[24];
} Ps5NetArp;

typedef struct Ps5TcpProbeResult {
    int32_t reachable;
    int32_t err_no;
    uint32_t rtt_us;
} Ps5TcpProbeResult;

static uint64_t read_u64_unaligned(const unsigned char *p, size_t off) {
    uint64_t v = 0;
    memcpy(&v, p + off, sizeof(v));
    return v;
}

uint64_t ps5_net_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int find_or_add_iface(Ps5NetIface *out, int count, int max_count, const char *name) {
    for (int i = 0; i < count; i++) {
        if (strcmp(out[i].name, name) == 0) return i;
    }
    if (count >= max_count) return -1;
    memset(&out[count], 0, sizeof(out[count]));
    snprintf(out[count].name, sizeof(out[count].name), "%s", name);
    snprintf(out[count].mac, sizeof(out[count].mac), "-");
    snprintf(out[count].ipv4, sizeof(out[count].ipv4), "-");
    return count;
}

int ps5_net_list_interfaces(Ps5NetIface *out, int max_count) {
    if (!out || max_count <= 0) return 0;
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || !ifap) return 0;

    int count = 0;
    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || !ifa->ifa_addr) continue;
        int idx = find_or_add_iface(out, count, max_count, ifa->ifa_name);
        if (idx < 0) continue;
        if (idx == count) count++;
        out[idx].flags = ifa->ifa_flags;

        int fam = ifa->ifa_addr->sa_family;
        if (fam == AF_INET) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            char ip[24];
            if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip))) {
                snprintf(out[idx].ipv4, sizeof(out[idx].ipv4), "%s", ip);
            }
        } else if (fam == AF_LINK) {
            const struct sockaddr_dl *sdl = (const struct sockaddr_dl *)ifa->ifa_addr;
            if (sdl->sdl_alen == 6) {
                const unsigned char *m = (const unsigned char *)LLADDR(sdl);
                snprintf(out[idx].mac, sizeof(out[idx].mac),
                         "%02x:%02x:%02x:%02x:%02x:%02x",
                         m[0], m[1], m[2], m[3], m[4], m[5]);
            }
            if (ifa->ifa_data) {
                /*
                 * PS5 FreeBSD if_data verified offsets (Phase 0 hardware probe on FW 13.60):
                 * 0x08: mtu, 0x30: ipackets, 0x38: ierrors, 0x40: opackets,
                 * 0x48: oerrors, 0x58: ibytes, 0x60: obytes,
                 * 0x68: imcasts, 0x70: omcasts, 0x78: iqdrops.
                 */
                const unsigned char *d = (const unsigned char *)ifa->ifa_data;
                out[idx].mtu      = read_u64_unaligned(d, 0x08);
                out[idx].ipackets = read_u64_unaligned(d, 0x30);
                out[idx].ierrors  = read_u64_unaligned(d, 0x38);
                out[idx].opackets = read_u64_unaligned(d, 0x40);
                out[idx].oerrors  = read_u64_unaligned(d, 0x48);
                out[idx].ibytes   = read_u64_unaligned(d, 0x58);
                out[idx].obytes   = read_u64_unaligned(d, 0x60);
                out[idx].imcasts  = read_u64_unaligned(d, 0x68);
                out[idx].omcasts  = read_u64_unaligned(d, 0x70);
                out[idx].iqdrops  = read_u64_unaligned(d, 0x78);
            }
        }
    }

    freeifaddrs(ifap);
    return count;
}

/* On-demand cached libSceNetCtl handles */
static void *g_netctl_handle = NULL;
static int g_netctl_inited = 0;

void ps5_net_get_netctl(Ps5NetCtlInfo *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    snprintf(out->ip, sizeof(out->ip), "-");
    snprintf(out->gateway, sizeof(out->gateway), "-");
    snprintf(out->primary_dns, sizeof(out->primary_dns), "-");
    snprintf(out->secondary_dns, sizeof(out->secondary_dns), "-");

    if (!g_netctl_handle) {
        g_netctl_handle = dlopen("libSceNetCtl.sprx", RTLD_LAZY);
    }
    if (!g_netctl_handle) return;

    typedef int (*fn_init)(void);
    typedef int (*fn_get_info)(int code, void *info);
    fn_init p_init = (fn_init)dlsym(g_netctl_handle, "sceNetCtlInit");
    fn_get_info p_info = (fn_get_info)dlsym(g_netctl_handle, "sceNetCtlGetInfo");
    if (!p_init || !p_info) return;

    if (!g_netctl_inited) {
        if (p_init() == 0) {
            g_netctl_inited = 1;
        }
    }

    union {
        char s[256];
        uint32_t u32;
    } buf;

    out->available = 1;

    memset(&buf, 0, sizeof(buf));
    if (p_info(1, &buf) == 0) out->device = buf.u32;

    memset(&buf, 0, sizeof(buf));
    if (p_info(3, &buf) == 0) out->mtu = buf.u32;

    memset(&buf, 0, sizeof(buf));
    if (p_info(9, &buf) == 0) out->rssi_pct = buf.u32;

    memset(&buf, 0, sizeof(buf));
    if (p_info(14, &buf) == 0 && buf.s[0] != '\0')
        snprintf(out->ip, sizeof(out->ip), "%.23s", buf.s);

    memset(&buf, 0, sizeof(buf));
    if (p_info(16, &buf) == 0 && buf.s[0] != '\0')
        snprintf(out->gateway, sizeof(out->gateway), "%.23s", buf.s);

    memset(&buf, 0, sizeof(buf));
    if (p_info(17, &buf) == 0 && buf.s[0] != '\0')
        snprintf(out->primary_dns, sizeof(out->primary_dns), "%.23s", buf.s);

    memset(&buf, 0, sizeof(buf));
    if (p_info(18, &buf) == 0 && buf.s[0] != '\0')
        snprintf(out->secondary_dns, sizeof(out->secondary_dns), "%.23s", buf.s);

    memset(&buf, 0, sizeof(buf));
    if (p_info(19, &buf) == 0) out->http_proxy_enabled = buf.u32 != 0 ? 1 : 0;

    memset(&buf, 0, sizeof(buf));
    if (p_info(20, &buf) == 0 && buf.s[0] != '\0')
        snprintf(out->http_proxy_server, sizeof(out->http_proxy_server), "%.95s", buf.s);

    memset(&buf, 0, sizeof(buf));
    if (p_info(21, &buf) == 0) out->http_proxy_port = buf.u32;
}

static size_t sa_roundup(uint8_t sa_len) {
    size_t align = sizeof(long);
    if (sa_len == 0) return align;
    return (sa_len + align - 1) & ~(align - 1);
}

static void format_sa(const struct sockaddr *sa, char *dst, size_t cap) {
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        if (inet_ntop(AF_INET, &sin->sin_addr, dst, (socklen_t)cap)) return;
    } else if (sa->sa_family == AF_LINK) {
        const struct sockaddr_dl *sdl = (const struct sockaddr_dl *)sa;
        if (sdl->sdl_alen == 6) {
            const unsigned char *m = (const unsigned char *)LLADDR(sdl);
            snprintf(dst, cap, "%02x:%02x:%02x:%02x:%02x:%02x",
                     m[0], m[1], m[2], m[3], m[4], m[5]);
            return;
        }
        snprintf(dst, cap, "link#%u", (unsigned)sdl->sdl_index);
        return;
    }
    snprintf(dst, cap, "-");
}

/* Fixed static scratch buffer (zero malloc) for PF_ROUTE dumps */
static unsigned char g_route_buf[16384];

int ps5_net_list_routes(Ps5NetRoute *out, int max_count) {
    if (!out || max_count <= 0) return 0;
    int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0};
    size_t len = sizeof(g_route_buf);
    if (sysctl(mib, 6, g_route_buf, &len, NULL, 0) != 0 || len == 0) return 0;

    int count = 0;
    size_t off = 0;
    while (off + sizeof(struct rt_msghdr) <= len && count < max_count) {
        const struct rt_msghdr *rtm = (const struct rt_msghdr *)(g_route_buf + off);
        if (rtm->rtm_msglen == 0 || off + rtm->rtm_msglen > len) break;

        Ps5NetRoute *r = &out[count];
        memset(r, 0, sizeof(*r));
        r->if_index = rtm->rtm_index;
        r->flags = (uint32_t)rtm->rtm_flags;
        snprintf(r->dst, sizeof(r->dst), "-");
        snprintf(r->gateway, sizeof(r->gateway), "-");
        snprintf(r->netmask, sizeof(r->netmask), "-");

        const unsigned char *p = g_route_buf + off + sizeof(struct rt_msghdr);
        const unsigned char *end = g_route_buf + off + rtm->rtm_msglen;
        for (int bit = 0; bit < RTAX_MAX && p < end; bit++) {
            if (!(rtm->rtm_addrs & (1 << bit))) continue;
            const struct sockaddr *sa = (const struct sockaddr *)p;
            if (bit == RTAX_DST) format_sa(sa, r->dst, sizeof(r->dst));
            else if (bit == RTAX_GATEWAY) format_sa(sa, r->gateway, sizeof(r->gateway));
            else if (bit == RTAX_NETMASK) format_sa(sa, r->netmask, sizeof(r->netmask));
            p += sa_roundup(sa->sa_len);
        }
        count++;
        off += rtm->rtm_msglen;
    }
    return count;
}

int ps5_net_list_arp(Ps5NetArp *out, int max_count) {
    if (!out || max_count <= 0) return 0;
    int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO};
    size_t len = sizeof(g_route_buf);
    if (sysctl(mib, 6, g_route_buf, &len, NULL, 0) != 0 || len == 0) return 0;

    int count = 0;
    size_t off = 0;
    while (off + sizeof(struct rt_msghdr) <= len && count < max_count) {
        const struct rt_msghdr *rtm = (const struct rt_msghdr *)(g_route_buf + off);
        if (rtm->rtm_msglen == 0 || off + rtm->rtm_msglen > len) break;

        char ip[24] = "-";
        char mac[24] = "-";
        const unsigned char *p = g_route_buf + off + sizeof(struct rt_msghdr);
        const unsigned char *end = g_route_buf + off + rtm->rtm_msglen;
        for (int bit = 0; bit < RTAX_MAX && p < end; bit++) {
            if (!(rtm->rtm_addrs & (1 << bit))) continue;
            const struct sockaddr *sa = (const struct sockaddr *)p;
            if (bit == RTAX_DST) format_sa(sa, ip, sizeof(ip));
            else if (bit == RTAX_GATEWAY) format_sa(sa, mac, sizeof(mac));
            p += sa_roundup(sa->sa_len);
        }
        if (strcmp(ip, "-") != 0) {
            out[count].if_index = rtm->rtm_index;
            out[count]._pad = 0;
            snprintf(out[count].ip, sizeof(out[count].ip), "%s", ip);
            snprintf(out[count].mac, sizeof(out[count].mac), "%s", mac);
            count++;
        }
        off += rtm->rtm_msglen;
    }
    return count;
}

void ps5_net_probe_tcp(const char *host, uint16_t port, uint32_t timeout_ms, Ps5TcpProbeResult *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!host || port == 0) {
        out->err_no = EINVAL;
        return;
    }
    if (timeout_ms < 50) timeout_ms = 50;
    if (timeout_ms > 5000) timeout_ms = 5000;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        out->err_no = EINVAL;
        return;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        out->err_no = errno;
        return;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    int rc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    if (rc == 0) {
        clock_gettime(CLOCK_MONOTONIC, &t1);
        out->reachable = 1;
    } else if (errno == EINPROGRESS) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, (int)timeout_ms);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (prc > 0) {
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                out->reachable = 1;
            } else {
                out->err_no = so_err ? so_err : ECONNREFUSED;
            }
        } else if (prc == 0) {
            out->err_no = ETIMEDOUT;
        } else {
            out->err_no = errno;
        }
    } else {
        clock_gettime(CLOCK_MONOTONIC, &t1);
        out->err_no = errno;
    }

    int64_t sec_diff = (int64_t)t1.tv_sec - (int64_t)t0.tv_sec;
    int64_t nsec_diff = (int64_t)t1.tv_nsec - (int64_t)t0.tv_nsec;
    int64_t us = sec_diff * 1000000LL + nsec_diff / 1000LL;
    out->rtt_us = us > 0 ? (uint32_t)us : 0;
    close(fd);
}
