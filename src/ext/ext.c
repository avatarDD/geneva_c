#include "ext.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#  include <net/if.h>
#endif

#include "auto.h"
#include "autolist.h"
#include "blob.h"
#include "engine_int.h"
#include "ipcache.h"
#include "l7.h"
#include "lists.h"
#include "ext_opt.h"
#include "json.h"
#include "log.h"
#include "plat.h"
#include "policy.h"
#include "detect.h"
#include "profile.h"
#include "rawsend.h"
#include "sec_win.h"
#include "seqtrack.h"
#include "tuner.h"
#include "treat.h"
#include "winnet.h"
#include "wlan.h"
#include "xact.h"
#include "xl7.h"
#include "xtrig.h"

/* Additive, like every feature of version --json (docs/PROTOCOL.md). */
const char *const ext_features[] = {
    "ext", /* X0: the --ext switch */
#if GENEVA_EXT_CRYPTO
    "ext_crypto", /* X2: AES-GCM, HKDF; QUIC Initial decryption */
#endif
    "ext_ctrack", /* X3: conntrack, FLOW: and META: triggers */
    "ext_l7",     /* X4: L7 recognition, reassembly, L7: triggers */
    "ext_xact",   /* X5: x-actions (xfake, xsplit, ...), blobs */
    "ext_profile", /* X6: profiles, --filter-*, --ext-profile */
    "ext_profile_runtime", /* X6d: ctl set_strategy profile=, ctl reload of --ext-profile */
    "ext_lists",   /* X6b: --hostlist*, --ipset*, gzip, reload_lists */
    "ext_autolist", /* X6c: --hostlist-auto*, --ext-ipcache-* */
    "ext_service",  /* X7a: @FILE, --dry-run, --daemon, --pidfile, --user/--uid, seccomp, syslog, ctl ext_flows/ext_keys */
    "ext_fw",       /* X7b: --ext-first, --ext-wan/--ext-lan, --ext-notrack, --ext-ttl-icmp, --ext-flowoffload, --fw-hook-*, --wf-* */
    "ext_selftest", /* X7c: geneva selftest --ext --fuzz N, fuzz targets for libFuzzer/AFL++ */
    "ext_tools",    /* X12a: geneva resolve --ext (mdig), geneva ip2net --ext */
    "ext_blockcheck", /* X12b: geneva blockcheck --ext (blockcheck2 and its grid) */
    "ext_seqtrack",   /* X8: xoob, xtlsrec, xdrip (the flow's seq shifted) */
    "ext_tuner",      /* X11a/b: --ext-arm, --ext-tune rr|ts, --ext-state, ext_proposals/ext_approve/ext_reject */
    "ext_obfs",       /* X13a: xwgobfs, xippxor, xudp2icmp, xsynhide */
    "ext_xgen",       /* evolve --ext makes x-actions and mutates their parameters */
#if defined(PLAT_LINUX) || defined(_WIN32)
    /* --ext-auto: NFLOG and ctnetlink, or a WinDivert sniffer; not on the BSDs */
    "ext_auto",  /* X9: --ext-auto observe (NFLOG, detector), ext_flow/ext_impaired/ext_class, ext_status */
    "ext_treat", /* X11c: --ext-auto propose|apply, --ext-treat-arms, ext_treat */
    "ext_workers",    /* X10a: --ext-workers N (Linux: NFQUEUE per worker, Windows: sharded) */
#endif
#ifdef PLAT_LINUX
    "ext_surgical",   /* X10b: --ext-healthy-mark */
    "ext_ga",         /* X11d: --ext-ga */
    "ext_ssid",       /* X13c: --filter-ssid of a profile (nl80211) */
#endif
#ifdef _WIN32
    "ext_nlm",     /* X13c: --ssid-filter, --nlm-filter, --nlm-list */
    "ext_sandbox", /* X13d: the sandbox of run --ext, --ext-sandbox */
#endif
    0,
};

/* a held packet keeps the backend's whole context */
_Static_assert(XL7_PCTX >= PCTX_MAX, "XL7_PCTX < PCTX_MAX");

static int g_active;
static ct_config g_ct;
static int g_ct_disable;
static xl7_config g_l7;
static xprofiles g_prof;
static int g_server_side; /* run --server-side: outbound packets come from the server's port */
/* --ext-workers: the workers' hooks share the profiles, their lists and the
 * autolist. A hook reads them with the lock shared; it takes it alone when
 * a profile has an autolist (its counters and lists change on the packet
 * path); the main loop's re-reading of the lists takes it alone. */
static plat_rwlock_t g_xlock;
static int g_threaded, g_ahl_any;
static int g_healthy; /* the surgical path: the engine marks connections it is done with */
/* ctl reload of the profiles: the command line as it was (the profiles'
 * ports and lists come from it) and the profile files it named */
static args_t g_args;
static int g_args_saved;
static char *g_prof_files[XPROF_MAX + 1];
static size_t g_nprof_files;

static int args_keep(const args_t *a);
static void args_drop(void);
static void prof_files_keep(const args_t *a);

/* --ext-payload-disable, --ext-reasm-disable: a payload list, "all" for
 * every type */
static int disable_list(const args_t *a, const char *opt, const char *cmd, uint64_t *set)
{
    const char *s = arg_str(a, opt, NULL);
    sbuf err;
    int neg = 0, r;
    *set = 0;
    if (!s)
        return 0;
    sb_init(&err);
    r = l7_payload_list(s, set, &neg, &err);
    if (!r && neg)
        r = -1, sb_printf(&err, "\"~\" makes no sense here");
    if (r < 0)
        fprintf(stderr, "geneva %s: bad --%s: %s\n", cmd, opt, err.data);
    else if (!*set)
        *set = ~0ULL;
    sb_free(&err);
    return r;
}

int ext_activate(const args_t *a, const char *cmd)
{
    const char *s;
    int64_t v;
    ct_config_default(&g_ct);
    g_ct_disable = 0;
    if ((s = arg_str(a, "ext-ctrack-timeouts", NULL)) && ct_timeouts_parse(s, &g_ct) < 0) {
        fprintf(stderr, "geneva %s: bad --ext-ctrack-timeouts %s (S:E:F[:U] in seconds)\n", cmd, s);
        return -1;
    }
    if (arg_has(a, "ext-ctrack-max")) {
        if (arg_int(a, "ext-ctrack-max", CT_DEFAULT_MAX, 16, 1 << 22, &v) < 0)
            return -1;
        g_ct.max = (size_t)v;
    }
    g_ct_disable = arg_has(a, "ext-ctrack-disable");
    if (arg_has(a, "ext-reasm-max")) {
        if (arg_int(a, "ext-reasm-max", XL7_REASM_MAX, 1024, 65536, &v) < 0)
            return -1;
        g_l7.reasm_max = (size_t)v;
    }
    if (disable_list(a, "ext-payload-disable", cmd, &g_l7.payload_disable) < 0 ||
        disable_list(a, "ext-reasm-disable", cmd, &g_l7.reasm_disable) < 0)
        return -1;
    blob_reset();
    {
        int idx = 0;
        const char *b;
        while ((b = arg_next(a, "ext-blob", &idx))) {
            sbuf err;
            sb_init(&err);
            if (blob_opt(b, &err) < 0) {
                fprintf(stderr, "geneva %s: bad --ext-blob: %s\n", cmd, err.data);
                sb_free(&err);
                blob_free_all();
                return -1;
            }
            sb_free(&err);
        }
    }
#ifdef __linux__
    rawsend_set_flags(RAWSEND_EXT | (arg_has(a, "ext-bind-fix4") ? RAWSEND_BIND4 : 0) |
                      (arg_has(a, "ext-bind-fix6") ? RAWSEND_BIND6 : 0));
#endif
    xipc_reset();
    xah_debug_log(NULL);
    {
        int64_t life;
        int host = 0;
        if (arg_int(a, "ext-ipcache-lifetime", XIPC_LIFETIME, 0, 1 << 30, &life) < 0)
            return -1;
        if ((s = arg_str(a, "ext-ipcache-hostname", NULL))) {
            if (*s && strcmp(s, "0") && strcmp(s, "1")) {
                fprintf(stderr, "geneva %s: bad --ext-ipcache-hostname %s (0 or 1)\n", cmd, s);
                return -1;
            }
            host = strcmp(s, "0") != 0;
        }
        xipc_config((unsigned)life, host);
    }
    if ((s = arg_str(a, "hostlist-auto-debug", NULL)) && xah_debug_log(s) < 0) {
        fprintf(stderr, "geneva %s: cannot write --hostlist-auto-debug %s\n", cmd, s);
        return -1;
    }
    strategy_set_xtrig(&xtrig_ops);
    strategy_set_xact(&xact_ops);
    {
        args_t s0 = ext_cmd_args(a);
        sbuf err;
        sb_init(&err);
        xprof_free(&g_prof);
        if (xprof_build(a, arg_has(&s0, "strategy") || arg_has(&s0, "strategy-file"), &g_prof, &err) < 0) {
            fprintf(stderr, "geneva %s: %s\n", cmd, err.data);
            sb_free(&err);
            ext_deactivate();
            return -1;
        }
        sb_free(&err);
        /* ctl reload of the profiles reads them again from this */
        args_keep(a);
        prof_files_keep(a);
    }
    if (g_ct_disable)
        for (size_t i = 0; i < g_prof.n; i++)
            if (g_prof.v[i]->ahl) {
                /* without conntrack there are no flows, and --hostlist-auto
                 * counts its failures on flows: it would be silently dead
                 * (zapret2 v1.0.8 refuses to start the same way) */
                fprintf(stderr, "geneva %s: profile %llu: --hostlist-auto needs conntrack, take off --ext-ctrack-disable\n",
                        cmd, (unsigned long long)(i + 1));
                ext_deactivate();
                return -1;
            }
    {
        sbuf err;
        sb_init(&err);
        if (xwinnet_start(a, &err) < 0) {
            fprintf(stderr, "geneva %s: %s\n", cmd, err.data);
            sb_free(&err);
            ext_deactivate();
            return -1;
        }
        sb_free(&err);
    }
    if (xprof_wants_ssid(&g_prof) && !arg_has(a, "dry-run")) { /* the Wi-Fi table */
        sbuf err;
        sb_init(&err);
        if (xwlan_init(&err) < 0) {
            fprintf(stderr, "geneva %s: %s\n", cmd, err.data);
            sb_free(&err);
            ext_deactivate();
            return -1;
        }
        sb_free(&err);
    }
    {
        int tune = 0;
        const char *st = arg_str(a, "ext-state", NULL);
        sbuf err;
        for (size_t i = 0; i < g_prof.n; i++)
            tune |= g_prof.v[i]->tune != NULL;
        if (st && !tune) {
            fprintf(stderr, "geneva %s: --ext-state is for the tuner (--ext-arm)\n", cmd);
            ext_deactivate();
            return -1;
        }
        sb_init(&err);
        if (tune && xtune_start(st, &err) < 0) {
            fprintf(stderr, "geneva %s: %s\n", cmd, err.data);
            sb_free(&err);
            ext_deactivate();
            return -1;
        }
        sb_free(&err);
    }
    g_active = 1;
    return 0;
}

size_t ext_profiles(void) { return g_prof.n; }

int ext_profile_capture(fw_config *c, int ports, sbuf *err)
{
    xcapture x;
    if (xprof_capture(&g_prof, ports, &x, err) < 0)
        return -1;
    if (ports) {
        c->ports = x.ports;
        c->tcp = x.tcp;
        c->udp = x.udp;
    }
    c->icmp = x.icmp;
    memcpy(c->ipp, x.ipp, sizeof(x.ipp));
    c->nipp = x.nipp;
    return 0;
}

void ext_profile_list(sbuf *out)
{
    for (size_t i = 0; i < g_prof.n; i++) {
        const xprofile *p = g_prof.v[i];
        sb_puts(out, i ? "; " : "");
        xprof_label(p, out);
        if (p->tune)
            sb_printf(out, ": %zu arms", xtune_arms(p->tune));
        else
            sb_puts(out, p->cmd ? ": the command's strategy" : p->st ? ": its strategy" : ": no strategy");
    }
}

void ext_deactivate(void)
{
    strategy_set_xtrig(NULL);
    strategy_set_xact(NULL);
#ifdef __linux__
    rawsend_set_flags(0);
#endif
    blob_free_all();
    xprof_free(&g_prof);
    args_drop();
    xwlan_free();
    xwinnet_stop();
    xsbx_reset();
    xipc_reset();
    xah_debug_log(NULL);
    xauto_reset();
    xtune_stop();
    g_active = 0;
}

/* ---- profiles ---------------------------------------------------------------- */

/* p may be NULL for a packet of flow f (a replay). host: the host name as
 * the L7 found it (NULL: not known); hbuf holds it without its port. */
static void match_of(xmatch *m, const gpkt *p, const ct_flow *f, strat_dir dir, int l7, const char *host,
                     uint32_t mark, const char *ssid, char *hbuf, size_t hcap)
{
    int out_server = (dir == DIR_OUT) != g_server_side; /* the packet goes to the server */
    memset(m, 0, sizeof(*m));
    m->mark = mark;
    m->ssid = ssid;
    m->l7 = l7 ? l7 : L7_UNKNOWN;
    if (host && *host) {
        m->host_ip = xhost_norm(host, hbuf, hcap);
        m->host = hbuf;
    }
    if (!p) {
        m->ver = f->ver;
        m->proto = f->proto;
        m->port = f->sport;
        m->ip = f->srv;
        return;
    }
    m->ver = p->ipver;
    m->proto = p->l4proto;
    m->ip = f ? f->srv : out_server ? p->dst : p->src;
    if (p->l4 == LAYER_TCP || p->l4 == LAYER_UDP) {
        /* the server's port (zapret2's sdport) */
        m->port = f ? f->sport : out_server ? p->dport : p->sport;
    } else if ((p->l4proto == 1 || p->l4proto == 58) && p->payload_len >= 2) {
        m->icmp_type = p->payload[0];
        m->icmp_code = p->payload[1];
    }
}

static void log_prof(const char *what, int i, const ct_flow *f)
{
    sbuf l;
    if (!log_enabled(LOG_DEBUG))
        return;
    sb_init(&l);
    if (i < 0)
        sb_puts(&l, "none");
    else
        xprof_label(g_prof.v[i], &l);
    LOGD("profile", "%s flow %u->%u: profile %s", what, f->cport, f->sport, l.data);
    sb_free(&l);
}

/* zapret2's ctrack->hostname: the host name the L7 found (it goes into
 * the ipcache for the server's address) or, for the client's packet, the
 * one the ipcache has for the server — whenever the flow has none yet,
 * not only before its first search: a name the cache answers later makes
 * pick() look the profile up again. A name that changes mid-flow (a
 * CONNECT proxy, HTTP coalescing) starts over: the checks of the old
 * name are not the new one's (zapret2 v1.0.8 forces rediscovery for the
 * same reason). */
static void flow_host(ct_flow *f, int reverse, const char *host, uint64_t now)
{
    char hb[XL7_HOST_MAX];
    int ip = 0;
    if (host && !f->chost_disc) {
        f->chost_ip = (uint8_t)xhost_norm(host, hb, sizeof(hb));
        free(f->chost);
        f->chost = xstrdup(hb);
        f->chost_disc = 1;
        f->xcheck = 0;
        f->ah_check = 0;
        f->xprof_host = 0;
        xipc_put_host(f->ver, f->srv, hb, f->chost_ip, now);
    } else if (host && f->chost) {
        int nip = xhost_norm(host, hb, sizeof(hb));
        if (nip != f->chost_ip || strcmp(hb, f->chost)) {
            free(f->chost);
            f->chost = xstrdup(hb);
            f->chost_ip = (uint8_t)nip;
            f->xcheck = 0;
            f->ah_check = 0;
            f->xprof_host = 0; /* pick() looks the profile up again */
            xipc_put_host(f->ver, f->srv, hb, f->chost_ip, now);
            LOGD("ipcache", "flow %u->%u: the host name changed, now %s", f->cport, f->sport, hb);
        }
    } else if (!host && !f->chost && !reverse &&
               xipc_get_host(f->ver, f->srv, hb, sizeof(hb), &ip)) {
        f->chost = xstrdup(hb);
        f->chost_ip = (uint8_t)ip;
        LOGD("ipcache", "flow %u->%u: the cached host name %s", f->cport, f->sport, hb);
    }
}

/* The hostlist check of dp_rediscovery once the flow's host name is known
 * (found by the L7 or taken from the ipcache: zapret2 v1.0.8 checks the
 * cached names the same way): a host that does not pass the lists of the
 * flow's profile gets no strategy (the profile stays the flow's: an
 * autolist profile wins without the check, then watches the host) */
static void flow_check(ct_flow *f)
{
    xprofile *P = g_prof.v[f->xprof];
    int excluded = 0;
    if (!f->chost || f->xcheck || xprof_hostlists_empty(P))
        return;
    if (xprof_hosts(P, f->chost, f->chost_ip, &excluded)) {
        f->xcheck = 1;
        if (f->proto == 6 && f->ah_check)
            f->ah_retrans = XAH_RETRANS_STOP;
        return;
    }
    f->xcheck = 2;
    f->ah_check = P->ahl && !excluded;
    if (f->proto == 6 && !f->ah_check)
        f->ah_retrans = XAH_RETRANS_STOP;
    LOGD("profile", "flow %u->%u: %s does not pass the lists of profile %d%s", f->cport, f->sport, f->chost, P->n,
         f->ah_check ? ", the autolist watches it" : "");
}

/* The profile of p (dp_find with dp_rediscovery): its index, -1 for none.
 * A flow keeps its profile and looks again once its L7 protocol is known
 * and once its host name is; an ICMP error goes with its flow's profile
 * when it has one. p is NULL for a replayed packet of flow f; reverse: p
 * comes from the server. The strategy is not run (-1) for a host that
 * fails the lists of its flow's profile (f->xprof stays). */
static int pick(const gpkt *p, ct_flow *f, strat_dir dir, int reverse, int l7, const char *host, uint32_t mark,
                const char *ssid, uint64_t now)
{
    xmatch m;
    char hb[XL7_HOST_MAX];
    int i, new_l7, new_host;
    l7 = l7 ? l7 : L7_UNKNOWN;
    if (host && !*host)
        host = NULL;
    if (!p && !f)
        return -1;
    if (f && p && p->l4 != LAYER_TCP && p->l4 != LAYER_UDP) {
        if (f->xprof_done && f->xprof >= 0) {
            /* an ICMP error (or another L4) of the flow goes with the
             * flow's profile and its host name's verdict: a checked name
             * that failed gets no desync either, an unchecked one is
             * checked now (zapret2 v1.0.8 negcheck of the ICMP errors) */
            flow_check(f);
            return f->xcheck == 2 ? -1 : f->xprof;
        }
        f = NULL;
    }
    if (!f) {
        char cb[XL7_HOST_MAX];
        int ip;
        /* other IP protocols: the cached name of either address */
        if (!host && p->l4 != LAYER_TCP && p->l4 != LAYER_UDP &&
            (xipc_get_host(p->ipver, p->dst, cb, sizeof(cb), &ip) ||
             xipc_get_host(p->ipver, p->src, cb, sizeof(cb), &ip)))
            host = cb;
        match_of(&m, p, NULL, dir, l7, host, mark, ssid, hb, sizeof(hb));
        i = xprof_find(&g_prof, &m, 0);
        /* dp_rediscovery: a host that fails the lists of the profile it
         * matched gets no strategy, the L7's name or the cache's */
        if (i >= 0 && host && !xprof_hostlists_empty(g_prof.v[i]) &&
            !xprof_hosts(g_prof.v[i], m.host, m.host_ip, NULL))
            return -1;
        return i;
    }
    flow_host(f, reverse, host, now);
    new_l7 = f->xprof_l7 == L7_UNKNOWN && l7 != L7_UNKNOWN;
    /* a name is a name, found by the L7 or taken from the cache: the
     * search that did not use one runs again when the flow gets one */
    new_host = f->chost && !f->xprof_host;
    if (!f->xprof_done || new_l7 || new_host) {
        match_of(&m, p, f, dir, l7, f->chost, mark, ssid, hb, sizeof(hb));
        i = xprof_find(&g_prof, &m, 0);
        if (!f->xprof_done)
            log_prof("new", i, f);
        else if (i != f->xprof)
            log_prof(new_host ? "host known, changed" : "L7 known, changed", i, f);
        if (i != f->xprof)
            f->ah_check = 0; /* dp_changed: the watch state is the old profile's */
        f->xprof = (int16_t)i;
        f->xprof_l7 = (uint8_t)l7;
        f->xprof_host = f->chost != NULL;
        f->xcheck = 0;
        if (f->xprof_done < 255)
            f->xprof_done++;
    }
    if (f->xprof < 0)
        return -1;
    flow_check(f);
    return f->xcheck == 2 ? -1 : f->xprof;
}

/* zapret2's ipcache_update_ttl and ipcache_get_ttl: the TTL of the server's
 * first reply per server and interface, for autottl on the next flow */
static void flow_ttl(ct_flow *f, int reverse, const char *ifin, const char *ifout, uint64_t now)
{
    if (!f || g_server_side || (f->proto != 6 && f->proto != 17))
        return;
    if (reverse) {
        if (f->incoming_ttl) {
            /* once a second per flow: the cache counts in seconds, and
             * the workers share it (a lock) */
            if (f->ttl_put != (uint32_t)(now / 1000)) {
                f->ttl_put = (uint32_t)(now / 1000);
                xipc_put_ttl(f->ver, f->srv, ifin, f->incoming_ttl, now);
            }
        }
        else
            f->incoming_ttl = xipc_get_ttl(f->ver, f->srv, ifin);
    } else if (!f->incoming_ttl) {
        f->incoming_ttl = xipc_get_ttl(f->ver, f->srv, ifout);
    }
}

/* The autolist's detection for p of flow f (autolist.h): TCP before the
 * second search (tcp = 1), UDP after it */
static void flow_autolist(int tcp, const gpkt *p, ct_flow *f, int reverse, int l7p, uint64_t now,
                          void (*send)(void *, const uint8_t *, size_t), void *ud)
{
    xprofile *P;
    xah_pkt k;
    if (!f || g_server_side || f->xprof < 0 || p->l4 != (tcp ? LAYER_TCP : LAYER_UDP))
        return;
    P = g_prof.v[f->xprof];
    if (!P->ahl)
        return;
    memset(&k, 0, sizeof(k));
    k.p = p;
    k.f = f;
    k.reverse = reverse;
    k.l7p = l7p;
    k.payload = p->payload;
    k.len = p->payload_len;
    k.now_ms = now;
    k.send = send;
    k.ud = ud;
    xah_purge(P, now);
    if (tcp)
        xah_tcp(P, &k);
    else
        xah_udp(P, &k);
}

/* The tuner's step (circular) on a packet of flow f in profile i */
static void flow_tune(int i, const gpkt *p, ct_flow *f, int reverse, int l7p, uint64_t now,
                      void (*send)(void *, const uint8_t *, size_t), void *ud)
{
    xtune_pkt k;
    if (i < 0 || !f || !g_prof.v[i]->tune || g_server_side || (p->l4 != LAYER_TCP && p->l4 != LAYER_UDP))
        return;
    memset(&k, 0, sizeof(k));
    k.p = p;
    k.f = f;
    k.reverse = reverse;
    k.http_reply = l7p == L7P_HTTP_REPLY;
    k.now_ms = now;
    k.send = send;
    k.ud = ud;
    xtune_packet(g_prof.v[i]->tune, &k);
}

/* The arm of profile p's tuner that flow f gets (0-based; arm 1 without a
 * flow), -1: none (a key is required and the flow has none) */
static int prof_arm(const xprofile *p, const ct_flow *f) { return f ? xtune_current(p->tune, f) : 0; }

/* The strategy of profile i for flow f (NULL: a packet without one):
 * profile 0 of the command line runs the command's (cmd), a profile with a
 * tuner the arm of the flow's key, the others their own; NULL: none (the
 * packet passes) */
static strategy *prof_st(int i, strategy *cmd, const ct_flow *f)
{
    const xprofile *p = i >= 0 ? g_prof.v[i] : NULL;
    if (p && p->tune) {
        int a = prof_arm(p, f);
        return a < 0 ? NULL : xtune_arm(p->tune, (size_t)a);
    }
    return !p ? NULL : p->cmd ? cmd : p->st;
}

/* ---- the engine hooks ------------------------------------------------------ */

typedef struct {
    uint32_t idx;
    char name[32];
} ifname_slot;

typedef struct {
    ctrack *ct;
    xl7 *l7;
    xpkt_ctx ctx;
    xl7_view view;
    ifname_slot ifn[8]; /* the last interfaces seen */
    unsigned ifn_next;
    int closed; /* the capture is closed: held packets cannot get a verdict */
    strategy **pst; /* --ext-workers: the worker's copies of the profiles' strategies */
    strategy ***arms; /* ... and of their arms */
    strategy **tarms; /* ... and of the treatment's (--ext-auto apply) */
    struct {
        uint32_t id;
        strategy *st;
    } gac[4]; /* the keys' arms from --ext-ga, parsed by this worker */
    unsigned gac_next;
} xworker;

/* prof_st with the worker's copies */
static strategy *wprof_st(const xworker *x, int i, strategy *cmd, const ct_flow *f){
    const xprofile *p = i >= 0 ? g_prof.v[i] : NULL;
    strategy *st;
    if (p && p->tune && x->arms) {
        int a = prof_arm(p, f);
        return a < 0 ? NULL : x->arms[i][a];
    }
    st = prof_st(i, cmd, f);
    return x->pst && st && st != cmd ? x->pst[i] : st;
}

/* --ext-auto propose|apply: the treatment's arm for flow f of an impaired
 * key (the profile's strategy when the key is not in treatment or the
 * profile has its own tuner); 1 when st changed */
static int flow_treat(xworker *x, int i, ct_flow *f, strategy **st, uint64_t now)
{
    int a;
    uint32_t ga;
    if (!xtreat_mode() || !f || g_server_side || (i >= 0 && g_prof.v[i]->tune))
        return 0;
    a = xtreat_flow(f, x->view.host, now, &ga);
    if (a < 0)
        return 0;
    if (a == XTR_GA_ARM) {
        /* the key's arm from the genetic search: this worker's copy */
        char text[1024];
        sbuf e;
        unsigned k;
        for (k = 0; k < 4; k++)
            if (x->gac[k].id == ga && x->gac[k].st) {
                *st = x->gac[k].st;
                return 1;
            }
        if (!xtreat_ga_text(ga, text, sizeof(text)))
            return 0;
        k = x->gac_next++ % 4;
        strategy_free(x->gac[k].st);
        sb_init(&e);
        x->gac[k].st = strategy_parse(text, &e);
        x->gac[k].id = ga;
        sb_free(&e);
        if (!x->gac[k].st)
            return 0;
        *st = x->gac[k].st;
        return 1;
    }
    *st = x->tarms ? x->tarms[a] : xtreat_arm((size_t)a);
    return 1;
}

/* A held packet of a flow the conntrack forgets, or at the end: it goes
 * on as it is (v is NULL) */
static void xw_pass(void *ud, const uint8_t *raw, size_t len, strat_dir dir, const void *pctx, const xl7_view *v)
{
    eng_worker *w = ud;
    (void)dir, (void)v;
    w->vdata = raw; /* a detached context sends these */
    w->vlen = len;
    engine_verdict(w, pctx, 1, raw, len, 0);
    w->vdata = NULL;
}

static void xw_clear(ct_flow *f, void *ud)
{
    eng_worker *w = ud;
    xworker *x = w->x;
    xl7_clear(f, x && !x->closed ? xw_pass : NULL, w);
    xact_flow_clear(f);
}

static void xw_close(eng_worker *w);

static int xw_open(eng_worker *w, sbuf *err)
{
    xworker *x = xcalloc(1, sizeof(*x));
    ct_config c = g_ct;
    (void)err;
    g_server_side = w->e->o->fw.server_side;
    c.clear = xw_clear;
    c.clear_ud = w;
    w->x = x;
    if (!g_ct_disable)
        x->ct = ctrack_new(&c);
    x->l7 = xl7_new(&g_l7);
    if (w->id == 0) {
        /* before the threads start: the workers read the policy */
        xpol_init(w->e->nw);
        g_healthy = engine_healthy_on(w->e);
    }
    if (w->e->threaded) {
        if (w->id == 0) {
            /* before the threads start */
            plat_rwlock_init(&g_xlock);
            g_threaded = 1;
            g_ahl_any = 0;
            for (size_t i = 0; i < g_prof.n; i++)
                g_ahl_any |= g_prof.v[i]->ahl != NULL;
            xipc_threads();
        }
        x->pst = xcalloc(g_prof.n ? g_prof.n : 1, sizeof(*x->pst));
        x->arms = xcalloc(g_prof.n ? g_prof.n : 1, sizeof(*x->arms));
        for (size_t i = 0; i < g_prof.n; i++) {
            const xprofile *p = g_prof.v[i];
            int bad = !p->cmd && p->st && !(x->pst[i] = strategy_clone(p->st));
            if (p->tune) {
                size_t n = xtune_arms(p->tune);
                x->arms[i] = xcalloc(n, sizeof(**x->arms));
                for (size_t k = 0; k < n && !bad; k++)
                    bad = !(x->arms[i][k] = strategy_clone(xtune_arm(p->tune, k)));
            }
            if (bad) {
                sb_printf(err, "cannot copy the strategies of profile %zu for worker %u", i + 1, w->id);
                xw_close(w); /* the engine closes only the opened ones */
                return -1;
            }
        }
        if (xtreat_narms()) {
            x->tarms = xcalloc(xtreat_narms(), sizeof(*x->tarms));
            for (size_t k = 0; k < xtreat_narms(); k++)
                if (!(x->tarms[k] = strategy_clone(xtreat_arm(k)))) {
                    sb_printf(err, "cannot copy the treatment's arms for worker %u", w->id);
                    xw_close(w);
                    return -1;
                }
        }
    }
    /* one observer for the process, opened before the rules go up */
    return w->id == 0 ? xauto_open(err) : 0;
}

static void flush_flow(ct_flow *f, void *ud) { xw_clear(f, ud); }

/* Before the capture closes: what is held goes on as it is */
static void xw_flush(eng_worker *w)
{
    xworker *x = w->x;
    if (x && x->ct && !x->closed)
        ctrack_foreach(x->ct, flush_flow, w);
}

static void xw_close(eng_worker *w)
{
    xworker *x = w->x;
    if (!x)
        return;
    x->closed = 1; /* xw_flush gave held packets their verdicts */
    if (w->id == 0) {
        xauto_close();
        xpol_free(); /* the threads have ended */
        g_healthy = 0;
        xtune_save(); /* --ext-state at the end of the run */
    }
    ctrack_free(x->ct);
    xl7_free(x->l7);
    for (size_t i = 0; x->pst && i < g_prof.n; i++)
        strategy_free(x->pst[i]);
    free(x->pst);
    for (size_t i = 0; x->arms && i < g_prof.n; i++) {
        for (size_t k = 0; x->arms[i] && k < xtune_arms(g_prof.v[i]->tune); k++)
            strategy_free(x->arms[i][k]);
        free(x->arms[i]);
    }
    free(x->arms);
    for (size_t k = 0; x->tarms && k < xtreat_narms(); k++)
        strategy_free(x->tarms[k]);
    free(x->tarms);
    for (size_t k = 0; k < 4; k++)
        strategy_free(x->gac[k].st);
    free(x);
    w->x = NULL;
    if (g_threaded && w->id == 0) { /* the threads have ended: no hook runs any more */
        plat_rwlock_destroy(&g_xlock);
        g_threaded = 0;
    }
}

static const char *ifname(xworker *x, uint32_t idx)
{
    if (!idx)
        return NULL;
    for (unsigned i = 0; i < 8; i++)
        if (x->ifn[i].idx == idx)
            return x->ifn[i].name;
#ifndef _WIN32
    {
        ifname_slot *s = &x->ifn[x->ifn_next++ % 8];
        char b[IF_NAMESIZE + 1];
        if (!if_indextoname(idx, b))
            return NULL;
        s->idx = idx;
        snprintf(s->name, sizeof(s->name), "%s", b);
        return s->name;
    }
#else
    return NULL;
#endif
}

static void meta(xworker *x, eng_worker *w, const void *pctx, xpkt_ctx *c)
{
    uint32_t in = 0, out = 0;
    if (!w->e->be->meta)
        return;
    w->e->be->meta(pctx, &c->mark, &in, &out);
    c->has_meta = 1;
    c->ifin = ifname(x, in);
    c->ifout = ifname(x, out);
}

/* zapret2's desync: the SSID of the interface the packet goes out of (from
 * the server: comes in on), without a flow of the other interface too */
static void set_ssid(xpkt_ctx *c, strat_dir dir, uint64_t now)
{
    int reverse = c->f ? c->reverse : dir == DIR_IN;
    const char *a = reverse ? c->ifin : c->ifout, *b = reverse ? c->ifout : c->ifin;
    c->ssid = NULL;
    if (!xwlan_on())
        return;
    xwlan_refresh(now);
    if (xwlan_ssid(a, c->ssid_buf) || (!c->f && xwlan_ssid(b, c->ssid_buf)))
        c->ssid = c->ssid_buf;
}

typedef struct {
    eng_worker *w;
    strategy *st; /* the command's (engine's) strategy */
    const xpkt_ctx *base;
} xw_replay_ud;

/* A held packet back from xl7: through its profile's strategy, with its
 * verdict */
static void xw_replay(void *ud, const uint8_t *raw, size_t len, strat_dir dir, const void *pctx, const xl7_view *v)
{
    xw_replay_ud *u = ud;
    xpkt_ctx c = *u->base;
    strategy *st = u->st;
    if (!v) {
        xw_pass(u->w, raw, len, dir, pctx, v);
        return;
    }
    c.has_meta = 0;
    c.ifin = c.ifout = NULL;
    c.mark = 0;
    meta(u->w->x, u->w, pctx, &c);
    set_ssid(&c, dir, plat_now_ms());
    c.l7 = v;
    if (g_prof.n)
        st = wprof_st(u->w->x, pick(NULL, c.f, dir, c.reverse, v->l7, v->host, c.mark, c.ssid, plat_now_ms()), u->st,
                      c.f);
    c.st = st;
    engine_replay(u->w, st, raw, len, dir, pctx, &c);
}

/* Could a profile with a strategy take p once its flow's L7 protocol and
 * host name are known? (a reassembly is then worth holding for) */
static int maybe_st(const gpkt *p, const ct_flow *f, strat_dir dir, uint32_t mark, const char *ssid, strategy *cmd)
{
    xmatch m;
    char hb[XL7_HOST_MAX];
    match_of(&m, p, f, dir, L7_UNKNOWN, NULL, mark, ssid, hb, sizeof(hb));
    for (size_t i = 0; i < g_prof.n; i++)
        if (xprof_match(g_prof.v[i], &m, 1) && prof_st((int)i, cmd, NULL))
            return 1;
    return 0;
}

typedef struct {
    eng_worker *w;
    const void *pctx;
} xw_rst_ud;

/* The autolist's RST to the client: back the way the client's packet came
 * (NFQUEUE: the raw socket routes it). WinDivert would send it on in the
 * packet's direction, to the server: none there (docs/EXT.md). */
static void xw_rst(void *ud, const uint8_t *pkt, size_t len)
{
    xw_rst_ud *u = ud;
    if (!strcmp(u->w->e->be->name, "windivert")) {
        LOGD("autolist", "no RST to the client through WinDivert");
        return;
    }
    engine_inject(u->w, u->pctx, pkt, len);
}

/* After the first search: does the packet have a profile (zapret2 goes on
 * only with one)? Without profiles: does it have a strategy? */
static int found(const ct_flow *f, int i, const strategy *st)
{
    return !g_prof.n ? st != NULL : f ? f->xprof >= 0 : i >= 0;
}

typedef struct {
    eng_worker *w;
    const void *pctx;
} xw_emit_ud;

/* seqtrack's retransmission of a grown first message */
static void xw_emit(void *ud, const uint8_t *pkt, size_t len)
{
    xw_emit_ud *u = ud;
    engine_inject(u->w, u->pctx, pkt, len);
}

/* ---- the surgical path (X10b) ---- */

/* marks of one connection at most (the first included) */
#define HEAL_TRIES 4

/* L7 protocols whose first client message names the host */
static int host_l7(int l7) { return l7 == L7_HTTP || l7 == L7_TLS || l7 == L7_QUIC; }

/* No tree of st's forest of direction d can fire on f any more */
static int dir_done(const strategy *s, strat_dir d, ct_flow *f)
{
    size_t n = d == DIR_IN ? s->nin : s->nout;
    return !n || xtrig_all_cut(s, d, f);
}

/* Is the engine done with f, st being the strategy its packets get? Only
 * when nothing can change that: the profile search is over (the L7 known,
 * the host too where the protocol names one, the search done with both),
 * no autolist watches the flow, no seqtrack shifts it, no tree of st can
 * fire on it again, and none of its keys is impaired in the policy. Then
 * the packet's verdict marks the connection and the rules let it go. Later
 * packets that still come (the mark not set yet) mark it again, up to
 * HEAL_TRIES in all. */
static void flow_healthy(eng_worker *w, const xpkt_ctx *c, const strategy *st, const void *pctx)
{
    ct_flow *f = c->f;
    const xpol_snap *ps;
    int bad = 0;
    if (!g_healthy || !f || f->xseq || w->e->paused || g_server_side)
        return;
    if (f->xhealthy) {
        /* in the queue before the rule saw the mark, or the mark did not
         * stick: a few times more. Not forever: a packet without conntrack
         * (the user's NOTRACK) keeps coming back after each repeat */
        if (f->xhealthy < HEAL_TRIES && engine_healthy(w, pctx, 0))
            f->xhealthy++;
        return;
    }
    if (g_prof.n) {
        if (!f->xprof_done || !f->l7proto || f->xprof_l7 != f->l7proto ||
            (f->chost != NULL) != (f->xprof_host != 0) ||
            (host_l7(f->l7proto) && !f->chost_disc))
            return;
        if (f->xprof >= 0 && g_prof.v[f->xprof]->ahl)
            return;
        /* the tuner still waits for the flow's outcome */
        if (f->xprof >= 0 && g_prof.v[f->xprof]->tune && !f->xt_nocheck)
            return;
    }
    if (st && !(dir_done(st, DIR_OUT, f) && dir_done(st, DIR_IN, f)))
        return;
    ps = xpol_enter(w->id);
    if (xpol_count(ps)) {
        char names[XK_LEVELS][300];
        const char *k[XPOL_KEYS];
        xdet_flow_keys(f, f->chost, names);
        for (int i = 0; i < XPOL_KEYS; i++)
            k[i] = names[i];
        bad = xpol_any_impaired(ps, k);
    }
    xpol_leave(w->id);
    if (!bad && engine_healthy(w, pctx, 1))
        f->xhealthy = 1;
}

static int xw_packet_in(eng_worker *w, strategy **stp, gpkt *p, strat_dir dir, const uint8_t *data, size_t len,
                        const void *pctx)
{
    uint8_t *mb = NULL; /* p as seqtrack changed it */
    size_t ml = 0;
    xworker *x = w->x;
    xpkt_ctx *c = &x->ctx;
    xw_replay_ud u;
    xw_rst_ud ru;
    strategy *cmd = *stp, *st = cmd;
    uint64_t now = plat_now_ms();
    uint8_t kept[PCTX_MAX];
    const void *kp;
    int bypass, hold, r, i = -1, has;
    memset(c, 0, sizeof(*c));
    meta(x, w, pctx, c);
    xipc_purge(now);
    if (x->ct)
        c->f = ctrack_feed(x->ct, p, now, &c->reverse);
    if (c->f && c->f->xseq) {
        xw_emit_ud eu;
        eu.w = w;
        eu.pctx = pctx;
        switch (xseq_packet(c->f, c->reverse, p, ct_mss(c->f), xw_emit, &eu)) {
        case XSEQ_DROP:
            engine_verdict(w, pctx, 0, NULL, 0, 0);
            return 1;
        case XSEQ_MODIFIED:
            mb = pkt_bytes(p, &ml);
            if (ml) {
                data = mb;
                len = ml;
            }
            break;
        }
    }
    if (g_prof.n) {
        if (!g_threaded) /* else the main loop does (xw_ready) */
            xlists_reload(now, 0);
        set_ssid(c, dir, now);
        i = pick(p, c->f, dir, c->reverse, c->f ? c->f->l7proto : 0, c->f ? c->f->host : NULL, c->mark, c->ssid, now);
        st = wprof_st(x, i, cmd, c->f);
    }
    c->st = st;
    if ((has = found(c->f, i, st)))
        flow_ttl(c->f, c->reverse, c->ifin, c->ifout, now);
    /* every tree is behind this flow: it passes by the strategy */
    bypass = st && c->f && !w->e->paused && xtrig_all_cut(st, dir, c->f);
    hold = !w->e->paused && !bypass &&
           (st || (g_prof.n && !(c->f && c->f->l7proto && c->f->chost_disc) &&
                   maybe_st(p, c->f, dir, c->mark, c->ssid, cmd)));
    u.w = w;
    u.st = cmd;
    u.base = c;
    /* what is held keeps a detached context: the captured packet goes now
     * and is sent anew later; only outgoing ones (an incoming packet sent
     * through a raw socket would not arrive as it came: --server-side) */
    kp = hold && dir == DIR_OUT ? engine_detach(w, pctx, kept) : pctx;
    r = xl7_packet(x->l7, c->f, c->reverse, p, dir, data, len, kp, w->e->be->pctx_len, hold, xw_replay, &u,
                   &x->view);
    if (has && g_prof.n) {
        ru.w = w;
        ru.pctx = pctx;
        flow_autolist(1, p, c->f, c->reverse, r == XL7_HOLD ? L7P_UNKNOWN : x->view.l7p, now, xw_rst, &ru);
    }
    if (r == XL7_HOLD) {
        engine_held(w, pctx, kp);
        free(mb);
        return 1;
    }
    if (has && x->view.l7p == L7P_DNS_RESPONSE && p->l4 == LAYER_UDP)
        xipc_dns_response(p->payload, p->payload_len, now);
    if (g_prof.n) {
        int i2 = pick(p, c->f, dir, c->reverse, x->view.l7, x->view.host, c->mark, c->ssid, now);
        strategy *st2;
        if (has) {
            ru.w = w;
            ru.pctx = pctx;
            flow_tune(i2, p, c->f, c->reverse, x->view.l7p, now, xw_rst, &ru);
        }
        st2 = wprof_st(x, i2, cmd, c->f);
        if (has)
            flow_autolist(0, p, c->f, c->reverse, x->view.l7p, now, NULL, NULL);
        if (st2 != st) {
            st = c->st = st2;
            bypass = st && c->f && !w->e->paused && xtrig_all_cut(st, dir, c->f);
        }
        i = i2;
    }
    if (has && flow_treat(x, i, c->f, &st, now)) {
        c->st = st;
        bypass = c->f && !w->e->paused && xtrig_all_cut(st, dir, c->f);
    }
    if (bypass || (mb && ml && (w->e->paused || !st))) {
        /* (the engine would let the packet go as it came) */
        flow_healthy(w, c, st, pctx);
        engine_verdict(w, pctx, 1, data, len, mb && ml);
        free(mb);
        return 1;
    }
    free(mb);
    /* no strategy, or none for this direction (the engine lets the packet
     * go as it came): the other direction may be done too */
    if (!st || (c->f && dir_done(st, dir, c->f)))
        flow_healthy(w, c, st, pctx);
    c->l7 = &x->view;
    w->xctx = c;
    *stp = st;
    return 0;
}

static int xw_packet(eng_worker *w, strategy **stp, gpkt *p, strat_dir dir, const uint8_t *data, size_t len,
                     const void *pctx)
{
    int r;
    if (!xwinnet_ok()) {
        *stp = NULL; /* --ssid-filter, --nlm-filter: the network is not there */
        return 0;
    }
    /* the lock guards the profiles' lists: without profiles none */
    if (!g_threaded || !g_prof.n)
        return xw_packet_in(w, stp, p, dir, data, len, pctx);
    if (g_ahl_any)
        plat_rwlock_wrlock(&g_xlock);
    else
        plat_rwlock_rdlock(&g_xlock);
    r = xw_packet_in(w, stp, p, dir, data, len, pctx);
    if (g_ahl_any)
        plat_rwlock_wrunlock(&g_xlock);
    else
        plat_rwlock_rdunlock(&g_xlock);
    return r;
}

/* "reload_lists": every list file read again */
/* ctl ext_flows: zapret2's conntrack dump (SIGUSR1 there) */
typedef struct {
    jw *w;
    uint64_t now;
    int64_t limit, n;
} flows_ud;

static void side_json(jw *w, const char *k, const ct_side *s, int tcp)
{
    jw_key(w, k);
    jw_obj(w);
    jw_kuint(w, "n", s->pcounter);
    jw_kuint(w, "d", s->pdcounter);
    jw_kuint(w, "b", s->pbcounter);
    if (tcp) {
        jw_kuint(w, "s", s->seq_last - s->seq0);
        jw_kuint(w, "win", s->winsize_calc);
        jw_kuint(w, "mss", s->mss);
    }
    jw_obj_end(w);
}

static void flow_json(ct_flow *f, void *ud)
{
    static const char *const st[] = {"syn", "est", "fin"};
    flows_ud *u = ud;
    jw *w = u->w;
    char a[INET6_ADDRSTRLEN];
    const char *l7;
    int af = f->ver == 6 ? AF_INET6 : AF_INET, tcp = f->proto == 6;
    if (u->n++ >= u->limit)
        return;
    jw_obj(w);
    jw_kstr(w, "proto", tcp ? "tcp" : f->proto == 17 ? "udp" : "other");
    inet_ntop(af, f->cli, a, sizeof(a));
    jw_kstr(w, "client", a);
    jw_kint(w, "cport", f->cport);
    inet_ntop(af, f->srv, a, sizeof(a));
    jw_kstr(w, "server", a);
    jw_kint(w, "sport", f->sport);
    if (tcp)
        jw_kstr(w, "state", f->state < 3 ? st[f->state] : "?");
    jw_kuint(w, "age_ms", u->now - f->t_start);
    jw_kuint(w, "idle_ms", u->now - f->t_last);
    if (f->xprof >= 0 && (size_t)f->xprof < g_prof.n && g_prof.v[f->xprof]->name)
        jw_kstr(w, "profile", g_prof.v[f->xprof]->name);
    if (f->xprof >= 0)
        jw_kint(w, "profile_n", f->xprof + 1);
    if (f->l7proto && (l7 = l7_proto_name(f->l7proto)) != NULL)
        jw_kstr(w, "l7", l7);
    if (f->chost)
        jw_kstr(w, "host", f->chost);
    else if (f->host)
        jw_kstr(w, "host", f->host);
    if (f->incoming_ttl)
        jw_kint(w, "incoming_ttl", f->incoming_ttl);
    if (f->ah_check)
        jw_kstr(w, "autolist", f->ah_final ? "decided" : "watched");
    side_json(w, "out", &f->client, tcp);
    side_json(w, "in", &f->server, tcp);
    jw_obj_end(w);
}

static int flows(engine *e, const json_val *req, jw *w, sbuf *err)
{
    flows_ud u;
    size_t total = 0;
    memset(&u, 0, sizeof(u));
    u.w = w;
    u.now = plat_now_ms();
    u.limit = req ? json_get_int(req, "limit", 1000) : 1000;
    if (u.limit < 0) {
        sb_puts(err, "limit must be 0 or more");
        return -1;
    }
    jw_key(w, "flows");
    jw_arr(w);
    for (unsigned i = 0; i < e->nw; i++) {
        xworker *x = e->w[i].x;
        if (x && x->ct) {
            total += ctrack_count(x->ct);
            ctrack_foreach(x->ct, flow_json, &u); /* the least recently active first */
        }
    }
    jw_arr_end(w);
    jw_kuint(w, "total", total);
    jw_kbool(w, "truncated", u.n > u.limit);
    jw_kbool(w, "ctrack", !g_ct_disable);
    return 1;
}

/* ctl ext_keys: what the extensions count per key; for now the autolist's
 * failures per host (zapret2's SIGUSR2 dump) */
static int keys(jw *w)
{
    uint64_t now = plat_now_ms() / 1000;
    jw_key(w, "autolist");
    jw_arr(w);
    for (size_t i = 0; i < g_prof.n; i++) {
        xprofile *p = g_prof.v[i];
        if (!p->ahl)
            continue;
        jw_obj(w);
        jw_kint(w, "profile_n", (int64_t)i + 1);
        if (p->name)
            jw_kstr(w, "profile", p->name);
        jw_kstr(w, "file", p->ahl->name);
        jw_key(w, "fails");
        jw_arr(w);
        for (size_t k = 0; k < p->nfails; k++) {
            jw_obj(w);
            jw_kstr(w, "host", p->fails[k].host);
            jw_kint(w, "count", p->fails[k].counter);
            jw_kint(w, "expire_s", p->fails[k].expire > now ? (int64_t)(p->fails[k].expire - now) : 0);
            jw_obj_end(w);
        }
        jw_arr_end(w);
        jw_obj_end(w);
    }
    jw_arr_end(w);
    return 1;
}

/* ---- the profiles at run time (ctl set_strategy profile=, ctl reload) ----- */

/* The command line as args_t: the values are only read, so the strings stay
 * the argv's (it outlives the run). */
static int args_keep(const args_t *a)
{
    /* ext_activate may run again without ext_deactivate (a test, a second
     * parse): the previous copy goes first */
    free(g_args.opts);
    free(g_args.pos);
    g_args_saved = 0;
    g_args.opts = xcalloc((size_t)(a->nopts ? a->nopts : 1), sizeof(*g_args.opts));
    g_args.pos = xcalloc((size_t)(a->npos ? a->npos : 1), sizeof(*g_args.pos));
    g_args.nopts = a->nopts;
    g_args.npos = a->npos;
    for (int i = 0; i < a->nopts; i++)
        g_args.opts[i] = a->opts[i];
    for (int i = 0; i < a->npos; i++)
        g_args.pos[i] = a->pos[i];
    g_args_saved = 1;
    return 0;
}

static void args_drop(void)
{
    free(g_args.opts);
    free(g_args.pos);
    memset(&g_args, 0, sizeof(g_args));
    g_args_saved = 0;
    for (size_t i = 0; i < g_nprof_files; i++)
        free(g_prof_files[i]);
    g_nprof_files = 0;
}

/* The --ext-profile files of a command line, for the log and the reload */
static void prof_files_keep(const args_t *a)
{
    int idx = 0;
    const char *f;
    for (size_t i = 0; i < g_nprof_files; i++)
        free(g_prof_files[i]);
    g_nprof_files = 0;
    while ((f = arg_next(a, "ext-profile", &idx)) && g_nprof_files < XPROF_MAX)
        g_prof_files[g_nprof_files++] = xstrdup(f);
}

/* The strategies of the n profiles v, copied to every worker: clones[i *
 * e->nw + k] is worker k's copy of profile i's (NULL: none, a tuner's or
 * the command's). All or nothing: on failure nothing is kept and -1 is
 * returned. No lock needed: it reads only the profiles it is given. */
static int workers_clone(engine *e, xprofile **v, size_t n, strategy ***clones)
{
    strategy **c;
    *clones = NULL;
    if (!e->threaded)
        return 0;
    c = xcalloc(n * e->nw, sizeof(*c));
    for (size_t i = 0; i < n; i++) {
        strategy *st = v[i]->tune ? NULL : v[i]->st;
        for (unsigned k = 0; st && k < e->nw; k++)
            if (!(c[i * e->nw + k] = strategy_clone(st))) {
                for (size_t j = 0; j < n * e->nw; j++)
                    strategy_free(c[j]);
                free(c);
                return -1;
            }
    }
    *clones = c;
    return 0;
}

/* Gives the workers their staged copy of profile i (call with the workers
 * locked; c: from workers_clone, e->nw entries) */
static void workers_install(engine *e, size_t i, strategy **c)
{
    if (!e->threaded)
        return;
    for (unsigned k = 0; k < e->nw; k++) {
        xworker *x = e->w[k].x;
        if (!x || !x->pst) { /* not opened: no one to give the copy to */
            strategy_free(c[k]);
            continue;
        }
        strategy_free(x->pst[i]);
        x->pst[i] = c[k];
    }
}

static void emit_profile_strategy(const xprofile *p)
{
    ev_t ev;
    sbuf s;
    if (!ev_enabled())
        return;
    sb_init(&s);
    strategy_print(p->st, &s);
    ev_begin(&ev, "strategy");
    jw_kstr(&ev.w, "profile", p->name);
    jw_kint(&ev.w, "profile_n", p->n);
    jw_kstr(&ev.w, "strategy", s.data);
    ev_emit(&ev);
    sb_free(&s);
}

/* ctl set_strategy with "profile": the strategy of that profile only. NULL
 * req->profile (or none): not ours (the engine sets its own); a "profile"
 * of another type is an error. Returns 1 handled, 0 not ours, -1 with err. */
static int set_profile_strategy(engine *e, const json_val *req, jw *w, sbuf *err)
{
    const char *name = json_get_str(req, "profile", NULL);
    const json_val *fv = req ? json_get(req, "strategy_file") : NULL;
    const json_val *sv = req ? json_get(req, "strategy") : NULL;
    const char *text = json_get_str(req, "strategy", NULL);
    const xprofile *found;
    size_t i;
    sbuf out;
    if (!name) {
        /* "profile" of another type reached us: say so instead of
         * quietly setting the command's own strategy */
        const json_val *pv = req ? json_get(req, "profile") : NULL;
        if (pv && pv->type != JSON_STR) {
            sb_puts(err, "\"profile\" must be a string");
            return -1;
        }
        return 0;
    }
    /* the types first: a malformed "strategy" next to a good "strategy_file"
     * is not answered with "pick one" alone */
    if (sv && sv->type != JSON_STR) {
        sb_puts(err, "\"strategy\" must be a string");
        return -1;
    }
    if (fv && fv->type != JSON_STR) {
        sb_puts(err, "\"strategy_file\" must be a string");
        return -1;
    }
    found = xprof_name(&g_prof, name);
    if (!found) {
        sb_printf(err, "no profile \"%s\"", name);
        return -1;
    }
    if (!text && !fv) {
        sb_puts(err, "set_strategy with \"profile\" needs \"strategy\" or \"strategy_file\"");
        return -1;
    }
    if (text && fv) {
        /* both given: whose text would win is a guess, do not take it */
        sb_puts(err, "\"strategy\" and \"strategy_file\" together: pick one");
        return -1;
    }
    for (i = 0; i < g_prof.n && g_prof.v[i] != found; i++)
        ;
    if (i >= g_prof.n) {
        sb_printf(err, "no profile \"%s\"", name);
        return -1;
    }
    if (g_threaded)
        plat_rwlock_wrlock(&g_xlock);
    {
        char *new_text = NULL;
        strategy *new_st = NULL;
        strategy **c = NULL;
        if (xprof_strategy_parse(g_prof.v[i], fv != NULL, text ? text : fv->str, &new_text, &new_st, err) < 0) {
            if (g_threaded)
                plat_rwlock_wrunlock(&g_xlock);
            return -1;
        }
        /* the workers' copies first: profile and workers change together,
         * or neither does */
        {
            xprofile tmp = *g_prof.v[i];
            xprofile *tv = &tmp;
            tmp.st = new_st;
            if (workers_clone(e, &tv, 1, &c) < 0) {
                LOGE("engine", "cannot copy the strategy of profile %zu for the workers", i + 1);
                strategy_free(new_st);
                free(new_text);
                if (g_threaded)
                    plat_rwlock_wrunlock(&g_xlock);
                sb_printf(err, "profile %s: cannot copy its strategy for the workers", name);
                return -1;
            }
        }
        xprof_strategy_commit(g_prof.v[i], new_text, fv != NULL, text ? text : fv->str, new_st);
        if (c)
            workers_install(e, i, c);
        free(c);
    }
    if (g_threaded)
        plat_rwlock_wrunlock(&g_xlock);
    emit_profile_strategy(g_prof.v[i]);
    LOGI("profile", "%s: strategy: %s", name, g_prof.v[i]->text);
    if (!w) /* no answer expected (a test, a signal) */
        return 1;
    sb_init(&out);
    strategy_print(g_prof.v[i]->st, &out);
    jw_kstr(w, "profile", name);
    jw_kint(w, "profile_n", g_prof.v[i]->n);
    jw_kstr(w, "strategy", out.data);
    sb_free(&out);
    return 1;
}

/* ctl reload with profiles: the --ext-profile files read again. The same
 * set of profiles (by name, in order) is updated in place — the workers get
 * their new strategies, the lists are re-read; a set that changed is
 * refused: the firewall rules follow the ports the profiles take. */
static int reload_profiles(engine *e, jw *w, sbuf *err)
{
    xprofiles fresh;
    sbuf perr;
    strategy **clones = NULL;
    if (!g_args_saved || !g_nprof_files) {
        sb_puts(err, "no --ext-profile to re-read");
        return -1;
    }
    sb_init(&perr);
    memset(&fresh, 0, sizeof(fresh));
    /* as at activation (ext_activate): the later -s/-f are other profiles',
     * not the command's own strategy — seeing them here would keep a
     * command segment that activation dropped, and the set would look
     * changed although the files are the same */
    {
        args_t s0 = ext_cmd_args(&g_args);
        if (xprof_build(&g_args, arg_has(&s0, "strategy") || arg_has(&s0, "strategy-file"), &fresh, &perr) < 0) {
            sb_printf(err, "%s", perr.data);
            sb_free(&perr);
            return -1;
        }
    }
    sb_free(&perr);
    if (!xprof_same_names(&g_prof, &fresh)) {
        sb_puts(err, "the profiles changed (a name or their order): restart to apply");
        xprof_free(&fresh);
        return -1;
    }
    /* the firewall rules follow the filters: they are not re-made here */
    for (size_t i = 0; i < g_prof.n; i++)
        if (!xprof_same_filters(g_prof.v[i], fresh.v[i])) {
            sbuf l;
            sb_init(&l);
            xprof_label(g_prof.v[i], &l);
            sb_printf(err, "profile %s: its filters changed (ports, L3, L7, mark, SSID or the autolist): restart to apply", l.data);
            sb_free(&l);
            xprof_free(&fresh);
            return -1;
        }
    /* the arms are the workers' clones, made once (xw_open), and the
     * tuner's keys table follows them: what they are cannot be re-read */
    for (size_t i = 0; i < g_prof.n; i++)
        if (!xprof_same_arms(g_prof.v[i], fresh.v[i])) {
            sbuf l;
            sb_init(&l);
            xprof_label(g_prof.v[i], &l);
            sb_printf(err, "profile %s: its arms changed (--ext-arm, --ext-tune): restart to apply", l.data);
            sb_free(&l);
            xprof_free(&fresh);
            return -1;
        }
    /* the workers' copies first: a re-read takes place in the profiles and
     * in the workers together, or not at all (a failed copy leaves both
     * as they were) */
    if (workers_clone(e, fresh.v, g_prof.n, &clones) < 0) {
        LOGE("engine", "cannot copy the strategies for the workers");
        sb_puts(err, "cannot copy the strategies for the workers");
        xprof_free(&fresh);
        return -1;
    }
    if (g_threaded)
        plat_rwlock_wrlock(&g_xlock);
    for (size_t i = 0; i < g_prof.n; i++) {
        xprofile *dst = g_prof.v[i];
        xprofile *src = fresh.v[i];
        char *text = dst->text;
        char *src_s = dst->src;
        strategy *st = dst->st;
        int tpl_text = dst->tpl_text;
        xlistref hl = dst->hl, hl_ex = dst->hl_ex, ips = dst->ips, ips_ex = dst->ips_ex;
        xlist *fixed[4];
        memcpy(fixed, dst->fixed, sizeof(fixed));
        /* The strategy and the lists change in place; the ports do not:
         * the firewall rules follow them and are not re-made here. The
         * lists are read again by xlists_reload below (a new path is loaded
         * by xprof_build already). */
        dst->text = src->text;
        dst->src = src->src;
        dst->st = src->st;
        dst->tpl_text = src->tpl_text;
        dst->hl = src->hl;
        dst->hl_ex = src->hl_ex;
        dst->ips = src->ips;
        dst->ips_ex = src->ips_ex;
        memcpy(dst->fixed, src->fixed, sizeof(dst->fixed));
        /* the autolist is the profile's own: it holds the fail counters of
         * the flows it watched (xprof_same_filters made sure its presence
         * did not change) */
        src->text = text;
        src->src = src_s;
        src->st = st;
        src->tpl_text = tpl_text;
        src->hl = hl;
        src->hl_ex = hl_ex;
        src->ips = ips;
        src->ips_ex = ips_ex;
        memcpy(src->fixed, fixed, sizeof(fixed));
        if (clones)
            workers_install(e, i, clones + i * e->nw);
    }
    if (g_threaded)
        plat_rwlock_wrunlock(&g_xlock);
    free(clones);
    xprof_free(&fresh);
    xlists_reload(plat_now_ms(), 1);
    LOGI("profile", "%zu profile(s) re-read", g_prof.n);
    if (w) {
        jw_kint(w, "profiles", (int64_t)g_prof.n);
        jw_kint(w, "files", (int64_t)g_nprof_files);
    }
    return 0;
}

/* The ports of a profile's filter (xpf) as "443,8000-8100", or "*" when
 * the profile takes every port. neg: the first one is a negation. */
static void prof_ports(const xpf *v, size_t n, sbuf *out)
{
    int any = 0;
    sb_reset(out);
    for (size_t i = 0; i < n; i++) {
        if (v[i].neg || (v[i].from <= 1 && v[i].to >= 0xffff)) {
            any = 1;
            break;
        }
    }
    if (!n || any) {
        sb_puts(out, "*");
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (i)
            sb_puts(out, ",");
        if (v[i].from == v[i].to)
            sb_printf(out, "%u", (unsigned)v[i].from);
        else
            sb_printf(out, "%u-%u", (unsigned)v[i].from, (unsigned)v[i].to);
    }
}

/* The profiles of ctl ext_status: the name, the strategy (short: its text
 * as parsed), the ports it takes and how many lists it has. */
static void profiles_json(jw *w)
{
    jw_key(w, "profiles");
    jw_arr(w);
    for (size_t i = 0; i < g_prof.n; i++) {
        const xprofile *p = g_prof.v[i];
        sbuf s;
        jw_obj(w);
        jw_kint(w, "profile_n", p->n);
        if (p->name)
            jw_kstr(w, "profile", p->name);
        sb_init(&s);
        if (p->tune)
            sb_puts(&s, "the tuner's arms");
        else if (p->cmd)
            sb_puts(&s, "the command's");
        else if (p->text)
            sb_puts(&s, p->text);
        jw_kstr(w, "strategy", s.data);
        sb_reset(&s);
        if (!p->ipv4)
            sb_puts(&s, "ipv6");
        else if (!p->ipv6)
            sb_puts(&s, "ipv4");
        else
            sb_puts(&s, "ipv4,ipv6");
        jw_kstr(w, "l3", s.data);
        prof_ports(p->tcp, p->ntcp, &s);
        jw_kstr(w, "tcp", s.data);
        prof_ports(p->udp, p->nudp, &s);
        jw_kstr(w, "udp", s.data);
        jw_kint(w, "lists", (int64_t)(p->hl.n + p->hl_ex.n + p->ips.n + p->ips_ex.n));
        if (p->tune)
            jw_kint(w, "arms", (int64_t)xtune_arms(p->tune));
        jw_obj_end(w);
        sb_free(&s);
    }
    jw_arr_end(w);
}

static int xw_control(engine *e, const char *cmd, const json_val *req, jw *w, sbuf *err)
{
    int n;
    if (!strcmp(cmd, "set_strategy")) {
        int r = set_profile_strategy(e, req, w, err);
        if (r)
            return r;
    }
    if (!strcmp(cmd, "reload") && (g_args_saved && g_nprof_files)) {
        /* 0 or -1 → 1 (handled) or -1: the engine must not fall back to its
         * own --strategy-file */
        return reload_profiles(e, w, err) < 0 ? -1 : 1;
    }
    if (!strcmp(cmd, "ext_flows"))
        return w ? flows(e, req, w, err) : 1;
    if (!strcmp(cmd, "ext_keys")) {
        if (w) {
            keys(w);
            xauto_keys(w);
            xtune_keys(w, 1000);
        }
        return 1;
    }
    if (!strcmp(cmd, "ext_status")) {
        if (w) {
            xauto_status(w);
            xtune_status(w);
            xpol_json(w);
            jw_kbool(w, "surgical", g_healthy);
            if (g_prof.n)
                profiles_json(w);
        }
        return 1;
    }
    if ((n = xtune_control(cmd, req, w, err)) != 0)
        return n;
    if (strcmp(cmd, "reload_lists"))
        return 0;
    n = xlists_reload(plat_now_ms(), 1);
    LOGI("lists", "%d list file(s) read again", n);
    if (w)
        jw_kint(w, "files", n);
    return 1;
}

static size_t xw_pollfds(engine *e, plat_pollfd *fds, size_t max)
{
    (void)e;
    return xauto_pollfds(fds, max);
}

static void xw_ready(engine *e, const plat_pollfd *fds, size_t n)
{
    xpol_publish(); /* what waited for a slot, and the replaced snapshots freed */
    xtune_tick(plat_now_ms());
    if (g_threaded && g_prof.n) {
        /* the lists' files, at most once a second (xlists_reload): the
         * hooks wait meanwhile */
        plat_rwlock_wrlock(&g_xlock);
        xlists_reload(plat_now_ms(), 0);
        plat_rwlock_wrunlock(&g_xlock);
    }
    (void)e;
    xauto_ready(fds, n);
}

static const ext_hooks hooks = {xw_open, xw_close, xw_packet, xw_flush, xw_control, xw_pollfds, xw_ready};

const ext_hooks *ext_engine_hooks(void) { return g_active ? &hooks : NULL; }

/* ---- apply --ext ----------------------------------------------------------- */

struct xoffline {
    ctrack *ct;
    xl7 *l7;
    xpkt_ctx ctx;
    xl7_view view;
    xoff_replay_fn fn; /* where held packets of forgotten flows go */
    void *ud;
};

/* A held packet of a flow the conntrack forgets: it goes as it is */
static void xo_clear(ct_flow *f, void *ud);

xoffline *xoff_new(void)
{
    xoffline *x;
    ct_config c = g_ct;
    if (!g_active)
        return NULL;
    g_server_side = 0;
    x = xcalloc(1, sizeof(*x));
    c.clear = xo_clear;
    c.clear_ud = x;
    if (!g_ct_disable)
        x->ct = ctrack_new(&c);
    x->l7 = xl7_new(&g_l7);
    return x;
}

void xoff_free(xoffline *x)
{
    if (!x)
        return;
    x->fn = NULL; /* the end: nothing more is written */
    ctrack_free(x->ct);
    xl7_free(x->l7);
    free(x);
}

typedef struct {
    xoff_replay_fn fn;
    void *ud;
    strategy *cmd; /* the command's strategy */
    const xpkt_ctx *base;
    uint64_t now;
} xo_replay_ud;

static void xo_replay(void *ud, const uint8_t *raw, size_t len, strat_dir dir, const void *pctx, const xl7_view *v)
{
    xo_replay_ud *u = ud;
    xpkt_ctx c = *u->base;
    (void)pctx;
    c.l7 = v;
    if (g_prof.n)
        c.st = prof_st(pick(NULL, c.f, dir, c.reverse, v->l7, v->host, 0, NULL, u->now), u->cmd, c.f);
    u->fn(u->ud, raw, len, dir, v->piece, v->pieces, &c);
}

static void xo_pass(void *ud, const uint8_t *raw, size_t len, strat_dir dir, const void *pctx, const xl7_view *v)
{
    xoffline *x = ud;
    (void)pctx, (void)v;
    if (x->fn)
        x->fn(x->ud, raw, len, dir, 0, 0, NULL);
}

static void xo_clear(ct_flow *f, void *ud)
{
    xoffline *x = ud;
    xl7_clear(f, x->fn ? xo_pass : NULL, x);
    xact_flow_clear(f);
}

static void *xoff_packet2(xoffline *x, strategy **stp, gpkt *p, strat_dir dir, uint64_t now, const uint8_t *raw,
                          size_t rawlen, xoff_replay_fn fn, void *ud, int *verdict);

/* seqtrack's retransmission of a grown first message: written as it is */
static void xo_emit(void *ud, const uint8_t *pkt, size_t len)
{
    xoffline *x = ud;
    if (x->fn)
        x->fn(x->ud, pkt, len, DIR_OUT, 0, 0, NULL);
}

void *xoff_packet(xoffline *x, strategy **stp, gpkt *p, strat_dir dir, uint64_t now_ms, const uint8_t *raw,
                  size_t rawlen, xoff_replay_fn fn, void *ud, int *verdict)
{
    uint8_t *mb = NULL;
    size_t ml = 0;
    void *rc;
    xpkt_ctx *c = &x->ctx;
    uint64_t now = now_ms ? now_ms : 1;
    x->fn = fn;
    x->ud = ud;
    memset(c, 0, sizeof(*c));
    xipc_purge(now);
    if (x->ct)
        c->f = ctrack_feed(x->ct, p, now, &c->reverse);
    if (c->f && c->f->xseq) {
        switch (xseq_packet(c->f, c->reverse, p, ct_mss(c->f), xo_emit, x)) {
        case XSEQ_DROP:
            *verdict = XOFF_DROP;
            return NULL;
        case XSEQ_MODIFIED:
            mb = pkt_bytes(p, &ml);
            if (ml) {
                raw = mb;
                rawlen = ml;
            }
            break;
        }
    }
    rc = xoff_packet2(x, stp, p, dir, now, raw, rawlen, fn, ud, verdict);
    free(mb);
    return rc;
}

static void *xoff_packet2(xoffline *x, strategy **stp, gpkt *p, strat_dir dir, uint64_t now, const uint8_t *raw,
                          size_t rawlen, xoff_replay_fn fn, void *ud, int *verdict)
{
    xpkt_ctx *c = &x->ctx;
    xo_replay_ud u;
    strategy *cmd = *stp, *st = cmd;
    int bypass, hold, i = -1, has;
    if (g_prof.n) {
        i = pick(p, c->f, dir, c->reverse, c->f ? c->f->l7proto : 0, c->f ? c->f->host : NULL, 0, NULL, now);
        st = prof_st(i, cmd, c->f);
    }
    c->st = st;
    if ((has = found(c->f, i, st)))
        flow_ttl(c->f, c->reverse, NULL, NULL, now);
    bypass = st && c->f && xtrig_all_cut(st, dir, c->f);
    hold = !bypass &&
           (st || (g_prof.n && !(c->f && c->f->l7proto && c->f->chost_disc) && maybe_st(p, c->f, dir, 0, NULL, cmd)));
    u.fn = fn;
    u.ud = ud;
    u.cmd = cmd;
    u.base = c;
    u.now = now;
    if (xl7_packet(x->l7, c->f, c->reverse, p, dir, raw, rawlen, NULL, 0, hold, xo_replay, &u, &x->view) ==
        XL7_HOLD) {
        if (has && g_prof.n)
            flow_autolist(1, p, c->f, c->reverse, L7P_UNKNOWN, now, NULL, NULL);
        *verdict = XOFF_HOLD;
        return NULL;
    }
    if (has && g_prof.n)
        flow_autolist(1, p, c->f, c->reverse, x->view.l7p, now, NULL, NULL);
    if (has && x->view.l7p == L7P_DNS_RESPONSE && p->l4 == LAYER_UDP)
        xipc_dns_response(p->payload, p->payload_len, now);
    if (g_prof.n) {
        int i2 = pick(p, c->f, dir, c->reverse, x->view.l7, x->view.host, 0, NULL, now);
        strategy *st2;
        if (has)
            flow_tune(i2, p, c->f, c->reverse, x->view.l7p, now, NULL, NULL); /* no RST offline */
        st2 = prof_st(i2, cmd, c->f);
        if (has)
            flow_autolist(0, p, c->f, c->reverse, x->view.l7p, now, NULL, NULL);
        if (st2 != st) {
            st = c->st = st2;
            bypass = st && c->f && xtrig_all_cut(st, dir, c->f);
        }
    }
    *verdict = bypass || !st ? XOFF_BYPASS : XOFF_RUN;
    *stp = st;
    c->l7 = &x->view;
    return c;
}

typedef struct {
    strategy *st;
    xo_replay_ud *u;
} xo_end_ud;

static void end_flow(ct_flow *f, void *ud)
{
    xo_end_ud *e = ud;
    xpkt_ctx c;
    if (!xl7_held(f))
        return;
    memset(&c, 0, sizeof(c));
    c.st = e->st;
    c.f = f;
    e->u->base = &c;
    xl7_flush(f, xo_replay, e->u);
}

void xoff_end(xoffline *x, strategy *st, xoff_replay_fn fn, void *ud)
{
    xo_replay_ud u;
    xo_end_ud e;
    if (!x || !x->ct)
        return;
    u.fn = fn;
    u.ud = ud;
    u.cmd = st;
    u.base = NULL;
    u.now = 0;
    e.st = st;
    e.u = &u;
    ctrack_foreach(x->ct, end_flow, &e);
}

strategy *xoff_strategy(const void *xctx)
{
    const xpkt_ctx *c = xctx;
    return c ? c->st : NULL;
}

static void pos_line(const ct_flow *f, const ct_side *s, sbuf *out)
{
    xside_view v;
    ct_view(s, &v);
    if (f->proto != 6)
        v.s = v.p = 0; /* zapret2 reads s and p from TCP flows only */
    sb_printf(out, " n%llu d%llu b%llu s%u p%u", (unsigned long long)v.n, (unsigned long long)v.d,
              (unsigned long long)v.b, v.s, v.p);
}

void xoff_posdebug(const void *xctx, strat_dir dir, const gpkt *p, sbuf *out)
{
    const xpkt_ctx *c = xctx;
    const ct_flow *f = c ? c->f : NULL;
    const ct_side *cli, *srv;
    if (!f || (p->l4 != LAYER_TCP && p->l4 != LAYER_UDP)) {
        sb_puts(out, "posdebug: no track");
        return;
    }
    /* a replayed piece: the sides as they were when it came (nfqws2's
     * tpos of a delayed packet) */
    cli = c->l7 && c->l7->cli ? c->l7->cli : &f->client;
    srv = c->l7 && c->l7->srv ? c->l7->srv : &f->server;
    /* zapret2 picks the sides by the packet's direction (a client) */
    sb_printf(out, "posdebug: %s direct", dir == DIR_IN ? "in" : "out");
    pos_line(f, dir == DIR_IN ? srv : cli, out);
    sb_puts(out, " reverse");
    pos_line(f, dir == DIR_IN ? cli : srv, out);
    sb_printf(out, " payload %zu", p->payload_len);
}
