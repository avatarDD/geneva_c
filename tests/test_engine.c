/* The engine core without a capture: a fake backend records verdicts and
 * injections, so the worker context (stage X1 of --ext) and the
 * extension hooks are tested without NFQUEUE or WinDivert. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "args.h"
#include "engine_int.h"
#include "ext_opt.h"
#include "pkt.h"
#include "strategy.h"
#include "test.h"
#include "util.h"
#include "wdq.h"

/* "base" of golden_pkt.h: TCP 10.0.0.1:40000 -> 10.0.0.2:80 [PA] with an HTTP GET */
static const char base_hex[] =
    "4500005500014000400626a00a0000010a0000029c400050000003e8000007d0701801f67cf70000020405b4"
    "01030307474554202f20485454502f312e310d0a486f73743a206578616d706c652e636f6d0d0a0d0a";

static uint8_t pkt_buf[256];
static size_t pkt_len;

typedef struct {
    int verdicts, accepts, drops, injects, verdict_data, last_worker;
} fake_log;
static fake_log flog;

static int fake_verdict(eng_worker *w, const void *pctx, int accept, const uint8_t *data, size_t len)
{
    flog.verdicts++;
    flog.last_worker = (int)w->id;
    if (accept)
        flog.accepts++;
    else
        flog.drops++;
    if (data)
        flog.verdict_data++;
    return 0;
}

static int fake_inject(eng_worker *w, const void *pctx, const uint8_t *data, size_t len)
{
    flog.injects++;
    flog.last_worker = (int)w->id;
    return 0;
}

static const backend fake_backend = {
    "fake", sizeof(uint32_t), NULL, NULL, NULL, NULL, NULL, fake_verdict, fake_inject, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
    0,
};

static void load_base(void)
{
    long n = hex_decode(base_hex, pkt_buf, sizeof(pkt_buf));
    CHECK(n > 0);
    pkt_len = n > 0 ? (size_t)n : 0;
}

static void setup(engine *e, engine_opts *o, const char *strategy_text, unsigned nw)
{
    sbuf err;
    engine_opts_default(o);
    memset(e, 0, sizeof(*e));
    e->o = o;
    e->be = &fake_backend;
    plat_mutex_init(&e->lock);
    sb_init(&err);
    e->st = strategy_text ? strategy_parse(strategy_text, &err) : NULL;
    CHECK(!strategy_text || e->st);
    CHECK_INT(engine_workers_init(e, nw, &err), 0);
    sb_free(&err);
    memset(&flog, 0, sizeof(flog));
    load_base();
}

static void teardown(engine *e)
{
    engine_workers_free(e);
    strategy_free(e->st);
    plat_mutex_destroy(&e->lock);
}

static void test_worker_path(void)
{
    engine e;
    engine_opts o;
    uint32_t id = 7;
    counters c;
    size_t pending;

    t_current = "engine worker: duplicate";
    setup(&e, &o, "[TCP:flags:PA]-duplicate-| \\/", 1);
    engine_packet(&e.w[0], pkt_buf, pkt_len, DIR_OUT, &id);
    CHECK_INT(flog.accepts, 1);
    CHECK_INT(flog.verdict_data, 0); /* the first copy is the original: exact verdict */
    CHECK_INT(flog.injects, 1);
    CHECK_INT(e.w[0].c.pkts_out, 1);
    CHECK_INT(e.w[0].c.triggered, 1);
    CHECK_INT(e.w[0].c.injected, 1);
    teardown(&e);

    t_current = "engine worker: drop and pass";
    setup(&e, &o, "[TCP:flags:PA]-drop-| \\/", 1);
    engine_packet(&e.w[0], pkt_buf, pkt_len, DIR_OUT, &id);
    CHECK_INT(flog.drops, 1);
    CHECK_INT(e.w[0].c.dropped, 1);
    engine_packet(&e.w[0], pkt_buf, pkt_len, DIR_IN, &id); /* no inbound tree: passes */
    CHECK_INT(flog.accepts, 1);
    CHECK_INT(e.w[0].c.pkts_in, 1);
    e.paused = 1;
    engine_packet(&e.w[0], pkt_buf, pkt_len, DIR_OUT, &id);
    CHECK_INT(flog.accepts, 2);
    CHECK_INT(e.w[0].c.dropped, 1);
    teardown(&e);

    t_current = "engine worker: delayed packets";
    setup(&e, &o, "[TCP:flags:PA]-sleep{30}-| \\/", 1);
    engine_packet(&e.w[0], pkt_buf, pkt_len, DIR_OUT, &id);
    CHECK_INT(flog.verdicts, 0); /* held */
    CHECK_INT(e.w[0].ndl, 1);
    engine_counters(&e, &c, &pending);
    CHECK_INT(pending, 1);
    CHECK_INT(c.delayed, 1);
    engine_run_timers(&e, 0); /* not due yet */
    CHECK_INT(flog.verdicts, 0);
    engine_run_timers(&e, 1);
    CHECK_INT(flog.accepts, 1);
    CHECK_INT(e.w[0].ndl, 0);
    /* a held packet when the engine stops is dropped by free, not sent */
    engine_packet(&e.w[0], pkt_buf, pkt_len, DIR_OUT, &id);
    teardown(&e);
    CHECK_INT(flog.verdicts, 1);

    t_current = "engine workers: counters add up";
    setup(&e, &o, "[TCP:flags:PA]-duplicate-| \\/", 3);
    engine_packet(&e.w[0], pkt_buf, pkt_len, DIR_OUT, &id);
    engine_packet(&e.w[2], pkt_buf, pkt_len, DIR_OUT, &id);
    CHECK_INT(flog.last_worker, 2); /* the backend answers through the packet's worker */
    engine_packet(&e.w[2], pkt_buf, pkt_len, DIR_IN, &id);
    engine_counters(&e, &c, &pending);
    CHECK_INT(c.pkts_out, 2);
    CHECK_INT(c.pkts_in, 1);
    CHECK_INT(c.injected, 2);
    CHECK_INT(e.w[1].c.pkts_out, 0);
    teardown(&e);

    t_current = "engine worker: parse error";
    setup(&e, &o, "\\/", 1);
    engine_packet(&e.w[0], (const uint8_t *)"\x45\x00", 2, DIR_OUT, &id);
    CHECK_INT(flog.accepts, 1);
    CHECK_INT(e.w[0].c.parse_errors, 1);
    teardown(&e);
}

/* ---- engine_shard: the worker a packet belongs to (X10a) ------------------- */

static void put16(uint8_t *d, uint16_t v)
{
    d[0] = (uint8_t)(v >> 8);
    d[1] = (uint8_t)v;
}

/* IPv4 TCP, 40 bytes: src -> dst, sport -> dport, SYN. */
static size_t mk_v4_tcp(uint8_t *out, const uint8_t *src, const uint8_t *dst, uint16_t sport, uint16_t dport)
{
    memset(out, 0, 40);
    out[0] = 0x45;
    put16(out + 2, 40);      /* total length */
    put16(out + 6, 0x4000);  /* DF */
    out[8] = 64;
    out[9] = 6;              /* TCP */
    memcpy(out + 12, src, 4);
    memcpy(out + 16, dst, 4);
    put16(out + 20, sport);
    put16(out + 22, dport);
    out[32] = 0x50;          /* data offset 5 */
    out[33] = 0x02;          /* SYN */
    return 40;
}

/* IPv6 TCP, 60 bytes. */
static size_t mk_v6_tcp(uint8_t *out, const uint8_t *src, const uint8_t *dst, uint16_t sport, uint16_t dport)
{
    memset(out, 0, 60);
    out[0] = 0x60;
    put16(out + 4, 20);      /* payload length */
    out[6] = 6;              /* next header: TCP */
    out[7] = 64;
    memcpy(out + 8, src, 16);
    memcpy(out + 24, dst, 16);
    put16(out + 40, sport);
    put16(out + 42, dport);
    out[52] = 0x50;
    out[53] = 0x02;
    return 60;
}

/* IPv4 ICMP, 28 bytes: no ports (the address-only fallback). */
static size_t mk_v4_icmp(uint8_t *out, const uint8_t *src, const uint8_t *dst)
{
    memset(out, 0, 28);
    out[0] = 0x45;
    put16(out + 2, 28);
    out[8] = 64;
    out[9] = 1;
    memcpy(out + 12, src, 4);
    memcpy(out + 16, dst, 4);
    out[20] = 8;             /* echo request */
    return 28;
}

/* IPv4 fragment with a nonzero offset: the payload holds no ports. */
static size_t mk_v4_frag(uint8_t *out, const uint8_t *src, const uint8_t *dst)
{
    memset(out, 0, 28);
    out[0] = 0x45;
    put16(out + 2, 28);
    put16(out + 6, 0x2000 | 185); /* MF, offset 23 */
    out[8] = 64;
    out[9] = 6;
    memcpy(out + 12, src, 4);
    memcpy(out + 16, dst, 4);
    return 28;
}

static void test_shard(void)
{
    uint8_t a4[4] = { 10, 0, 0, 1 }, b4[4] = { 10, 0, 0, 2 };
    uint8_t a6[16], b6[16];
    uint8_t fwd[64], rev[64];
    int distinct[8];
    size_t nf, nr;
    unsigned s;
    int ndist;

    t_current = "engine shard: v4 and v6, both directions";
    memset(a6, 0, sizeof(a6));
    a6[15] = 1;
    memset(b6, 0, sizeof(b6));
    b6[15] = 2;

    nf = mk_v4_tcp(fwd, a4, b4, 40000, 80);
    nr = mk_v4_tcp(rev, b4, a4, 80, 40000);
    s = engine_shard(fwd, nf, 8);
    CHECK(s < 8);
    CHECK_INT(engine_shard(rev, nr, 8), (int)s); /* the reply: the same shard */
    CHECK_INT(engine_shard(fwd, nf, 1), 0);      /* one worker: always 0 */

    nf = mk_v6_tcp(fwd, a6, b6, 40000, 80);
    nr = mk_v6_tcp(rev, b6, a6, 80, 40000);
    s = engine_shard(fwd, nf, 8);
    CHECK(s < 8);
    CHECK_INT(engine_shard(rev, nr, 8), (int)s);

    t_current = "engine shard: ICMP and fragments, addresses only";
    nf = mk_v4_icmp(fwd, a4, b4);
    nr = mk_v4_icmp(rev, b4, a4);
    s = engine_shard(fwd, nf, 8);
    CHECK(s < 8);
    CHECK_INT(engine_shard(rev, nr, 8), (int)s);

    /* A continuation fragment carries no L4 ports, so such fragments hash
     * by address only, like the kernel's RSS: both directions still meet. */
    nf = mk_v4_frag(fwd, a4, b4);
    nr = mk_v4_frag(rev, b4, a4);
    s = engine_shard(fwd, nf, 8);
    CHECK(s < 8);
    CHECK_INT(engine_shard(rev, nr, 8), (int)s);

    t_current = "engine shard: unparseable packets, spread over workers";
    CHECK_INT(engine_shard((const uint8_t *)"\x45\x00", 2, 8), 0); /* too short */
    CHECK_INT(engine_shard(fwd, 0, 8), 0);                         /* empty */
    CHECK_INT(engine_shard((const uint8_t *)"\x50\x00\x00", 3, 8), 0); /* not IP */

    memset(distinct, 0, sizeof(distinct));
    ndist = 0;
    for (uint16_t port = 40000; port < 40032; port++) {
        nf = mk_v4_tcp(fwd, a4, b4, port, 80);
        s = engine_shard(fwd, nf, 8);
        CHECK(s < 8);
        if (!distinct[s]) {
            distinct[s] = 1;
            ndist++;
        }
    }
    CHECK(ndist == 8); /* the 32 ports land on every shard: the hash is well mixed */
}

/* ---- the light parse against the real parser ------------------------------- */

/* A frozen copy of engine.c's helpers: the corpus pins engine_shard's light
 * header walk against pkt_parse, so a drift between the two shows up as a
 * failing index instead of a wrong shard on a router. */
static uint32_t ref_shard_hash(const uint8_t *b, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++)
        h = (h ^ b[i]) * 16777619u;
    return h ^ (h >> 15);
}

static uint32_t ref_shard_endpoint(const uint8_t *addr, size_t alen, uint16_t port)
{
    uint8_t b[18];
    memcpy(b, addr, alen);
    b[alen] = (uint8_t)(port >> 8);
    b[alen + 1] = (uint8_t)port;
    return ref_shard_hash(b, alen + 2);
}

static unsigned shard_ref(const uint8_t *data, size_t len, unsigned n)
{
    gpkt *p;
    size_t alen;
    uint32_t a, b;

    if (n <= 1)
        return 0;
    p = pkt_parse(data, len);
    if (!p)
        return 0;
    alen = p->ipver == 6 ? 16 : 4;
    if (p->l4 == LAYER_TCP || p->l4 == LAYER_UDP) {
        a = ref_shard_endpoint(p->src, alen, p->sport);
        b = ref_shard_endpoint(p->dst, alen, p->dport);
    } else {
        a = ref_shard_endpoint(p->src, alen, 0);
        b = ref_shard_endpoint(p->dst, alen, 0);
    }
    pkt_free(p);
    return (unsigned)((a ^ b) % n);
}

#define CHECK_SHARD(buf, len) \
    do { \
        CHECK_INT(engine_shard(buf, len, 8), (int)shard_ref(buf, len, 8)); \
        CHECK_INT(engine_shard(buf, len, 1), 0); \
    } while (0)

/* IPv4 with options (ihl 6): the ports sit past the extended header. */
static size_t mk_v4_opts_tcp(uint8_t *out, const uint8_t *src, const uint8_t *dst)
{
    memset(out, 0, 44);
    out[0] = 0x46;
    put16(out + 2, 44);
    out[8] = 64;
    out[9] = 6;
    memcpy(out + 12, src, 4);
    memcpy(out + 16, dst, 4);
    put16(out + 24, 40000);
    put16(out + 26, 80);
    out[36] = 0x50; /* data offset 5 */
    return 44;
}

/* IPv4 TCP truncated before the L4 header is complete: no ports. */
static size_t mk_v4_trunc(uint8_t *out, const uint8_t *src, const uint8_t *dst)
{
    memset(out, 0, 32);
    out[0] = 0x45;
    put16(out + 2, 44); /* claims more than the buffer holds */
    out[8] = 64;
    out[9] = 6;
    memcpy(out + 12, src, 4);
    memcpy(out + 16, dst, 4);
    return 32; /* end clamps to len, n = 12 < 20 */
}

/* IPv4 TCP claiming data offset 4: the header is short, no ports. */
static size_t mk_v4_dofs4(uint8_t *out, const uint8_t *src, const uint8_t *dst)
{
    memset(out, 0, 40);
    out[0] = 0x45;
    put16(out + 2, 40);
    out[8] = 64;
    out[9] = 6;
    memcpy(out + 12, src, 4);
    memcpy(out + 16, dst, 4);
    out[32] = 0x40; /* data offset 4 */
    return 40;
}

/* IPv4 GRE: a protocol without ports. */
static size_t mk_v4_gre(uint8_t *out, const uint8_t *src, const uint8_t *dst)
{
    memset(out, 0, 28);
    out[0] = 0x45;
    put16(out + 2, 28);
    out[8] = 64;
    out[9] = 47;
    memcpy(out + 12, src, 4);
    memcpy(out + 16, dst, 4);
    return 28;
}

/* IPv4 first fragment (MF, offset 0) carrying UDP ports. */
static size_t mk_v4_frag0(uint8_t *out, const uint8_t *src, const uint8_t *dst)
{
    memset(out, 0, 28);
    out[0] = 0x45;
    put16(out + 2, 28);
    put16(out + 6, 0x2000); /* MF, offset 0: not a continuation */
    out[8] = 64;
    out[9] = 17;
    memcpy(out + 12, src, 4);
    memcpy(out + 16, dst, 4);
    put16(out + 20, 40000);
    put16(out + 22, 80);
    return 28;
}

/* IPv6 with a hop-by-hop header and a fragment header: the continuation is
 * marked, so no ports even though a TCP header follows. */
static size_t mk_v6_ext_frag(uint8_t *out, const uint8_t *src, const uint8_t *dst)
{
    memset(out, 0, 76);
    out[0] = 0x60;
    put16(out + 4, 36); /* payload: hbh 8 + frag 8 + TCP 20 */
    memcpy(out + 8, src, 16);
    memcpy(out + 24, dst, 16);
    out[40] = 44; /* next: fragment header */
    out[41] = 0;  /* hbh length 8 */
    out[48] = 6;  /* next: TCP */
    put16(out + 50, 0x20); /* fragment residue: a continuation */
    put16(out + 56, 40000);
    put16(out + 58, 80);
    out[68] = 0x50; /* data offset 5 */
    return 76;
}

/* IPv6 truncated before the L4 header is complete: no ports. */
static size_t mk_v6_trunc(uint8_t *out, const uint8_t *src, const uint8_t *dst)
{
    memset(out, 0, 48);
    out[0] = 0x60;
    put16(out + 4, 28); /* payload longer than the buffer holds */
    memcpy(out + 8, src, 16);
    memcpy(out + 24, dst, 16);
    out[6] = 6;
    return 48; /* end clamps to len, n = 8 < 20 */
}

/* IPv6 ICMPv6: a protocol without ports. */
static size_t mk_v6_icmp(uint8_t *out, const uint8_t *src, const uint8_t *dst)
{
    memset(out, 0, 60);
    out[0] = 0x60;
    put16(out + 4, 20);
    memcpy(out + 8, src, 16);
    memcpy(out + 24, dst, 16);
    out[6] = 58;
    return 60;
}

static void test_shard_corpus(void)
{
    uint8_t a4[4] = { 10, 0, 0, 1 }, b4[4] = { 10, 0, 0, 2 };
    uint8_t a6[16], b6[16];
    uint8_t fwd[128], rev[128];
    size_t nf, nr;

    t_current = "engine shard: the light parse matches pkt_parse";
    memset(a6, 0, sizeof(a6));
    a6[15] = 1;
    memset(b6, 0, sizeof(b6));
    b6[15] = 2;

    nf = mk_v4_tcp(fwd, a4, b4, 40000, 80);
    CHECK_SHARD(fwd, nf);
    nr = mk_v4_tcp(rev, b4, a4, 80, 40000);
    CHECK_SHARD(rev, nr);
    nf = mk_v4_opts_tcp(fwd, a4, b4);
    CHECK_SHARD(fwd, nf);
    nf = mk_v4_trunc(fwd, a4, b4);
    CHECK_SHARD(fwd, nf);
    nf = mk_v4_dofs4(fwd, a4, b4);
    CHECK_SHARD(fwd, nf);
    nf = mk_v4_gre(fwd, a4, b4);
    CHECK_SHARD(fwd, nf);
    nf = mk_v4_frag0(fwd, a4, b4);
    CHECK_SHARD(fwd, nf);
    nf = mk_v4_frag(fwd, a4, b4);
    CHECK_SHARD(fwd, nf);
    nf = mk_v4_icmp(fwd, a4, b4);
    CHECK_SHARD(fwd, nf);
    nf = mk_v6_tcp(fwd, a6, b6, 40000, 80);
    CHECK_SHARD(fwd, nf);
    nr = mk_v6_tcp(rev, b6, a6, 80, 40000);
    CHECK_SHARD(rev, nr);
    nf = mk_v6_ext_frag(fwd, a6, b6);
    CHECK_SHARD(fwd, nf);
    nf = mk_v6_trunc(fwd, a6, b6);
    CHECK_SHARD(fwd, nf);
    nf = mk_v6_icmp(fwd, a6, b6);
    CHECK_SHARD(fwd, nf);
    CHECK_SHARD((const uint8_t *)"\x45\x00", 2);     /* too short */
    CHECK_SHARD(fwd, 0);                             /* empty */
    CHECK_SHARD((const uint8_t *)"\x50\x00\x00", 3); /* not IP */
}

/* ---- --ext-workers: engine_run with worker threads ------------------------ */

#if GENEVA_EXT
#include "ext/ext.h"
#endif

#define TW_N 4      /* workers */
#define TW_PKTS 400 /* packets per worker */

/* each worker's wake pair: one datagram carries the worker's packet count.
 * Per-packet datagrams would overflow the loopback UDP queue (the default
 * rmem, ~212 KiB, holds ~221 of them) and drop the tail silently. */
static sock_t tw_rx[TW_N], tw_tx[TW_N];
static int tw_acc[TW_N], tw_inj[TW_N], tw_wrong[TW_N]; /* written by worker i only */
static volatile int tw_done, tw_stop;
static volatile int tw_fail; /* the worker whose ready read fails, -1: none */

static int tw_open(engine *e, sbuf *err) { return 0; }
static void tw_nop(engine *e) {}
static size_t tw_pollfds(engine *e, plat_pollfd *fds, size_t max) { return 0; }
static int tw_ready(engine *e, const plat_pollfd *fds, size_t n) { return 0; }

static int tw_verdict(eng_worker *w, const void *pctx, int accept, const uint8_t *data, size_t len)
{
    uint32_t id;
    memcpy(&id, pctx, sizeof(id));
    if (id != w->id)
        tw_wrong[w->id]++;
    if (accept)
        tw_acc[w->id]++;
    if (atomic_fetch_add_int(&tw_done, 1) + 1 == TW_N * TW_PKTS)
        atomic_store_int(&tw_stop, 1);
    return 0;
}

static int tw_inject(eng_worker *w, const void *pctx, const uint8_t *data, size_t len)
{
    tw_inj[w->id]++;
    return 0;
}

/* one bound loopback UDP pair per worker, the shared queue helper (X10a) */
static int tw_wake_open(sock_t *rx, sock_t *tx)
{
    sbuf err;
    sb_init(&err);
    int rc = wdq_wake_open(rx, tx, &err);
    sb_free(&err);
    return rc;
}

static sock_t tw_fd(eng_worker *w) { return tw_rx[w->id]; }

static int tw_worker_ready(eng_worker *w)
{
    /* the datagram is a count: run that many packets, then idle on poll */
    uint32_t n = 0, id = w->id;
    while (recv(tw_rx[w->id], (char *)&n, sizeof(n), 0) == (int)sizeof(n))
        for (uint32_t k = 0; k < n; k++)
            engine_packet(w, pkt_buf, pkt_len, DIR_OUT, &id);
    return (int)w->id == tw_fail ? -1 : 0;
}

static const backend tw_backend = {
    "threads", sizeof(uint32_t), tw_open, tw_nop, tw_nop, tw_pollfds, tw_ready, tw_verdict, tw_inject, 0,
    NULL, NULL, NULL, NULL, NULL, tw_fd, tw_worker_ready, NULL,
    0,
};

#define TW_STRATEGY "[TCP:flags:PA]-duplicate(tamper{TCP:seq:corrupt},sleep{5})-| \\/"

/* ext: the --ext command line (NULL: without), with_inj: whether the
 * packets get the strategy */
static void test_threads(const char *name, const char **ext, int with_inj)
{
    engine_opts o;
    int acc = 0, inj = 0, wrong = 0, busy = 0;

    t_current = name;
    load_base();
    memset(tw_acc, 0, sizeof(tw_acc));
    memset(tw_inj, 0, sizeof(tw_inj));
    memset(tw_wrong, 0, sizeof(tw_wrong));
    tw_done = tw_stop = 0;
    tw_fail = -1;
    for (int i = 0; i < TW_N; i++) {
        uint32_t n = TW_PKTS;
        CHECK_INT(tw_wake_open(&tw_rx[i], &tw_tx[i]), 0);
        CHECK(send(tw_tx[i], (char *)&n, sizeof(n), 0) > 0);
    }
    engine_opts_default(&o);
    o.apply_fw = 0;
    o.embedded = 1;
    o.stop = &tw_stop;
    o.duration = 30; /* a hang fails the checks below, not the run */
    o.workers = TW_N;
    o.backend = &tw_backend;
    /* the delayed copies go out from the workers' own timers */
    o.strategy = TW_STRATEGY;
#if GENEVA_EXT
    if (ext) {
        static const optdef defs[] = {{"strategy", 's', 1, "S", ""}, EXT_OPT, EXT_PROFILE_OPTS,
                                      {NULL, 0, 0, NULL, NULL}};
        args_t a;
        char err[128];
        int argc = 0;
        while (ext[argc])
            argc++;
        CHECK_INT(args_parse(&a, argc, (char **)ext, defs, err, sizeof(err)), 0);
        CHECK_INT(ext_parse_args(&a, "test"), 0);
        args_free(&a);
        o.ext = ext_engine_hooks();
        o.strategy = "\\/";
    }
#endif
    CHECK_INT(engine_run(&o), 0);
#if GENEVA_EXT
    if (ext)
        ext_deactivate();
#endif
    for (int i = 0; i < TW_N; i++) {
        acc += tw_acc[i], inj += tw_inj[i], wrong += tw_wrong[i];
        busy += tw_acc[i] == TW_PKTS;
        plat_sock_close(tw_rx[i]);
        plat_sock_close(tw_tx[i]);
    }
    CHECK_INT(acc, TW_N * TW_PKTS);
    CHECK_INT(busy, TW_N); /* every worker its own packets, */
    CHECK_INT(wrong, 0);   /* answered through itself */
    CHECK_INT(inj, with_inj ? TW_N * TW_PKTS : 0);
}

/* a worker whose ready read fails: the engine must stop on it (wfail) */
static void test_threads_fail(void)
{
    engine_opts o;

    t_current = "engine workers: a failed queue";
    load_base();
    memset(tw_acc, 0, sizeof(tw_acc));
    memset(tw_inj, 0, sizeof(tw_inj));
    memset(tw_wrong, 0, sizeof(tw_wrong));
    tw_done = tw_stop = 0;
    tw_fail = 2; /* worker 2's first ready fails; the others stay idle */
    for (int i = 0; i < TW_N; i++) {
        uint32_t n = TW_PKTS;
        CHECK_INT(tw_wake_open(&tw_rx[i], &tw_tx[i]), 0);
        if (i == 2)
            CHECK(send(tw_tx[i], (char *)&n, sizeof(n), 0) > 0);
    }
    engine_opts_default(&o);
    o.apply_fw = 0;
    o.embedded = 1;
    o.stop = &tw_stop;
    o.duration = 30; /* a hang fails the checks below, not the run */
    o.workers = TW_N;
    o.backend = &tw_backend;
    o.strategy = "\\/";
    CHECK_INT(engine_run(&o), 1); /* EXIT_FAIL: the worker's queue failed */
    tw_fail = -1;
    for (int i = 0; i < TW_N; i++) {
        plat_sock_close(tw_rx[i]);
        plat_sock_close(tw_tx[i]);
    }
}

/* ---- extension hooks ----------------------------------------------------- */

static int hk_opened, hk_closed, hk_packets, hk_verdict, hk_fail_open;

static int hk_open(eng_worker *w, sbuf *err)
{
    CHECK(w->e != NULL); /* every worker is complete before the first open */
    if (hk_fail_open && w->id == 1) {
        sb_puts(err, "no state for worker 1");
        return -1;
    }
    hk_opened++;
    w->x = xcalloc(1, 16);
    return 0;
}

static void hk_close(eng_worker *w)
{
    CHECK(w->e != NULL && w->x != NULL); /* only opened workers are closed */
    hk_closed++;
    free(w->x);
    w->x = NULL;
}

static int hk_packet(eng_worker *w, strategy **st, gpkt *p, strat_dir dir, const uint8_t *data, size_t len, const void *pctx)
{
    (void)st;
    CHECK(w->x != NULL);
    hk_packets++;
    if (hk_verdict == 1) {
        engine_verdict(w, pctx, 0, NULL, 0, 0);
        return 1;
    }
    if (hk_verdict == 2) {
        engine_inject(w, pctx, data, len);
        engine_verdict(w, pctx, 1, data, len, 0);
        return 1;
    }
    return 0;
}

static const ext_hooks hooks = {hk_open, hk_close, hk_packet, NULL, NULL, NULL, NULL};

static void test_hooks(void)
{
    engine e;
    engine_opts o;
    uint32_t id = 1;
    sbuf err;

    t_current = "engine ext hooks";
    hk_opened = hk_closed = hk_packets = hk_verdict = hk_fail_open = 0;
    engine_opts_default(&o);
    CHECK(o.ext == NULL); /* without --ext the engine has no hooks */
    setup(&e, &o, "[TCP:flags:PA]-duplicate-| \\/", 1);
    teardown(&e);
    CHECK_INT(hk_opened, 0);

    memset(&e, 0, sizeof(e));
    engine_opts_default(&o);
    o.ext = &hooks;
    e.o = &o;
    e.be = &fake_backend;
    sb_init(&err);
    e.st = strategy_parse("[TCP:flags:PA]-duplicate-| \\/", &err);
    CHECK_INT(engine_workers_init(&e, 2, &err), 0);
    CHECK_INT(hk_opened, 2);
    memset(&flog, 0, sizeof(flog));
    load_base();
    engine_packet(&e.w[1], pkt_buf, pkt_len, DIR_OUT, &id);
    CHECK_INT(hk_packets, 1);
    CHECK_INT(flog.injects, 1); /* the hook went on to the strategy */
    hk_verdict = 1;
    engine_packet(&e.w[1], pkt_buf, pkt_len, DIR_OUT, &id);
    CHECK_INT(hk_packets, 2);
    CHECK_INT(flog.drops, 1);
    CHECK_INT(flog.injects, 1); /* the strategy did not run */
    CHECK_INT(e.w[1].c.dropped, 1); /* counted as the strategy path counts */
    hk_verdict = 2;
    engine_packet(&e.w[1], pkt_buf, pkt_len, DIR_OUT, &id);
    CHECK_INT(flog.injects, 2);
    CHECK_INT(flog.accepts, 2);
    CHECK_INT(flog.verdict_data, 0); /* unmodified: an exact verdict */
    CHECK_INT(e.w[1].c.injected, 2);
    CHECK_INT(e.w[1].c.accepted, 2);
    CHECK_INT(e.w[1].c.modified, 0);
    /* paused: the hook still sees the packet */
    hk_verdict = 0;
    e.paused = 1;
    engine_packet(&e.w[1], pkt_buf, pkt_len, DIR_OUT, &id);
    CHECK_INT(hk_packets, 4);
    CHECK_INT(flog.injects, 2);
    e.paused = 0;
    engine_workers_free(&e);
    CHECK_INT(hk_closed, 2);

    /* a worker that fails to open: the error comes back, all is freed */
    hk_opened = hk_closed = 0;
    hk_fail_open = 1;
    sb_reset(&err);
    CHECK_INT(engine_workers_init(&e, 3, &err), -1);
    CHECK_STR(err.data, "no state for worker 1");
    engine_workers_free(&e);
    CHECK_INT(hk_closed, hk_opened);
    strategy_free(e.st);
    sb_free(&err);
}

void suite_engine(void)
{
    test_worker_path();
    test_shard();
    test_shard_corpus();
    test_threads("engine workers: threads", NULL, 1);
    test_threads_fail();
#if GENEVA_EXT
    {
        /* the hooks share the lists (a read lock); profile 2 has its own
         * strategy (each worker a copy of it), */
        const char *v1[] = {"--ext", "--filter-tcp", "443", "--new", "--filter-tcp", "80", "-s", TW_STRATEGY, NULL};
        /* the autolist takes them one by one (the write lock); the host is
         * not in it: no strategy */
        char f[96];
        snprintf(f, sizeof(f), "geneva-test-tw-%d.txt", plat_getpid());
        remove(f);
        {
            const char *v2[] = {"--ext", "--filter-tcp", "443", "--new", "--filter-tcp", "80", "--hostlist-auto", f,
                                "-s", TW_STRATEGY, NULL};
            test_threads("engine workers: threads, --ext", v1, 1);
            test_threads("engine workers: threads, --ext with an autolist", v2, 0);
        }
        remove(f);
    }
#endif
    test_hooks();
}
