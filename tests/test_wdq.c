/* The worker queue (X10a): push, pop, the overflow counter and the wake
 * byte, on every platform. */
#include <stdlib.h>
#include <string.h>

#include "test.h"
#include "util.h"
#include "wdq.h"

#define TQ_CAP 4u

static void tq_open(wdq *q)
{
    sbuf err;
    memset(q, 0, sizeof(*q));
    sb_init(&err);
    CHECK_INT(wdq_open(q, &err), 0);
    sb_free(&err);
}

static void tq_push(wdq *q, unsigned seed)
{
    uint8_t p = (uint8_t)seed;
    wd_address a;
    memset(&a, 0, sizeof(a));
    a.bits = seed;
    CHECK_INT(wdq_push(q, &a, &p, 1, TQ_CAP), 0);
}

static void test_queue(void)
{
    wdq q;
    wdq_item *it;
    char b[16];

    t_current = "wdq: push, pop, overflow, wake";
    tq_open(&q);
    for (unsigned i = 1; i <= TQ_CAP; i++)
        tq_push(&q, i);
    /* full: the next packet is reported as an overflow and stays out */
    {
        uint8_t p = 9;
        wd_address a;
        memset(&a, 0, sizeof(a));
        a.bits = 9;
        CHECK_INT(wdq_push(&q, &a, &p, 1, TQ_CAP), 1);
    }
    CHECK_INT(wdq_take_overruns(&q), 1);
    CHECK_INT(wdq_take_overruns(&q), 0); /* taken once */

    /* the wake byte is there for the worker's poll: loopback delivery is
     * asynchronous (seen on FreeBSD), so wait for it instead of a bare recv */
    {
        plat_pollfd p;
        int got = 0;
        p.fd = q.wake_rx;
        p.events = POLLIN;
        p.revents = 0;
        for (int i = 0; i < 100 && !got; i++) {
            if (plat_poll(&p, 1, 20) > 0 && (p.revents & POLLIN) &&
                recv(q.wake_rx, b, sizeof(b), 0) >= 1)
                got = 1;
            p.revents = 0;
        }
        CHECK(got);
    }

    /* FIFO out, in order */
    for (unsigned i = 1; i <= TQ_CAP; i++) {
        it = wdq_pop(&q);
        CHECK(it != NULL);
        if (!it)
            continue;
        CHECK_INT(it->len, 1);
        CHECK_INT(it->data[0], (int)i);
        CHECK_INT(it->addr.bits, (int)i);
        free(it->data);
        free(it);
    }
    CHECK(wdq_pop(&q) == NULL);
    wdq_close(&q);
}

static void test_close_frees(void)
{
    wdq q;
    t_current = "wdq: close frees what the queue still holds";
    tq_open(&q);
    tq_push(&q, 1);
    tq_push(&q, 2);
    wdq_close(&q); /* no pop: the entries must be freed */
}

static void test_close_unopened(void)
{
    wdq q;
    t_current = "wdq: an initialised but never opened entry closes safely";
    memset(&q, 0, sizeof(q));
    wdq_init(&q);
    wdq_close(&q); /* no open: the sockets are INVALID, the lock real */
}

static void test_cap_zero(void)
{
    wdq q;
    sbuf err;
    uint8_t p = 1;
    wd_address a;
    t_current = "wdq: a cap of zero overflows at once";
    memset(&q, 0, sizeof(q));
    sb_init(&err);
    CHECK_INT(wdq_open(&q, &err), 0);
    sb_free(&err);
    memset(&a, 0, sizeof(a));
    a.bits = 1;
    CHECK_INT(wdq_push(&q, &a, &p, 1, 0), 1); /* cnt >= 0 always */
    CHECK_INT(wdq_take_overruns(&q), 1);
    CHECK(wdq_pop(&q) == NULL);
    wdq_close(&q);
}

void suite_wdq(void)
{
    test_queue();
    test_close_frees();
    test_close_unopened();
    test_cap_zero();
}
