/*
 * The worker queue of the sharded backends: see wdq.h. The counter and the
 * queue itself are guarded by qlock only (no Win32 atomics), so the module
 * stays plain C11 + libc and the tests can drive it on every platform.
 */
#include "wdq.h"

#include <stdlib.h>
#include <string.h>

int wdq_wake_open(sock_t *rx, sock_t *tx, sbuf *err)
{
    struct sockaddr_in a;
    socklen_t alen = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    *rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    *tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (*rx == SOCK_INVALID || *tx == SOCK_INVALID ||
        bind(*rx, (struct sockaddr *)&a, sizeof(a)) != 0 ||
        getsockname(*rx, (struct sockaddr *)&a, &alen) != 0 ||
        connect(*tx, (struct sockaddr *)&a, sizeof(a)) != 0) {
        if (*rx != SOCK_INVALID)
            plat_sock_close(*rx);
        if (*tx != SOCK_INVALID)
            plat_sock_close(*tx);
        *rx = *tx = SOCK_INVALID;
        sb_printf(err, "wake socket: %s", plat_sock_strerror(plat_sock_err()));
        return -1;
    }
    plat_sock_nonblock(*rx, 1);
    plat_sock_nonblock(*tx, 1);
    return 0;
}

void wdq_wake(sock_t *tx)
{
    char b = 1;
    send(*tx, &b, 1, 0); /* a full buffer already means "wake up" */
}

void wdq_init(wdq *q)
{
    q->head = q->tail = NULL;
    q->cnt = q->qover = 0;
    q->wake_rx = q->wake_tx = SOCK_INVALID;
    plat_mutex_init(&q->qlock);
}

int wdq_open(wdq *q, sbuf *err)
{
    wdq_init(q);
    return wdq_wake_open(&q->wake_rx, &q->wake_tx, err);
}

void wdq_close(wdq *q)
{
    wdq_item *it = q->head;
    while (it) {
        wdq_item *nx = it->next;
        free(it->data);
        free(it);
        it = nx;
    }
    q->head = q->tail = NULL;
    q->cnt = 0;
    if (q->wake_rx != SOCK_INVALID)
        plat_sock_close(q->wake_rx);
    if (q->wake_tx != SOCK_INVALID)
        plat_sock_close(q->wake_tx);
    q->wake_rx = q->wake_tx = SOCK_INVALID;
    plat_mutex_destroy(&q->qlock);
}

int wdq_push(wdq *q, const wd_address *addr, const uint8_t *data, size_t len, unsigned cap)
{
    wdq_item *it;
    plat_mutex_lock(&q->qlock);
    if (q->cnt >= cap) {
        q->qover++; /* under qlock, like every other access */
        plat_mutex_unlock(&q->qlock);
        return 1;
    }
    it = xmalloc(sizeof(*it));
    it->addr = *addr;
    it->data = xmalloc(len);
    memcpy(it->data, data, len);
    it->len = len;
    it->next = NULL;
    if (q->tail)
        q->tail->next = it;
    else
        q->head = it;
    q->tail = it;
    q->cnt++;
    plat_mutex_unlock(&q->qlock);
    wdq_wake(&q->wake_tx);
    return 0;
}

wdq_item *wdq_pop(wdq *q)
{
    wdq_item *it;
    plat_mutex_lock(&q->qlock);
    it = q->head;
    if (!it) {
        plat_mutex_unlock(&q->qlock);
        return NULL;
    }
    q->head = it->next;
    if (!q->head)
        q->tail = NULL;
    q->cnt--;
    plat_mutex_unlock(&q->qlock);
    return it;
}

unsigned wdq_take_overruns(wdq *q)
{
    plat_mutex_lock(&q->qlock);
    unsigned n = q->qover;
    q->qover = 0;
    plat_mutex_unlock(&q->qlock);
    return n;
}
