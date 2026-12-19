/*
 * The worker queue of the sharded backends (--ext-workers): a lock-protected
 * linked list, an overflow counter and a loopback UDP wake pair. Portable on
 * purpose (no WinDivert here), so the tests drive it directly.
 */
#ifndef GENEVA_WDQ_H
#define GENEVA_WDQ_H

#include <stddef.h>
#include <stdint.h>

#include "plat.h"
#include "util.h" /* sbuf, xmalloc */

/* WINDIVERT_ADDRESS (WinDivert 2.x, 80 bytes): the capture address of a
 * packet, kept verbatim in every queue entry. The bitfield word is handled
 * by hand so the layout does not depend on the compiler's bitfield rules. */
typedef struct {
    int64_t timestamp;
    uint32_t bits;
    uint32_t reserved2;
    union {
        struct {
            uint32_t if_idx, sub_if_idx;
        } network;
        uint8_t reserved3[64];
    } u;
} wd_address;

typedef struct wdq_item {
    struct wdq_item *next;
    wd_address addr;
    uint8_t *data; /* the packet's own copy: the receiver's buffer moves on */
    size_t len;
} wdq_item;

typedef struct wdq {
    wdq_item *head, *tail;
    unsigned cnt;
    plat_mutex_t qlock;      /* the receiver pushes, the worker pops */
    unsigned qover;          /* the queue was full (guarded by qlock) */
    sock_t wake_rx, wake_tx; /* the worker's wake pair */
} wdq;

/* A connected loopback UDP pair: one side sends a byte to wake the other's
 * poll (the main loop for the receiver's news, a worker for its packets).
 * Closes both sockets on failure. */
int wdq_wake_open(sock_t *rx, sock_t *tx, sbuf *err);
/* One byte to the poll; a full buffer already means "wake up". */
void wdq_wake(sock_t *tx);

/* Makes every field valid: empty queue, sockets INVALID, lock initialised.
 * Call it for every entry before any open can fail, so a failed run can
 * still close and destroy all of them. */
void wdq_init(wdq *q);
/* Initialises the entry and opens its wake pair. On failure the pair is
 * closed and left INVALID; the entry stays valid for wdq_close. */
int wdq_open(wdq *q, sbuf *err);
/* Frees the entries, closes the pair, destroys the lock. */
void wdq_close(wdq *q);
/* Queues the packet under qlock. Returns 1 when the queue is full and the
 * packet stayed out (qover counts it; the caller sends it on itself). */
int wdq_push(wdq *q, const wd_address *addr, const uint8_t *data, size_t len, unsigned cap);
/* Unlinks the head entry (the caller frees it); NULL when empty. */
wdq_item *wdq_pop(wdq *q);
/* Takes the overflow count and resets it (under qlock). */
unsigned wdq_take_overruns(wdq *q);

#endif
