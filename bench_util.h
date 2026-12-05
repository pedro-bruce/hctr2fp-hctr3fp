#ifndef BENCH_UTIL_H
#define BENCH_UTIL_H

#define _GNU_SOURCE
#include "base_r.h"
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static volatile uint64_t sink __attribute__((unused)); /* avoids compiler eliminating work */

static uint64_t rs __attribute__((unused)) = 0x9E3779B97F4A7C15ULL;
static __attribute__((unused)) uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static __attribute__((unused)) u128 rnd128(void) { return ((u128)rnd() << 64) | rnd(); }

static __attribute__((unused)) double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static __attribute__((unused)) int cmp_d(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

typedef int (*op_fn)(void *);

static __attribute__((unused)) double run_iters(op_fn f, void *c, size_t iters)
{
    double t0 = now_s();
    for (size_t i = 0; i < iters; i++) f(c);
    return now_s() - t0;
}

static __attribute__((unused)) void measure(op_fn f, void *c, double min_s, int samples, double *med_ns, double *min_ns)
{
    run_iters(f, c, 3); /* warm-up */
    size_t iters = 1;
    for (;;) {
        double t = run_iters(f, c, iters);
        if (t >= min_s || iters >= ((size_t)1 << 28)) break;
        iters = (t < min_s / 16) ? iters * 8 : iters * 2;
    }
    double s[64];
    if (samples > 64) samples = 64;
    for (int i = 0; i < samples; i++) s[i] = run_iters(f, c, iters) * 1e9 / (double)iters;
    qsort(s, (size_t)samples, sizeof *s, cmp_d);
    *med_ns = s[samples / 2];
    *min_ns = s[0];
}

static size_t g_live __attribute__((unused)), g_peak __attribute__((unused)), g_allocs __attribute__((unused));
static int have_counters __attribute__((unused)) = 0;

static __attribute__((unused)) void *cnt_malloc(size_t n, const char *f, int l)
{
    (void)f; (void)l;
    size_t *p = malloc(n + 16);
    if (!p) return NULL;
    p[0] = n; g_live += n; g_allocs++;
    if (g_live > g_peak) g_peak = g_live;
    return (unsigned char *)p + 16;
}

static __attribute__((unused)) void *cnt_realloc(void *q, size_t n, const char *f, int l)
{
    if (!q) return cnt_malloc(n, f, l);
    size_t *old = (size_t *)((unsigned char *)q - 16);
    size_t on = old[0];
    size_t *p = realloc(old, n + 16);
    if (!p) return NULL;
    p[0] = n; g_live = g_live - on + n; g_allocs++;
    if (g_live > g_peak) g_peak = g_live;
    return (unsigned char *)p + 16;
}

static __attribute__((unused)) void cnt_free(void *q, const char *f, int l)
{
    (void)f; (void)l;
    if (!q) return;
    size_t *p = (size_t *)((unsigned char *)q - 16);
    g_live -= p[0];
    free(p);
}

#endif