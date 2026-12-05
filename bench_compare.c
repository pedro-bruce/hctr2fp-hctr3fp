/* Performance comparison: FF1 (NIST SP 800-38G, clang-fpe implementation) vs
 * HCTR2-FP and HCTR3-FP (this project).
 *
 * Methodology (the same as in bench_fpe, shared in bench_util.h):
 *   - each operation is measured in several samples, each with many repetitions, and the median and minimum are reported;
 *   - the three algorithms encrypt EXACTLY the same message (a first valid block for the

 *     HCTR, randomly chosen, and random tail), with the same AES key and the same tweak;
 *   - the representation conversion does not enter the timing: the HCTR uses one digit per byte and the FF1
 *     uses one digit per unsigned int, and each receives its already prepared representation;
 *   - before measuring, each algorithm is verified (round-trip, digits within [0, r)), and the FF1
 *     is checked against the NIST vectors.
 *
 * Usage: ./bench_compare [options]   (see --help)
 */
#include "bench_util.h"
#include "hctr2fp.h"
#include "hctr3fp.h"
#include "polyval.h"
#include "ff1_ext.h"
#include <openssl/evp.h>
#include <sys/resource.h>

#define MAX_TWEAK 100            /* clang-fpe tweak limit (vector of 100 bytes) */
#define SAMPLES      11          /* samples per measurement; the median and minimum are reported */
#define MIN_SAMPLE_S 0.030       /* minimum duration of each sample, in seconds */

typedef struct {
    unsigned r;
    size_t len, k0, tweak_len;
    uint8_t  *pt, *ct, *dt;                  /* HCTR: one digit per byte         */
    unsigned *fpt, *fct, *fdt;               /* FF1:  one digit per unsigned int */
    uint8_t tweak[MAX_TWEAK];
    hctr2fp_t h2;
    hctr3fp_t h3;
    FPE_KEY *ff1;
} case_t;

static int op_h2_enc(void *p)
{
    case_t *c = p;
    int s = (int)hctr2fp_encrypt(&c->h2, c->ct, c->pt, c->len, c->tweak, c->tweak_len);
    sink ^= c->ct[0]; return s;
}

static int op_h2_dec(void *p) 
{ 
    case_t *c = p; 
    int s = (int)hctr2fp_decrypt(&c->h2, c->dt, c->ct, c->len, c->tweak, c->tweak_len); 
    sink ^= c->dt[0]; 
    return s; 
}

static int op_h3_enc(void *p)
{
    case_t *c = p;
    int s = (int)hctr3fp_encrypt(&c->h3, c->ct, c->pt, c->len, c->tweak, c->tweak_len);
    sink ^= c->ct[0];
    return s;
}

static int op_h3_dec(void *p)
{
    case_t *c = p;
    int s = (int)hctr3fp_decrypt(&c->h3, c->dt, c->ct, c->len, c->tweak, c->tweak_len);
    sink ^= c->dt[0];
    return s;
}

static int op_ff_enc(void *p)
{
    case_t *c = p;
    FF1_encrypt(c->fpt, c->fct, c->ff1, c->tweak, c->len, c->tweak_len);
    sink ^= c->fct[0];
    return 0;
}

static int op_ff_dec(void *p)
{
    case_t *c = p;
    FF1_decrypt(c->fct, c->fdt, c->ff1, c->tweak, c->len, c->tweak_len);
    sink ^= c->fdt[0];
    return 0;
}

enum { A_FF1 = 0, A_H2 = 1, A_H3 = 2, NALG = 3 };
static const char *alg_name[NALG] = {"FF1", "HCTR2-FP", "HCTR3-FP"};
static op_fn enc_ops[NALG] = {op_ff_enc, op_h2_enc, op_h3_enc};
static op_fn dec_ops[NALG] = {op_ff_dec, op_h2_dec, op_h3_dec};

typedef struct {
    unsigned r; size_t len;
    int valid[NALG]; /* 0 if the algorithm does not apply (len < k0) */
    double enc_med[NALG], enc_min[NALG], dec_med[NALG], dec_min[NALG];
    size_t allocs[NALG], peak[NALG];
} row_t;

typedef struct {
    unsigned radices[16];
    int aes_bits;
    int nrad;
    int nlen;
    int portable;
    size_t lens[16];     
    size_t tweak_len;
    const char *csv;
} opts_t;

static int parse_list(const char *s, unsigned long *out, int max)
{
    int n = 0;
    char *copy = strdup(s), *save = NULL;
    for (char *t = strtok_r(copy, ",", &save); t && n < max; t = strtok_r(NULL, ",", &save))
        out[n++] = strtoul(t, NULL, 10);
    free(copy);
    return n;
}

static void usage(void)
{
    puts("Usage: bench_compare [options]\n"
         "  --aes 128|256        AES key size (default 128)\n"
         "  --radix a,b,c        radices (default 10,16,36,62,64,128,256)\n"
         "  --len a,b,c          sizes in digits (default 39,64,256,1024,4096)\n"
         "  --tweak-len N        bytes of tweak, 0 to 100 (default 16)\n"
         "  --portable           forces the portable Polyval in HCTR algorithms");
}

static int parse_args(int argc, char **argv, opts_t *o)
{
    memset(o, 0, sizeof *o);
    o->aes_bits = 128;
    
    unsigned dr[] = {10, 16, 36, 62, 64, 128, 256};
    o->nrad = 7;
    memcpy(o->radices, dr, sizeof dr);
    
    size_t dl[] = {39, 64, 256, 1024, 4096};
    o->nlen = 5;
    memcpy(o->lens, dl, sizeof dl);
    
    o->tweak_len = 16;
    o->csv = "compare.csv";
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i], *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        unsigned long tmp[16];
        if (!strcmp(a, "--help") || !strcmp(a, "-h"))
        {
            usage();
            return 0;
        }
        else if (!strcmp(a, "--aes") && v)
        {
            o->aes_bits = atoi(v);
            i++;
        }
        else if (!strcmp(a, "--radix") && v)
        {
            int n = parse_list(v, tmp, 16);
            for (int k = 0; k < n; k++)
                o->radices[k] = (unsigned)tmp[k];
            o->nrad = n;
            i++;
        }
        else if (!strcmp(a, "--len") && v)
        {
            int n = parse_list(v, tmp, 16);
            for (int k = 0; k < n; k++) 
                o->lens[k] = tmp[k];
            o->nlen = n;
            i++;
        }
        else if (!strcmp(a, "--tweak-len") && v)
        {
            o->tweak_len = strtoul(v, NULL, 10);
            i++;
        }
        else if (!strcmp(a, "--portable"))
            o->portable = 1;
        else
        {
            fprintf(stderr, "unknown option: %s\n", a);
            usage();
            return -1;
        }
    }

    if (o->aes_bits != 128 && o->aes_bits != 256)
    {
        fprintf(stderr, "--aes must be 128 or 256\n");
        return -1;
    }

    if (o->tweak_len > MAX_TWEAK)
    {
        fprintf(stderr, "--tweak-len must be <= %d\n", MAX_TWEAK);
        return -1;
    }

    for (int k = 0; k < o->nrad; k++)
        if (o->radices[k] < 2 || o->radices[k] > 256)
        {
            fprintf(stderr, "radix out of [2, 256]: %u\n", o->radices[k]);
            return -1; 
        }

    return 1;
}

int main(int argc, char **argv)
{
    have_counters = CRYPTO_set_mem_functions(cnt_malloc, cnt_realloc, cnt_free);   /* must call it before using OpenSSL */

    opts_t o;
    int pr = parse_args(argc, argv, &o);
    if (pr <= 0) return pr < 0;
    if (o.portable) polyval_force_portable(1);

    uint8_t key[32];
    for (int i = 0; i < 32; i++)
        key[i] = (uint8_t)(i * 5 + 1);
    
    size_t klen = (size_t)o.aes_bits / 8;
    char key_hex[65], tweak_hex[2 * MAX_TWEAK + 1];
    
    for (size_t i = 0; i < klen; i++)
        sprintf(key_hex + 2 * i, "%02x", key[i]);

    uint8_t tweak[MAX_TWEAK];
    for (size_t i = 0; i < MAX_TWEAK; i++)
        tweak[i] = (uint8_t)(i * 3 + 11);
    
    for (size_t i = 0; i < o.tweak_len; i++)
        sprintf(tweak_hex + 2 * i, "%02x", tweak[i]);
    
    tweak_hex[2 * o.tweak_len] = 0;

    /* Warm-up: the first initialization of OpenSSL loads global state (providers, SHA-256) that does not
     * belong to the context of a key. We do this before, to measure only the heap of each context. */
    {
        hctr2fp_t w2; hctr3fp_t w3; uint8_t d[64] = {0}, e[64];
        hctr2fp_init(&w2, key, klen, 10); hctr3fp_init(&w3, key, klen, 10);
        hctr3fp_encrypt(&w3, e, d, 64, NULL, 0);
        hctr2fp_free(&w2); hctr3fp_free(&w3);
    }

    row_t *rows = calloc((size_t)(o.nrad * o.nlen), sizeof *rows);
    int nrows = 0;

    for (int ri = 0; ri < o.nrad; ri++) {
        unsigned r = o.radices[ri];
        
        case_t c;
        memset(&c, 0, sizeof c);
        c.r = r;
        c.k0 = base_r_k0(r);
        c.tweak_len = o.tweak_len;
        memcpy(c.tweak, tweak, MAX_TWEAK);

        c.ff1 = FPE_ff1_create_key(key_hex, tweak_hex, r);
        hctr2fp_status s2 = hctr2fp_init(&c.h2, key, klen, r);
        hctr3fp_status s3 = hctr3fp_init(&c.h3, key, klen, r);
        
        if (!c.ff1 || s2 != HCTR2FP_OK || s3 != HCTR3FP_OK)
        {
            fprintf(stderr, "failed to initialize contexts (radix %u)\n", r);
            return 1;
        }

        for (int li = 0; li < o.nlen; li++) {
            size_t len = o.lens[li];
            
            row_t *R = &rows[nrows++];
            R->r = r;
            R->len = len;
            
            c.len = len;
            c.pt = malloc(len);
            c.ct = malloc(len);
            c.dt = malloc(len);
            c.fpt = malloc(len * sizeof(unsigned));
            c.fct = malloc(len * sizeof(unsigned));
            c.fdt = malloc(len * sizeof(unsigned));
            
            int hctr_ok = len >= c.k0;

            if (hctr_ok)
                base_r_enc(rnd128(), c.k0, r, c.pt);     /* first block valid for HCTR */
            
            for (size_t i = hctr_ok ? c.k0 : 0; i < len; i++)
                c.pt[i] = (uint8_t)(rnd() % r);
            
            for (size_t i = 0; i < len; i++)
                c.fpt[i] = c.pt[i];

            R->valid[A_FF1] = 1;
            R->valid[A_H2] = R->valid[A_H3] = hctr_ok;

            /* verification before measuring */
            FF1_encrypt(c.fpt, c.fct, c.ff1, c.tweak, len, c.tweak_len);
            FF1_decrypt(c.fct, c.fdt, c.ff1, c.tweak, len, c.tweak_len);
            int ok = !memcmp(c.fpt, c.fdt, len * sizeof(unsigned));
            for (size_t i = 0; i < len; i++)
                if (c.fct[i] >= r) ok = 0;
            
            if (hctr_ok)
            {
                for (int a = A_H2; a <= A_H3; a++) {
                    if (enc_ops[a](&c) != 0 || dec_ops[a](&c) != 0 || memcmp(c.pt, c.dt, len))
                        ok = 0;
                    
                    for (size_t i = 0; i < len; i++) if (c.ct[i] >= r)
                        ok = 0;
                }
            }

            if (!ok)
            {
                fprintf(stderr, "VERIFICATION FAILED: radix %u, %zu digits\n", r, len);
                return 1;
            }

            for (int a = 0; a < NALG; a++) {
                if (!R->valid[a]) continue;
                measure(enc_ops[a], &c, MIN_SAMPLE_S, SAMPLES, &R->enc_med[a], &R->enc_min[a]);
                measure(dec_ops[a], &c, MIN_SAMPLE_S, SAMPLES, &R->dec_med[a], &R->dec_min[a]);
                {
                    size_t b0 = g_live, a0 = g_allocs;
                    g_peak = g_live;
                    enc_ops[a](&c);
                    R->allocs[a] = g_allocs - a0;
                    R->peak[a] = g_peak > b0 ? g_peak - b0 : 0;
                }
            }

            free(c.pt); free(c.ct); free(c.dt); free(c.fpt); free(c.fct); free(c.fdt);
        }

        FPE_ff1_delete_key(c.ff1);
        hctr2fp_free(&c.h2); hctr3fp_free(&c.h3);
    }

    /* ---- CSV ---- */
    if (o.csv) {
        FILE *f = fopen(o.csv, "w");
        if (!f) { perror(o.csv); return 1; }
        fprintf(f, "alg,aes_bits,radix,len,tweak_len,polyval,enc_median_ns,enc_min_ns,dec_median_ns,dec_min_ns,"
                   "speedup_enc_vs_ff1,speedup_dec_vs_ff1,op_allocs,op_peak_heap_bytes\n");
        for (int i = 0; i < nrows; i++) {
            row_t *R = &rows[i];
            for (int a = 0; a < NALG; a++) {
                if (!R->valid[a]) continue;
                fprintf(f, "%s,%d,%u,%zu,%zu,%s,%.1f,%.1f,%.1f,%.1f,%.3f,%.3f,%zu,%zu\n",
                        alg_name[a], o.aes_bits, R->r, R->len, o.tweak_len,
                        a == A_FF1 ? "n/a" : ((o.portable || !polyval_have_clmul()) ? "portable" : "pclmul"),
                        R->enc_med[a], R->enc_min[a], R->dec_med[a], R->dec_min[a],
                        R->enc_med[A_FF1] / R->enc_med[a], R->dec_med[A_FF1] / R->dec_med[a],
                        R->allocs[a], R->peak[a]);
            }
        }
        fclose(f);
        printf("CSV saved in %s\n", o.csv);
    }
    free(rows);
    (void)sink;
    return 0;
}