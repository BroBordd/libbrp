/*
 * libbrp 1.0.0
 * Fast multithreaded parser for BombSquad .brp replay files (protocol 24-37 and 44+).
 *
 * Copyright (C) 2026 BroBordd
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>

#define BRP_VERSION "1.0.0"
#define BRP_MAGIC 83749u
#define LIKELY(x) __builtin_expect(!!(x), 1)
#define UNLIKELY(x) __builtin_expect(!!(x), 0)

enum { SH_NULL, SH_F, SH_I, SH_FS, SH_IS, SH_IDS, SH_S };
enum { F_BAD = 1, F_NOARGS = 2, F_RAW2 = 4, F_INJ = 8, F_EXPFAIL = 16, F_SYN = 32, F_REM = 64 };
enum { K_SKIP = 0, K_CMDS = 1, K_RAW2 = 2, K_DECFAIL = 3 };
enum { PH_NONE = 0, PH_READ = 1, PH_INDEX = 2, PH_DECODE = 3, PH_SCAN = 4, PH_INGEST = 5, PH_DONE = 6 };

typedef struct brp_prog { int32_t phase, cancel; uint64_t done, total; } brp_prog;

#define PG_STORE(P, f, v) do { if (P) __atomic_store_n(&(P)->f, (v), __ATOMIC_RELAXED); } while (0)
#define PG_PHASE(P, ph, tot) do { PG_STORE(P, done, (uint64_t)0); PG_STORE(P, total, (uint64_t)(tot)); PG_STORE(P, phase, (int32_t)(ph)); } while (0)
#define PG_CANCELLED(P) ((P) && __atomic_load_n(&(P)->cancel, __ATOMIC_RELAXED))

typedef struct brp_cmd {
    uint8_t op, flags, shape, ref;
    int32_t rec;
    int32_t n[4];
    uint32_t off, cnt;
} brp_cmd;

typedef struct { int32_t v[3]; int32_t rec; uint32_t cbeg, clen; uint8_t op, nv; } rc_t;

typedef struct {
    uint64_t start, end, poff;
    uint32_t len;
    uint32_t chunk, s0, sn, e0, ne;
    const uint8_t *p;
    uint64_t aoff;
    uint8_t kind, direct;
} rec_t;

typedef struct {
    uint8_t *arena; size_t alen, acap;
    int32_t *ints; size_t ni, nic;
    float *fl; size_t nf, nfc;
    brp_cmd *cmds; size_t nc, ncc;
    rc_t *sev; size_t ns, nsc;
    uint32_t *sp; size_t nspc; uint32_t wsp, pad;
} chunk_t;

typedef struct brp_act {
    int64_t sid; uint64_t off; int64_t t0, dur; int32_t cur, nth; uint32_t npre, pad;
} brp_act;

typedef struct brp_result {
    int version; uint32_t nrec, nchunks, nthreads;
    uint64_t hdr_end; uint32_t npk; uint32_t *pk_off, *pk_len;
    brp_act *acts; uint32_t nacts;
    brp_cmd *out; size_t nout;
    int64_t *ts; uint64_t *fend; int64_t *cum; size_t nframes;
    int64_t ms, scene, ss; int has_scene, has_ss;
    uint64_t seen[256]; uint64_t bad;
    uint32_t ncheck; uint64_t *co; int64_t *ct;
    double t_frame, t_par, t_scan, t_ingest, t_total;

    const uint8_t *d; size_t dn;
    rec_t *recs; chunk_t *chunks;
    uint8_t *own; int used_act, pad_ua; int32_t stop_rec, pad_sr;
} brp_result;

static int16_t HL[511], HR[511];
#define LB 13
static uint16_t LUT[1 << LB];
static uint8_t ASH[256], AREF[256], SCANOP[256], RADDK[256], RREMK[256], INTSN[256], STRK[256];
static pthread_once_t once = PTHREAD_ONCE_INIT;

static void dfs(int n, uint32_t code, int depth) {
    if (HL[n] == -1 && HR[n] == -1) {
        if (depth >= 1 && depth <= LB - 1)
            for (uint32_t f = 0; f < (1u << (LB - 1 - depth)); f++)
                LUT[(1u | (code << 1)) | (f << (depth + 1))] = (uint16_t)(((depth + 1) << 8) | n);
        return;
    }
    if (depth >= LB - 1) return;
    dfs(HL[n], code, depth + 1);
    dfs(HR[n], code | (1u << depth), depth + 1);
}

static void init_tables(void) {
    static const int tb[][2] = {{0,101342},{1,9667},{2,3497},{3,1072},{5,3793},{8,2815},{9,5235},
        {13,3570},{17,1383},{21,2970},{24,2857},{33,1199},{63,1494},{64,1974},{77,1351},{191,1475}};
    int fq[511] = {0}, pr[511] = {0};
    for (int i = 0; i < 511; i++) HL[i] = HR[i] = -1;
    for (unsigned i = 0; i < sizeof tb / sizeof *tb; i++) fq[tb[i][0]] = tb[i][1];
    for (int n = 256; n < 511; n++) {
        int i = 0; while (pr[i] != 0) i++;
        int a = i; i++; while (pr[i] != 0) i++;
        int b = i; i++;
        while (i < n) {
            if (pr[i] == 0) {
                if (fq[a] > fq[b]) { if (fq[i] < fq[a]) a = i; }
                else if (fq[i] < fq[b]) b = i;
            }
            i++;
        }
        fq[n] = fq[a] + fq[b]; pr[a] = pr[b] = n - 255; HR[n] = a; HL[n] = b;
    }
    dfs(510, 0, 0);
    for (unsigned i = 0; i < (1u << LB); i += 2) LUT[i] = (uint16_t)((9 << 8) | ((i >> 1) & 255));
    static const struct { int op, sh, ref; } at[] = {
        {21,SH_F,0},{22,SH_I,1},{23,SH_I,2},{24,SH_FS,0},{25,SH_IS,0},{26,SH_S,0},{27,SH_I,3},{28,SH_NULL,3},
        {29,SH_IDS,3},{32,SH_IDS,8},{33,SH_I,4},{34,SH_NULL,4},{35,SH_IDS,4},{36,SH_I,5},{37,SH_NULL,5},
        {38,SH_IDS,5},{39,SH_I,6},{40,SH_NULL,6},{41,SH_IDS,6},{42,SH_I,7},{43,SH_NULL,7},{44,SH_IDS,7},
        {63,SH_I,9},{64,SH_NULL,9},{71,SH_I,10},{72,SH_NULL,10}};
    for (unsigned i = 0; i < sizeof at / sizeof *at; i++) { ASH[at[i].op] = (uint8_t)(at[i].sh + 1); AREF[at[i].op] = (uint8_t)at[i].ref; }
    static const int in[][2] = {{0,1},{1,1},{2,2},{3,1},{4,3},{5,1},{6,1},{7,1},{8,2},{9,1},{12,1},{14,1},{16,1},
        {18,1},{19,4},{56,4},{57,4},{58,4},{59,4},{62,1},{65,2},{70,1}};
    for (unsigned i = 0; i < sizeof in / sizeof *in; i++) INTSN[in[i][0]] = (uint8_t)in[i][1];
    static const int st[] = {11,13,15,17,55,61,69};
    for (unsigned i = 0; i < sizeof st / sizeof *st; i++) STRK[st[i]] = 1;
    static const int ra[][2] = {{8,8},{61,61},{69,69},{11,11},{56,11},{13,13},{57,13},{15,15},{58,15},{17,17},{59,17}};
    static const int rr[][2] = {{9,8},{62,61},{70,69},{12,11},{14,13},{16,15},{18,17}};
    for (unsigned i = 0; i < 11; i++) { RADDK[ra[i][0]] = (uint8_t)ra[i][1]; SCANOP[ra[i][0]] = 1; }
    for (unsigned i = 0; i < 7; i++) { RREMK[rr[i][0]] = (uint8_t)rr[i][1]; SCANOP[rr[i][0]] = 1; }
    int so[] = {0,1,2,3,6,65,67};
    for (int i = 0; i < 7; i++) SCANOP[so[i]] = 1;
}

static inline double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec * 1e-9; }

#define NEED(ptr, n, cap, add) do { size_t _need = (n) + (size_t)(add); if (UNLIKELY(_need > (cap))) { \
    size_t _c = (cap) ? (cap) : 64; while (_c < _need) _c <<= 1; \
    void *_p = realloc((ptr), _c * sizeof(*(ptr))); if (!_p) abort(); (ptr) = _p; (cap) = _c; } } while (0)

static inline int rd_vi(const uint8_t *b, size_t n, size_t *p, int64_t *out) {
    size_t q = *p;
    if (UNLIKELY(q >= n)) return 0;
    uint64_t v = b[q++];
    if (LIKELY(!(v & 0x80))) { *p = q; *out = (int64_t)(v >> 1) ^ -(int64_t)(v & 1); return 1; }
    v &= 0x7F; int sh = 7;
    for (;;) {
        if (UNLIKELY(q >= n)) return 0;
        uint8_t x = b[q++];
        if (sh < 64) v |= (uint64_t)(x & 0x7F) << sh;
        if (!(x & 0x80)) break;
        sh += 7; if (sh > 70) return 0;
    }
    *p = q; *out = (int64_t)(v >> 1) ^ -(int64_t)(v & 1); return 1;
}
static inline int rd_uv(const uint8_t *b, size_t n, size_t *p, uint64_t *out) {
    size_t q = *p; uint64_t v = 0; int sh = 0;
    for (;;) {
        if (UNLIKELY(q >= n)) return 0;
        uint8_t x = b[q++];
        if (sh < 64) v |= (uint64_t)(x & 0x7F) << sh;
        if (!(x & 0x80)) break;
        sh += 7; if (sh > 70) return 0;
    }
    *p = q; *out = v; return 1;
}

static inline int gbyte(const uint8_t *p, size_t plen, uint64_t i) { return i < plen ? p[i] : (i < plen + 2 ? 0 : -1); }

static long huff(const uint8_t *s, size_t sl, size_t avail, chunk_t *ck, size_t *aoff) {
    const uint8_t *p = s + 1; size_t plen = sl - 1;
    long nb = (long)plen * 8 - (s[0] & 0x0F);
    if (nb < 0) return -1;
    NEED(ck->arena, ck->alen, ck->acap, (size_t)nb / 2 + 32);
    uint8_t *o = ck->arena + ck->alen; size_t no = 0;
    *aoff = ck->alen;
    uint64_t t = 0;
    while ((long)t < nb) {
        size_t B = t >> 3;
        if (B + 8 <= avail) {
            uint64_t x; memcpy(&x, p + B, 8); x >>= (t & 7);
            unsigned used = 0; int stop = 0;
            while (used <= 57 - LB && (long)(t + used) < nb) {
                uint16_t e = LUT[x & ((1u << LB) - 1)];
                unsigned len = e >> 8;
                if (UNLIKELY(!len || (long)(t + used + len) > nb)) { stop = 1; break; }
                o[no++] = (uint8_t)e; x >>= len; used += len;
            }
            t += used;
            if (!stop) continue;
        }

        int by = gbyte(p, plen, t >> 3); if (by < 0) return -1;
        int fl = (by >> (t & 7)) & 1; t++;
        if (fl) {
            int n = 510;
            for (;;) {
                by = gbyte(p, plen, t >> 3); if (by < 0) return -1;
                if (!((by >> (t & 7)) & 1)) { if (HL[n] == -1) break; n = HL[n]; }
                else { if (HR[n] == -1) break; n = HR[n]; }
                t++;
                if (HL[n] == -1 && HR[n] == -1) break;
                if ((long)t > nb) return -1;
            }
            if (n > 255) return -1;
            o[no++] = (uint8_t)n;
        } else {
            int b0 = gbyte(p, plen, t >> 3); if (b0 < 0) return -1;
            unsigned lo = t & 7, b = (unsigned)b0;
            if (lo) { int b1 = gbyte(p, plen, (t >> 3) + 1); if (b1 < 0) return -1; b = (b >> lo) | ((unsigned)b1 << (8 - lo)); }
            o[no++] = (uint8_t)b; t += 8;
        }
    }
    ck->alen += no;
    return (long)no;
}

static int parse_attr(chunk_t *ck, uint8_t op, const uint8_t *c, size_t n, size_t *pp, brp_cmd *e, int has_node, int32_t node, uint32_t cbeg) {
    size_t p = *pp; int64_t v;
    int sh = ASH[op] - 1;
    if (has_node) e->n[0] = node;
    else { if (!rd_vi(c, n, &p, &v)) return 0; e->n[0] = (int32_t)v; }
    if (!rd_vi(c, n, &p, &v)) return 0;
    e->n[1] = (int32_t)v; e->shape = (uint8_t)sh; e->ref = AREF[op];
    switch (sh) {
    case SH_F: if (p + 4 > n) return 0; memcpy(&e->n[2], c + p, 4); p += 4; break;
    case SH_I: if (!rd_vi(c, n, &p, &v)) return 0; e->n[2] = (int32_t)v; break;
    case SH_FS: {
        if (!rd_vi(c, n, &p, &v)) return 0;
        if (v < 0 || (uint64_t)v > (n - p) / 4) return 0;
        NEED(ck->fl, ck->nf, ck->nfc, (size_t)v);
        memcpy(ck->fl + ck->nf, c + p, (size_t)v * 4);
        e->off = (uint32_t)ck->nf; e->cnt = (uint32_t)v; ck->nf += (size_t)v; p += (size_t)v * 4; break; }
    case SH_IS: case SH_IDS: {
        if (!rd_vi(c, n, &p, &v)) return 0;
        if (v < 0) v = 0;
        if ((uint64_t)v > n - p) return 0;
        NEED(ck->ints, ck->ni, ck->nic, (size_t)v);
        e->off = (uint32_t)ck->ni; e->cnt = (uint32_t)v;
        for (int64_t k = 0; k < v; k++) { int64_t x; if (!rd_vi(c, n, &p, &x)) return 0; ck->ints[ck->ni++] = (int32_t)x; }
        break; }
    case SH_S:
        if (!rd_vi(c, n, &p, &v)) return 0;
        if (v < 0 || (uint64_t)v > n - p) return 0;
        e->off = cbeg + (uint32_t)p; e->cnt = (uint32_t)v; p += (size_t)v; break;
    default: break;
    }
    *pp = p; return 1;
}

static int parse_one(chunk_t *ck, const uint8_t *c, size_t n, uint32_t cbeg, brp_cmd *e) {
    uint8_t op = c[0]; size_t p = 1; int64_t v;
    e->op = op;
    if (ASH[op]) return parse_attr(ck, op, c, n, &p, e, 0, 0, cbeg) ? 0 : 2;
    if (INTSN[op]) {
        for (int i = 0; i < INTSN[op]; i++) { if (!rd_vi(c, n, &p, &v)) return 2; e->n[i] = (int32_t)v; }
        return 0;
    }
    if (op == 49) {
        if (n < 2) return 2;
        e->n[0] = c[1]; e->off = cbeg + 2; e->cnt = (uint32_t)(n - 2); return 0;
    }
    if (op == 10 || op == 20) {
        int64_t a, k;
        if (!rd_vi(c, n, &p, &a) || !rd_vi(c, n, &p, &k)) return 2;
        if (k < 1 || k > 10000 || p + (size_t)k > n) return 2;
        e->n[0] = (int32_t)a; e->off = cbeg + (uint32_t)p; e->cnt = (uint32_t)k; return 0;
    }
    if (STRK[op]) {
        int64_t a, b, k;
        if (!rd_vi(c, n, &p, &a) || !rd_vi(c, n, &p, &b) || !rd_vi(c, n, &p, &k)) return 2;
        if (k < 0 || (uint64_t)k > n - p) return 2;
        e->n[0] = (int32_t)a; e->n[1] = (int32_t)b; e->off = cbeg + (uint32_t)p; e->cnt = (uint32_t)k; return 0;
    }
    if (op == 66) {
        int32_t h[12];
        for (int i = 0; i < 12; i++) { if (!rd_vi(c, n, &p, &v)) return 2; h[i] = (int32_t)v; }
        int32_t k = h[11];
        if (k < 0 || k > 10000) return 2;
        NEED(ck->ints, ck->ni, ck->nic, 12 + (size_t)k);
        size_t i0 = ck->ni;
        for (int i = 0; i < 12; i++) ck->ints[ck->ni++] = h[i];
        for (int i = 0; i < k; i++) { if (!rd_vi(c, n, &p, &v)) { ck->ni = i0; return 2; } ck->ints[ck->ni++] = (int32_t)v; }
        if (p + (size_t)k * 4 > n) { ck->ni = i0; return 2; }
        NEED(ck->fl, ck->nf, ck->nfc, (size_t)k);
        memcpy(ck->fl + ck->nf, c + p, (size_t)k * 4);
        e->off = (uint32_t)i0; e->cnt = (uint32_t)k; e->n[0] = (int32_t)ck->nf; ck->nf += (size_t)k; return 0;
    }
    return 1;
}

static inline void sp_set(chunk_t *ck, size_t row, uint32_t b, uint32_t l) {
    if (row >= ck->nspc) { size_t c = ck->nspc ? ck->nspc : 256; while (c <= row) c <<= 1; void *p = realloc(ck->sp, c * 8); if (!p) abort(); ck->sp = p; ck->nspc = c; }
    ck->sp[2 * row] = b; ck->sp[2 * row + 1] = l;
}

static inline brp_cmd *push_e(chunk_t *ck, int32_t rec, uint8_t op) {
    NEED(ck->cmds, ck->nc, ck->ncc, 1);
    brp_cmd *e = &ck->cmds[ck->nc++];
    memset(e, 0, sizeof *e); e->op = op; e->rec = rec; return e;
}

static void do_rc(chunk_t *ck, const uint8_t *c, size_t n, uint32_t cbeg, int32_t rec) {
    uint8_t op = c[0]; int nv = 0; int32_t v[3] = {0, 0, 0}; size_t first_row = ck->nc;
    if (SCANOP[op]) {
        size_t p = 1; int64_t x;
        while (nv < 3 && rd_vi(c, n, &p, &x)) v[nv++] = (int32_t)x;
        NEED(ck->sev, ck->ns, ck->nsc, 1);
        rc_t *s = &ck->sev[ck->ns++];
        s->v[0] = v[0]; s->v[1] = v[1]; s->v[2] = v[2]; s->rec = rec; s->cbeg = cbeg; s->clen = (uint32_t)n; s->op = op; s->nv = (uint8_t)nv;
    }
    if (op == 67) {
        if (nv < 3) { brp_cmd *e = push_e(ck, rec, 67); e->flags = F_EXPFAIL; e->shape = (uint8_t)nv; e->n[0] = v[0]; e->n[1] = v[1]; e->n[2] = v[2]; }
        else {
            brp_cmd *e = push_e(ck, rec, 0); e->n[0] = v[0]; e->shape = 1; e->flags = F_SYN;
            e = push_e(ck, rec, 65); e->n[0] = v[1]; e->n[1] = v[2]; e->shape = 2; e->flags = F_SYN;
        }
    } else if (op == 68) {
        size_t p = 1; int64_t sc, ty, id, cnt; int ok = 1; size_t e0 = ck->nc;
        if (!(rd_vi(c, n, &p, &sc) && rd_vi(c, n, &p, &ty) && rd_vi(c, n, &p, &id) && rd_vi(c, n, &p, &cnt))) ok = 0;
        else if (cnt < 0 || cnt > 1000) ok = 0;
        if (ok) {
            brp_cmd *e = push_e(ck, rec, 4);
            e->n[0] = (int32_t)sc; e->n[1] = (int32_t)ty; e->n[2] = (int32_t)id; e->shape = 3; e->flags = F_SYN;
            for (int64_t k = 0; k < cnt && ok; k++) {
                if (p >= n) { ok = 0; break; }
                uint8_t sop = c[p++];
                if (!ASH[sop]) { ok = 0; break; }
                size_t st = p, row = ck->nc;
                e = push_e(ck, rec, sop);
                if (!parse_attr(ck, sop, c, n, &p, e, 1, (int32_t)id, cbeg)) ok = 0;
                else if (ck->wsp) { e->flags = F_REM; sp_set(ck, row, cbeg + (uint32_t)st, (uint32_t)(p - st)); }
            }
            if (ok && p != n) ok = 0;
            if (ok) { e = push_e(ck, rec, 5); e->n[0] = (int32_t)id; e->shape = 1; e->flags = F_SYN; }
        }
        if (!ok) { ck->nc = e0; brp_cmd *e = push_e(ck, rec, 68); e->flags = F_EXPFAIL; }
    } else {
        brp_cmd *e = push_e(ck, rec, op);
        int r = parse_one(ck, c, n, cbeg, e);
        if (r == 1) e->flags |= F_NOARGS; else if (r == 2) e->flags |= F_BAD;
        if (!ASH[op]) e->shape = (uint8_t)nv;
    }
    if (ck->wsp) for (size_t k = first_row; k < ck->nc; k++) if (!(ck->cmds[k].flags & F_REM)) sp_set(ck, k, cbeg, (uint32_t)n);
}

typedef struct { const uint8_t *d; size_t dn; rec_t *recs; chunk_t *chunks; uint32_t nrec, csz, nch, wsp; _Atomic uint32_t next; brp_prog *P; } pctx;

static void do_chunk(pctx *c, uint32_t k) {
    chunk_t *ck = &c->chunks[k]; ck->wsp = c->wsp;
    uint32_t i0 = k * c->csz, i1 = i0 + c->csz; if (i1 > c->nrec) i1 = c->nrec;
    size_t bytes = 0; for (uint32_t i = i0; i < i1; i++) bytes += c->recs[i].end - c->recs[i].poff;
    NEED(ck->arena, ck->alen, ck->acap, bytes * 3 + 64);
    NEED(ck->cmds, ck->nc, ck->ncc, bytes / 3 + 16);
    NEED(ck->sev, ck->ns, ck->nsc, bytes / 24 + 16);
    brp_prog *P = c->P; uint32_t pend = 0;
    for (uint32_t i = i0; i < i1; i++) {
        if (P && ++pend == 256) { __atomic_fetch_add(&P->done, pend, __ATOMIC_RELAXED); pend = 0; if (PG_CANCELLED(P)) return; }
        rec_t *r = &c->recs[i];
        const uint8_t *s = c->d + r->poff; size_t sl = r->end - r->poff;
        const uint8_t *raw; size_t rl; r->kind = K_SKIP; r->direct = 0; r->len = 0; r->p = s;
        if (sl == 0) continue;
        if (!(s[0] >> 7)) { raw = s; rl = sl; r->direct = 1; r->len = (uint32_t)rl; }
        else {
            size_t ao; long m = huff(s, sl, c->dn - (r->poff + 1), ck, &ao);
            if (m < 0) { r->kind = K_DECFAIL; continue; }
            raw = ck->arena + ao; rl = (size_t)m; r->aoff = ao; r->len = (uint32_t)rl;
        }
        if (rl == 0) continue;
        if (raw[0] == 2) {
            if (rl >= 2) {
                brp_cmd *e = push_e(ck, (int32_t)i, 49); e->n[0] = raw[1]; e->off = 2; e->cnt = (uint32_t)(rl - 2); e->flags = F_RAW2; e->shape = 1;
                r->kind = K_RAW2; r->e0 = (uint32_t)(ck->nc - 1); r->ne = 1;
            }
            continue;
        }
        if (raw[0] != 1) continue;
        r->kind = K_CMDS; r->s0 = (uint32_t)ck->ns; r->e0 = (uint32_t)ck->nc;
        size_t o = 1;
        while (o < rl) {
            uint64_t sz;
            if (!rd_uv(raw, rl, &o, &sz)) break;
            if (sz == 0 || o + sz > rl) break;
            do_rc(ck, raw + o, (size_t)sz, (uint32_t)o, (int32_t)i);
            o += (size_t)sz;
        }
        r->sn = (uint32_t)(ck->ns - r->s0); r->ne = (uint32_t)(ck->nc - r->e0);
    }
    if (P && pend) __atomic_fetch_add(&P->done, pend, __ATOMIC_RELAXED);
    for (uint32_t i = i0; i < i1; i++) { rec_t *r = &c->recs[i]; if (!r->direct && r->kind != K_DECFAIL && r->len) r->p = ck->arena + r->aoff; }
}

static void *worker(void *a) {
    pctx *c = a;
    for (;;) { if (PG_CANCELLED(c->P)) break; uint32_t k = atomic_fetch_add(&c->next, 1); if (k >= c->nch) break; do_chunk(c, k); }
    return 0;
}

typedef struct { int64_t sid; uint64_t off; int64_t t0, t1; int has_t1; int64_t nth; int was, closed; uint32_t pre0, npre; } life_t;
typedef struct { uint8_t kind; int64_t key; int32_t rec; uint32_t cbeg, clen; } sres_t;
typedef struct { int32_t rec; uint32_t cbeg, clen; } pre_t;

static int cmp_act(const void *a, const void *b);
typedef struct { brp_act a; uint32_t idx; } actx_t;
static int cmp_act(const void *x, const void *y) {
    const actx_t *a = x, *b = y;
    if (a->a.t0 != b->a.t0) return a->a.t0 < b->a.t0 ? -1 : 1;
    if (a->a.off != b->a.off) return a->a.off < b->a.off ? -1 : 1;
    return a->idx < b->idx ? -1 : (a->idx > b->idx);
}

typedef struct { life_t *lives; uint32_t nl, cl; int32_t *live; uint32_t nlive, cll; sres_t *sres; uint32_t ns, cs; pre_t *pre; uint32_t np, cp;
                 int64_t ss; int has_ss; int64_t t; int fg, lad; } scan_t;

static int live_find(scan_t *S, int64_t sid) { for (uint32_t i = 0; i < S->nlive; i++) if (S->lives[S->live[i]].sid == sid) return (int)i; return -1; }

static int do_scan(brp_result *R, scan_t *S, brp_act **acts_out, uint32_t *nacts, brp_prog *P) {
    chunk_t *C = R->chunks; int64_t t = 0;
    uint32_t cco = 0, ccc = 0; R->co = NULL; R->ct = NULL;
    S->fg = S->lad = -1;
    for (uint32_t i = 0; i < R->nrec; i++) {
        if (P && !(i & 1023)) { PG_STORE(P, done, (uint64_t)i); if (PG_CANCELLED(P)) { *acts_out = NULL; *nacts = 0; return 1; } }
        rec_t *r = &R->recs[i];
        if (!R->ncheck || t - R->ct[R->ncheck - 1] >= 50) {
            NEED(R->co, R->ncheck, cco, 1); NEED(R->ct, R->ncheck, ccc, 1);
            R->co[R->ncheck] = r->start; R->ct[R->ncheck] = t; R->ncheck++;
        }
        if (r->kind == K_DECFAIL) break;
        if (r->kind != K_CMDS) continue;
        rc_t *rcs = C[r->chunk].sev + r->s0;
        for (uint32_t j = 0; j < r->sn; j++) {
            rc_t *rc = &rcs[j]; uint8_t o = rc->op;
            if (RADDK[o]) {
                if (rc->nv < 1) continue;
                if (S->has_ss && rc->v[0] == S->ss) {
                    if (rc->nv < 2) continue;
                    uint8_t kd = RADDK[o]; int64_t key = rc->v[1]; uint32_t q;
                    for (q = 0; q < S->ns; q++) if (S->sres[q].kind == kd && S->sres[q].key == key) break;
                    if (q == S->ns) { NEED(S->sres, S->ns, S->cs, 1); S->ns++; }
                    S->sres[q] = (sres_t){kd, key, rc->rec, rc->cbeg, rc->clen};
                }
            } else if (RREMK[o]) {
                if (rc->nv < 1) continue;
                uint8_t kd = RREMK[o]; int64_t key = rc->v[0];
                for (uint32_t q = 0; q < S->ns; q++) if (S->sres[q].kind == kd && S->sres[q].key == key) {
                    memmove(&S->sres[q], &S->sres[q + 1], (S->ns - q - 1) * sizeof(sres_t)); S->ns--; break; }
            } else if (o == 0) { if (rc->nv >= 1) t += rc->v[0]; }
            else if (o == 1 || o == 65 || o == 67) {
                int64_t sid; int need;
                if (o == 67) { if (rc->nv < 1) continue; t += rc->v[0]; if (rc->nv < 2) continue; sid = rc->v[1]; need = 3; }
                else { if (rc->nv < 1) continue; sid = rc->v[0]; need = 2; }
                int li = live_find(S, sid);
                if (li >= 0) { life_t *e = &S->lives[S->live[li]]; if (!e->closed) { e->t0 = t; e->closed = 1; } }
                if (o != 1) { if (rc->nv < need) continue; t += rc->v[need - 1]; }
            } else {
                if (rc->nv < 1) continue;
                int64_t sid = rc->v[0];
                if (o == 2) {
                    uint32_t cnt = 1; for (uint32_t q = 0; q < S->nl; q++) if (S->lives[q].sid == sid) cnt++;
                    if (!S->has_ss) { S->ss = sid; S->has_ss = 1; }
                    NEED(S->lives, S->nl, S->cl, 1);
                    life_t *e = &S->lives[S->nl];
                    *e = (life_t){sid, r->start, t, 0, 0, cnt, 0, 0, S->np, S->ns};
                    NEED(S->pre, S->np, S->cp, S->ns);
                    for (uint32_t q = 0; q < S->ns; q++) S->pre[S->np++] = (pre_t){S->sres[q].rec, S->sres[q].cbeg, S->sres[q].clen};
                    int li2 = live_find(S, sid);
                    if (li2 >= 0) S->live[li2] = (int32_t)S->nl;
                    else { NEED(S->live, S->nlive, S->cll, 1); S->live[S->nlive++] = (int32_t)S->nl; }
                    S->lad = (int)S->nl; S->nl++;
                } else if (o == 3) {
                    int li = live_find(S, sid);
                    if (li >= 0) { life_t *e = &S->lives[S->live[li]]; e->t1 = t; e->has_t1 = 1; S->live[li] = S->live[--S->nlive]; }
                } else {
                    int li = live_find(S, sid);
                    if (li >= 0) { S->lives[S->live[li]].was = 1; S->fg = S->live[li]; }
                }
            }
        }
    }
    if (!R->ncheck || R->ct[R->ncheck - 1] != t) {
        NEED(R->co, R->ncheck, cco, 1); NEED(R->ct, R->ncheck, ccc, 1);
        R->co[R->ncheck] = R->nrec ? R->recs[R->nrec - 1].end : R->hdr_end; R->ct[R->ncheck] = t; R->ncheck++;
    }
    S->t = t;
    int f = S->fg >= 0 ? S->fg : S->lad;
    actx_t *tmp = malloc((S->nl + 1) * sizeof *tmp); uint32_t na = 0;
    for (uint32_t q = 0; q < S->nl; q++) {
        life_t *e = &S->lives[q];
        int64_t dur = (e->has_t1 ? e->t1 : t) - e->t0;
        if ((int)q == f || (e->was && dur >= 1000)) {
            tmp[na].a = (brp_act){e->sid, e->off, e->t0, dur, (int)q == f, (int32_t)e->nth, e->npre, e->pre0};
            tmp[na].idx = q; na++;
        }
    }
    qsort(tmp, na, sizeof *tmp, cmp_act);
    brp_act *out = malloc((na + 1) * sizeof *out);
    for (uint32_t q = 0; q < na; q++) out[q] = tmp[q].a;
    free(tmp); *acts_out = out; *nacts = na;
    return 0;
}

static uint32_t rec_lower(brp_result *R, uint64_t off) {
    uint32_t lo = 0, hi = R->nrec;
    while (lo < hi) { uint32_t m = (lo + hi) / 2; if (R->recs[m].start < off) lo = m + 1; else hi = m; }
    return lo;
}

static int do_ingest(brp_result *R, scan_t *S, const brp_act *act, brp_prog *P) {
    chunk_t *C = R->chunks, *SK = &R->chunks[R->nchunks];
    size_t total = 0; for (uint32_t k = 0; k < R->nchunks; k++) total += C[k].nc;
    size_t cap = total + S->np + 16;
    free(R->out); free(R->ts); free(R->fend); free(R->cum); R->cum = NULL;
    R->out = malloc(cap * sizeof(brp_cmd)); R->nout = 0;
    size_t fcap = 1024, nf = 0; R->ts = malloc(fcap * 8); R->fend = malloc(fcap * 8);
    R->stop_rec = -1; memset(R->seen, 0, sizeof R->seen); R->bad = 0; R->has_ss = 0; R->has_scene = 0;
    int64_t t = 0, lad = 0; int has_lad = 0, run, ended = 0, skip_a = 0, stop_a = 0; int64_t skip = 0, stop = 0, sid = 0; int has_sid = 0;
    uint32_t ri0 = 0;
    if (act) {
        R->has_ss = S->has_ss; R->ss = S->ss;
        for (uint32_t q = 0; q < act->npre; q++) {
            const pre_t *pr = &S->pre[act->pad + q]; rec_t *rr = &R->recs[pr->rec];
            brp_cmd *e = &R->out[R->nout]; memset(e, 0, sizeof *e); e->rec = pr->rec;
            int r = parse_one(SK, rr->p + pr->cbeg, pr->clen, pr->cbeg, e);
            if (r == 0) { e->flags |= F_INJ; R->nout++; }
        }
        skip_a = 1; skip = act->sid; sid = act->sid; has_sid = 1; run = 0;
        if (!act->cur) { stop_a = 1; stop = act->sid; }
        ri0 = rec_lower(R, act->off);
    } else run = 1;
    PG_PHASE(P, PH_INGEST, R->nrec - ri0);
    for (uint32_t i = ri0; i < R->nrec && !ended; i++) {
        if (P && !((i - ri0) & 1023)) { PG_STORE(P, done, (uint64_t)(i - ri0)); if (PG_CANCELLED(P)) return 1; }
        rec_t *r = &R->recs[i];
        if (r->kind == K_DECFAIL) { ended = 1; break; }
        if (r->kind == K_RAW2) { R->seen[49]++; R->out[R->nout++] = C[r->chunk].cmds[r->e0]; continue; }
        if (r->kind != K_CMDS) continue;
        const brp_cmd *es = C[r->chunk].cmds + r->e0;
        for (uint32_t q = 0; q < r->ne; q++) {
            const brp_cmd *e = &es[q]; uint8_t op = e->op;
            if (skip_a) { if (!(op == 2 && e->shape >= 1 && e->n[0] == skip)) continue; skip_a = 0; }
            if (stop_a && op == 3 && e->shape >= 1 && e->n[0] == stop) { ended = 1; R->stop_rec = (int32_t)i; break; }
            if (e->flags & F_EXPFAIL) { R->bad++; continue; }
            R->seen[op]++;
            if (e->flags & F_BAD) { R->bad++; continue; }
            if (e->flags & F_NOARGS) continue;
            if (op == 2 && !R->has_ss) { R->ss = e->n[0]; R->has_ss = 1; }
            if (op == 6) { R->scene = e->n[0]; R->has_scene = 1; } else if (op == 2) { lad = e->n[0]; has_lad = 1; }
            if (!run && (op == 1 || op == 65) && has_sid && e->n[0] == sid) run = 1;
            R->out[R->nout++] = *e;
            if (run && (op == 0 || op == 65)) {
                if (nf == fcap) { fcap *= 2; R->ts = realloc(R->ts, fcap * 8); R->fend = realloc(R->fend, fcap * 8); }
                R->ts[nf] = t; R->fend[nf] = R->nout; nf++;
                t += op == 0 ? e->n[0] : e->n[1];
            }
        }
    }
    uint64_t last = nf ? R->fend[nf - 1] : 0;
    if (R->nout > last) {
        if (nf == fcap) { fcap *= 2; R->ts = realloc(R->ts, fcap * 8); R->fend = realloc(R->fend, fcap * 8); }
        R->ts[nf] = t; R->fend[nf] = R->nout; nf++;
    }
    R->nframes = nf; R->ms = t;
    int64_t csid = 0; int hasc = 0;
    if (act) { csid = act->sid; hasc = 1; }
    else if (R->has_scene) { csid = R->scene; hasc = 1; } else if (has_lad) { csid = lad; hasc = 1; }
    if (!R->has_scene && act) {   }
    if (act) { R->scene = act->sid; R->has_scene = 1; } else if (!R->has_scene && has_lad) { R->scene = lad; R->has_scene = 1; }
    R->cum = malloc((nf + 1) * 8); R->cum[0] = 0;
    uint64_t b = 0;
    for (size_t k = 0; k < nf; k++) {
        int64_t n = 0;
        if (hasc) for (uint64_t q = b; q < R->fend[k]; q++) { const brp_cmd *e = &R->out[q]; if ((e->op == 1 || e->op == 65) && e->n[0] == csid) n++; }
        R->cum[k + 1] = R->cum[k] + n; b = R->fend[k];
    }
    return 0;
}

/* ---- 1.7 replays (protocol 24-37): converted in memory to the modern stream ---- */
#define BRP_LEG_MIN 24
#define BRP_LEG_MAX 37
#define BRP_LEG_OUT 56
#define LEG_BAD (-5)
#define LEG_OOM (-12)

typedef struct { uint8_t *b; size_t n, cap; } obuf_t;

static int ob_need(obuf_t *o, size_t add) {
    size_t need = o->n + add;
    if (need > o->cap) {
        size_t c = o->cap ? o->cap : 4096; while (c < need) c <<= 1;
        uint8_t *p = realloc(o->b, c); if (!p) return 0;
        o->b = p; o->cap = c;
    }
    return 1;
}
#define OB(o, add) do { if (!ob_need((o), (add))) return LEG_OOM; } while (0)

static int ob_varint(obuf_t *o, uint64_t v) {
    OB(o, 10);
    while (v >= 0x80) { o->b[o->n++] = (uint8_t)((v & 0x7F) | 0x80); v >>= 7; }
    o->b[o->n++] = (uint8_t)v; return 0;
}
static int ob_zz(obuf_t *o, int32_t v) { return ob_varint(o, ((uint32_t)v << 1) ^ (uint32_t)(v >> 31)); }
static int ob_put(obuf_t *o, const uint8_t *s, size_t k) { OB(o, k); memcpy(o->b + o->n, s, k); o->n += k; return 0; }

static inline int32_t ld_i32(const uint8_t *p) { int32_t v; memcpy(&v, p, 4); return v; }
static inline uint32_t ld_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint32_t ld_u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }

static const char *const LLAY[56] = {
    [0] = "i", [1] = "i", [2] = "ii", [3] = "i", [4] = "iii", [5] = "i", [6] = "i", [7] = "i",
    [8] = "ii", [9] = "i", [10] = "iiB", [11] = "iis", [12] = "i", [13] = "iis", [14] = "i",
    [15] = "iis", [16] = "i", [17] = "iis", [18] = "i", [19] = "iiii", [20] = "iiB",
    [21] = "iif", [22] = "iii", [23] = "iii", [24] = "iiiF", [25] = "iiiI", [26] = "iis",
    [27] = "iii", [28] = "ii", [29] = "iiiI", [32] = "iiiI", [33] = "iii", [34] = "ii",
    [35] = "iiiI", [36] = "iii", [37] = "ii", [38] = "iiiI", [39] = "iii", [40] = "ii",
    [41] = "iiiI", [42] = "iii", [43] = "ii", [44] = "iiiI", [45] = "iffff", [46] = "if",
    [47] = "iiiiffffffff", [48] = "", [50] = "sfff", [51] = "iisfffffffff", [54] = "f",
};

static int lcmd(obuf_t *o, const uint8_t *c, size_t n) {
    if (!n) return LEG_BAD;
    uint8_t op = c[0];
    const char *lay = op < 56 ? LLAY[op] : NULL;
    if (!lay) return LEG_BAD;
    OB(o, 1); o->b[o->n++] = op;
    size_t p = 1; int64_t last = 0; int r;
    for (const char *t = lay; *t; t++) {
        switch (*t) {
        case 'i':
            if (p + 4 > n) return LEG_BAD;
            last = ld_i32(c + p); p += 4;
            if ((r = ob_zz(o, (int32_t)last))) return r;
            break;
        case 'f':
            if (p + 4 > n) return LEG_BAD;
            if ((r = ob_put(o, c + p, 4))) return r;
            p += 4; break;
        case 's': {
            if (p + 4 > n) return LEG_BAD;
            int32_t k = ld_i32(c + p); p += 4;
            if (k < 0 || p + (size_t)k > n) return LEG_BAD;
            if ((r = ob_zz(o, k)) || (r = ob_put(o, c + p, (size_t)k))) return r;
            p += (size_t)k; break; }
        case 'B':
            if (last < 0 || p + (size_t)last > n) return LEG_BAD;
            if ((r = ob_put(o, c + p, (size_t)last))) return r;
            p += (size_t)last; break;
        case 'F':
            if (last < 0 || p + (size_t)last * 4 > n) return LEG_BAD;
            if ((r = ob_put(o, c + p, (size_t)last * 4))) return r;
            p += (size_t)last * 4; break;
        case 'I':
            if (last < 0 || p + (size_t)last * 4 > n) return LEG_BAD;
            for (int64_t q = 0; q < last; q++) if ((r = ob_zz(o, ld_i32(c + p + 4 * q)))) return r;
            p += (size_t)last * 4; break;
        }
    }
    if (p != n) return LEG_BAD;
    if (op == 51) {
        static const uint8_t one3[12] = {0,0,0x80,0x3F, 0,0,0x80,0x3F, 0,0,0x80,0x3F};
        if ((r = ob_put(o, one3, 12))) return r;
    }
    return 0;
}

static double dfloor(double x) { double t = (double)(int64_t)x; return t > x ? t - 1.0 : t; }
static double pymin(double a, double b) { return b < a ? b : a; }
static double pymax(double a, double b) { return b > a ? b : a; }

static double half_be(const uint8_t *p) {
    unsigned h = ((unsigned)p[0] << 8) | p[1];
    int s = h >> 15, e = (h >> 10) & 31; unsigned m = h & 1023; double v;
    if (e == 0) v = (double)m * 5.9604644775390625e-08;
    else if (e == 31) v = m ? __builtin_nan("") : __builtin_inf();
    else { double sc = 1.0; int ex = e - 25; while (ex > 0) { sc *= 2.0; ex--; } while (ex < 0) { sc *= 0.5; ex++; } v = (double)(1024 + m) * sc; }
    return s ? -v : v;
}

static uint32_t lquat(const double *q) {
    int big = 0;
    for (int i = 1; i < 4; i++) if ((q[i] < 0 ? -q[i] : q[i]) > (q[big] < 0 ? -q[big] : q[big])) big = i;
    double sign = q[big] < 0 ? -1.0 : 1.0;
    uint32_t packed = (uint32_t)big; int sh = 2;
    for (int i = 0; i < 4; i++) {
        if (i == big) continue;
        double v = pymax(-0.70710678, pymin(0.70710678, q[i] * sign));
        int64_t bits = (int64_t)dfloor((v / 0.70710678 * 0.5 + 0.5) * 1023.0 + 0.5);
        packed |= ((uint32_t)bits & 0x3FFu) << sh; sh += 10;
    }
    return packed;
}

static int lbody(obuf_t *o, const uint8_t *b, size_t n, size_t *pp) {
    size_t p = *pp;
    if (p + 21 > n) return LEG_BAD;
    uint8_t fl = b[p++]; float pos[3]; memcpy(pos, b + p, 12); p += 12;
    double q[4]; for (int i = 0; i < 4; i++) q[i] = half_be(b + p + 2 * i);
    p += 8;
    OB(o, 17);
    o->b[o->n++] = fl & 0x7F;
    for (int i = 0; i < 3; i++) {
        double x = (double)pos[i] * 1000.0 + 0.5;
        if (x != x || x > 1e300 || x < -1e300) return LEG_BAD;
        if (x > 9e9) x = 9e9;
        if (x < -9e9) x = -9e9;
        int64_t mm = (int64_t)dfloor(x);
        if (mm > 0x7FFFFF) mm = 0x7FFFFF;
        if (mm < -0x800000) mm = -0x800000;
        uint32_t u = (uint32_t)mm & 0xFFFFFFu;
        o->b[o->n++] = (uint8_t)u; o->b[o->n++] = (uint8_t)(u >> 8); o->b[o->n++] = (uint8_t)(u >> 16);
    }
    uint32_t pk = lquat(q);
    o->b[o->n++] = (uint8_t)pk; o->b[o->n++] = (uint8_t)(pk >> 8); o->b[o->n++] = (uint8_t)(pk >> 16); o->b[o->n++] = (uint8_t)(pk >> 24);
    for (int i = 0; i < 3; i++) {
        for (int k = 0; k < 2; k++) {
            if (fl & (1 << (k ? 3 + i : i))) {
                if (p + 2 > n) return LEG_BAD;
                OB(o, 2); o->b[o->n++] = b[p + 1]; o->b[o->n++] = b[p]; p += 2;
            }
        }
    }
    *pp = p; return 0;
}

static int lcorr(obuf_t *o, const uint8_t *m, size_t L) {
    if (L < 4) return LEG_BAD;
    int r;
    OB(o, 2); o->b[o->n++] = 2; o->b[o->n++] = m[1];
    size_t p = 2; uint32_t nc = ld_u16(m + p); p += 2;
    if ((r = ob_varint(o, nc))) return r;
    for (uint32_t k = 0; k < nc; k++) {
        if (p + 5 > L) return LEG_BAD;
        uint32_t nid = ld_u32(m + p); p += 4;
        uint8_t nb = m[p++];
        if ((r = ob_varint(o, nid))) return r;
        OB(o, 1); o->b[o->n++] = nb;
        for (unsigned j = 0; j < nb; j++) {
            if (p + 3 > L) return LEG_BAD;
            uint8_t bid = m[p]; uint32_t ln = ld_u16(m + p + 1); p += 3;
            OB(o, 1); o->b[o->n++] = bid;
            size_t st = p;
            if ((r = lbody(o, m, L, &p))) return r;
            if (p - st != ln) return LEG_BAD;
        }
        if (p + 2 > L) return LEG_BAD;
        uint32_t cl = ld_u16(m + p); p += 2;
        if (p + cl > L) return LEG_BAD;
        if ((r = ob_varint(o, cl)) || (r = ob_put(o, m + p, cl))) return r;
        p += cl;
    }
    return p == L ? 0 : LEG_BAD;
}

static int lmsg(obuf_t *o, obuf_t *sc, const uint8_t *m, size_t L) {
    int r;
    if (!L) return 0;
    if (m[0] == 1) {
        OB(o, 1); o->b[o->n++] = 1;
        size_t p = 1;
        while (p < L) {
            if (p + 2 > L) return LEG_BAD;
            size_t n = ld_u16(m + p); p += 2;
            if (p + n > L) return LEG_BAD;
            sc->n = 0;
            if ((r = lcmd(sc, m + p, n))) return r;
            if ((r = ob_varint(o, sc->n)) || (r = ob_put(o, sc->b, sc->n))) return r;
            p += n;
        }
        return 0;
    }
    if (m[0] == 2) return lcorr(o, m, L);
    return ob_put(o, m, L);
}

static int next_rec_ok(const uint8_t *d, size_t n, size_t q) {
    if (q >= n) return 0;
    size_t l = d[q], s = q + 1;
    if (l == 254) { if (s + 2 > n) return 0; l = ld_u16(d + s); s += 2; }
    else if (l == 255) { if (s + 4 > n) return 0; l = ld_u32(d + s); s += 4; }
    return s + l <= n;
}

/* Converts a protocol 24-37 stream into a protocol 56 stream (malloc'd). */
static int legacy_convert(const uint8_t *d, size_t n, uint8_t **out, size_t *outn, brp_prog *P) {
    obuf_t o = {0}, sc = {0}, rec = {0};
    chunk_t ck; memset(&ck, 0, sizeof ck);
    int rc = 0;
    static const uint8_t hdr[10] = {0x25, 0x47, 0x01, 0x00, BRP_LEG_OUT, 0, 0, 0, 0, 0};
    PG_PHASE(P, PH_INDEX, n);
    if (!ob_need(&o, n + 64)) { rc = LEG_OOM; goto done; }
    memcpy(o.b, hdr, 10); o.n = 10;
    uint32_t cnt = 0;
    for (size_t q = 6; q < n;) {
        if (P && !(cnt++ & 255)) { PG_STORE(P, done, (uint64_t)q); if (PG_CANCELLED(P)) { rc = -20; goto done; } }
        size_t l = d[q], s = q + 1;
        if (l == 254) { if (s + 2 > n) break; l = ld_u16(d + s); s += 2; }
        else if (l == 255) { if (s + 4 > n) break; l = ld_u32(d + s); s += 4; }
        if (s + l > n) break;
        size_t end = s + l;
        const uint8_t *sp = d + s, *raw = sp; size_t rl = l; int r = 0;
        if (l && (sp[0] >> 7)) {
            ck.alen = 0; size_t ao;
            long m = huff(sp, l, n - (s + 1), &ck, &ao);
            if (m < 0) r = LEG_BAD; else { raw = ck.arena + ao; rl = (size_t)m; }
        }
        rec.n = 0;
        if (!r) r = lmsg(&rec, &sc, raw, rl);
        if (r == 0) {
            if (!ob_need(&o, rec.n + 5)) { rc = LEG_OOM; goto done; }
            if (rec.n < 254) o.b[o.n++] = (uint8_t)rec.n;
            else if (rec.n < 65536) { o.b[o.n++] = 254; uint16_t x = (uint16_t)rec.n; memcpy(o.b + o.n, &x, 2); o.n += 2; }
            else { o.b[o.n++] = 255; uint32_t x = (uint32_t)rec.n; memcpy(o.b + o.n, &x, 4); o.n += 4; }
            memcpy(o.b + o.n, rec.b, rec.n); o.n += rec.n;
        } else if (r == LEG_OOM) { rc = LEG_OOM; goto done; }
        else {
            /* a damaged final record is dropped; damage anywhere else is an error */
            if (next_rec_ok(d, n, end)) { rc = LEG_BAD; goto done; }
            break;
        }
        q = end;
    }
done:
    free(sc.b); free(rec.b); free(ck.arena);
    if (rc) { free(o.b); return rc; }
    *out = o.b; *outn = o.n; return 0;
}

void brp_free(brp_result *R);
static brp_result *parse_impl(const uint8_t *d, size_t n, int nthreads, int *err, int has_sel, int64_t sel_sid, uint64_t sel_off, int mode, brp_prog *P) {
    pthread_once(&once, init_tables);
    double T0 = now(); int e0; if (!err) err = &e0; *err = 0;
    if (n < 6 || *(const uint32_t *)d != BRP_MAGIC) { *err = -1; return NULL; }
    uint16_t ver; memcpy(&ver, d + 4, 2);
    uint8_t *cv = NULL;
    if (ver >= BRP_LEG_MIN && ver <= BRP_LEG_MAX) {
        size_t cn; int ce = legacy_convert(d, n, &cv, &cn, P);
        if (ce) { *err = ce; return NULL; }
        d = cv; n = cn; memcpy(&ver, d + 4, 2);
    } else if (ver < 44) { *err = -2; return NULL; }
    brp_result *R = calloc(1, sizeof *R);
#define FAIL(code) do { *err = (code); free(R->pk_off); free(R->pk_len); free(R); free(cv); return NULL; } while (0)
    R->d = d; R->dn = n; R->version = ver;
    size_t p = 6; uint32_t c;
    if (p + 4 > n) FAIL(-3);
    memcpy(&c, d + p, 4); p += 4;
    R->pk_off = malloc((c + 1) * 4); R->pk_len = malloc((c + 1) * 4);
    for (uint32_t i = 0; i < c; i++) {
        uint32_t k; if (p + 4 > n) FAIL(-3);
        memcpy(&k, d + p, 4); R->pk_off[i] = (uint32_t)(p + 4); R->pk_len[i] = k; p += 4 + (size_t)k;
    }
    if (p > n) FAIL(-3);
    R->npk = c; R->hdr_end = p;
    PG_PHASE(P, PH_INDEX, 0);
    double t1 = now();
    size_t rcap = 1024; R->recs = malloc(rcap * sizeof(rec_t)); uint32_t nrec = 0;
    for (size_t q = p; q < n;) {
        size_t l = d[q], s = q + 1;
        if (l == 254) { if (s + 2 > n) break; uint16_t x; memcpy(&x, d + s, 2); l = x; s += 2; }
        else if (l == 255) { if (s + 4 > n) break; uint32_t x; memcpy(&x, d + s, 4); l = x; s += 4; }
        if (s + l > n) break;
        if (nrec == rcap) { rcap *= 2; R->recs = realloc(R->recs, rcap * sizeof(rec_t)); }
        rec_t *r = &R->recs[nrec++]; memset(r, 0, sizeof *r);
        r->start = q; r->poff = s; r->end = s + l;
        q = s + l;
    }
    R->nrec = nrec;
    R->t_frame = now() - t1;

    if (nthreads <= 0) nthreads = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (nthreads < 1) nthreads = 1;
    uint32_t csz = nrec / ((uint32_t)nthreads * 8); if (csz < 4) csz = 4;
    uint32_t nch = (nrec + csz - 1) / csz; if (!nch) nch = 1;
    R->nchunks = nch; R->nthreads = (uint32_t)nthreads;
    R->chunks = calloc(nch + 1, sizeof(chunk_t));
    R->chunks[nch].arena = cv;   /* spare chunk (unused for decoding) owns the converted stream; freed by brp_free */
    for (uint32_t i = 0; i < nrec; i++) R->recs[i].chunk = i / csz;
    pctx cx = {.d = d, .dn = n, .recs = R->recs, .chunks = R->chunks, .nrec = nrec, .csz = csz, .nch = nch, .wsp = (uint32_t)(mode == 1), .P = P};
    atomic_init(&cx.next, 0);
    PG_PHASE(P, PH_DECODE, nrec);
    double t2 = now();
    int nt = nthreads < (int)nch ? nthreads : (int)nch;
    pthread_t th[256]; if (nt > 256) nt = 256;
    for (int i = 1; i < nt; i++) pthread_create(&th[i], NULL, worker, &cx);
    worker(&cx);
    for (int i = 1; i < nt; i++) pthread_join(th[i], NULL);
    R->t_par = now() - t2;
    if (PG_CANCELLED(P)) { brp_free(R); *err = -20; return NULL; }
    if (mode == 1) { R->t_total = now() - T0; PG_STORE(P, phase, (int32_t)PH_DONE); return R; }

    double t3 = now();
    scan_t S; memset(&S, 0, sizeof S);
    PG_PHASE(P, PH_SCAN, R->nrec);
    if (do_scan(R, &S, &R->acts, &R->nacts, P)) { free(S.lives); free(S.live); free(S.sres); free(S.pre); brp_free(R); *err = -20; return NULL; }
    R->t_scan = now() - t3;

    double t4 = now();
    const brp_act *act = NULL;
    if (has_sel) {
        for (uint32_t i = 0; i < R->nacts; i++) if (R->acts[i].sid == sel_sid && R->acts[i].off == sel_off) { act = &R->acts[i]; break; }
        if (!act) { free(S.lives); free(S.live); free(S.sres); free(S.pre); brp_free(R); *err = -4; return NULL; }
    } else {
        for (uint32_t i = 0; i < R->nacts; i++) if (R->acts[i].cur) { act = &R->acts[i]; break; }
    }
    int cx_ = do_ingest(R, &S, act, P);
    R->used_act = act != NULL;
    if (!cx_ && act && act->cur && act->off != R->hdr_end && R->nframes == 0) { cx_ = do_ingest(R, &S, NULL, P); R->used_act = 0; }
    R->t_ingest = now() - t4;
    free(S.lives); free(S.live); free(S.sres); free(S.pre);
    if (cx_) { brp_free(R); *err = -20; return NULL; }
    R->t_total = now() - T0;
    PG_STORE(P, phase, (int32_t)PH_DONE);
    return R;
}

brp_result *brp_parse(const uint8_t *d, size_t n, int nthreads, int *err) { return parse_impl(d, n, nthreads, err, 0, 0, 0, 0, NULL); }

brp_result *brp_parse_act(const uint8_t *d, size_t n, int nthreads, int *err, int64_t sid, uint64_t off) { return parse_impl(d, n, nthreads, err, 1, sid, off, 0, NULL); }

static brp_result *open_impl(const char *path, size_t cap, int nthreads, int *err, int has_sel, int64_t sid, uint64_t off, int mode, brp_prog *P) {
    int e0; if (!err) err = &e0; *err = 0;
    int fd = open(path, O_RDONLY); if (fd < 0) { *err = -10; return NULL; }
    struct stat st; if (fstat(fd, &st) != 0) { close(fd); *err = -11; return NULL; }
    size_t want = (size_t)st.st_size; if (cap && want > cap) want = cap;
    uint8_t *b = malloc(want + 8); if (!b) { close(fd); *err = -12; return NULL; }
    size_t got = 0;
    PG_PHASE(P, PH_READ, want);
    while (got < want) {
        size_t m = want - got; if (m > ((size_t)4 << 20)) m = (size_t)4 << 20;
        ssize_t k = read(fd, b + got, m); if (k <= 0) break; got += (size_t)k;
        PG_STORE(P, done, (uint64_t)got);
        if (PG_CANCELLED(P)) { close(fd); free(b); *err = -20; return NULL; }
    }
    close(fd);
    brp_result *R = parse_impl(b, got, nthreads, err, has_sel, sid, off, mode, P);
    if (!R) { free(b); return NULL; }
    R->own = b;
    return R;
}

brp_result *brp_open(const char *path, size_t cap, int nthreads, int *err, int has_sel, int64_t sid, uint64_t off) { return open_impl(path, cap, nthreads, err, has_sel, sid, off, 0, NULL); }

brp_result *brp_open_x(const char *path, size_t cap, int nthreads, int *err) { return open_impl(path, cap, nthreads, err, 0, 0, 0, 1, NULL); }

brp_result *brp_open_p(const char *path, size_t cap, int nthreads, int *err, int has_sel, int64_t sid, uint64_t off, brp_prog *P) { return open_impl(path, cap, nthreads, err, has_sel, sid, off, 0, P); }

brp_result *brp_open_xp(const char *path, size_t cap, int nthreads, int *err, brp_prog *P) { return open_impl(path, cap, nthreads, err, 0, 0, 0, 1, P); }

void brp_close(brp_result *R) { if (!R) return; uint8_t *b = R->own; brp_free(R); free(b); }

size_t brp_sizeof(int w) { switch (w) { case 0: return sizeof(brp_cmd); case 1: return sizeof(brp_act); case 2: return sizeof(brp_result); case 3: return sizeof(rec_t); case 4: return sizeof(chunk_t); case 5: return sizeof(brp_prog); } return 0; }

const char *brp_version(void) { return BRP_VERSION; }

const char *brp_build(void) { return "brp " BRP_VERSION " api4 " __DATE__ " " __TIME__; }

brp_result *brp_parse_file(const char *path, int nthreads, int *err, uint8_t **buf_out) {
    int fd = open(path, O_RDONLY); if (fd < 0) { if (err) *err = -10; return NULL; }
    struct stat st; fstat(fd, &st);
    uint8_t *b = malloc((size_t)st.st_size + 8); size_t got = 0;
    while (got < (size_t)st.st_size) { ssize_t k = read(fd, b + got, (size_t)st.st_size - got); if (k <= 0) break; got += (size_t)k; }
    close(fd);
    brp_result *R = brp_parse(b, got, nthreads, err);
    if (!R) { free(b); return NULL; }
    if (buf_out) *buf_out = b;
    return R;
}

void brp_free(brp_result *R) {
    if (!R) return;
    for (uint32_t k = 0; k <= R->nchunks; k++) { chunk_t *c = &R->chunks[k]; free(c->arena); free(c->ints); free(c->fl); free(c->cmds); free(c->sev); free(c->sp); }
    free(R->chunks); free(R->recs); free(R->acts); free(R->out); free(R->ts); free(R->fend); free(R->cum);
    free(R->co); free(R->ct); free(R->pk_off); free(R->pk_len); free(R);
}

static inline const chunk_t *pool_of(const brp_result *R, const brp_cmd *e) { return &R->chunks[(e->flags & F_INJ) ? R->nchunks : R->recs[e->rec].chunk]; }
const int32_t *brp_ints(const brp_result *R, const brp_cmd *e) { return pool_of(R, e)->ints + e->off; }
const float *brp_floats(const brp_result *R, const brp_cmd *e) { return pool_of(R, e)->fl + (e->op == 66 ? (uint32_t)e->n[0] : e->off); }
const uint8_t *brp_bytes(const brp_result *R, const brp_cmd *e) { return R->recs[e->rec].p + e->off; }

#ifdef BRP_MAIN
static int cmpd(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return (x > y) - (x < y); }
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--version")) { puts("libbrp " BRP_VERSION); return 0; }
    if (argc < 2) { fprintf(stderr, "usage: %s file.brp [threads] [iters]\n", argv[0]); return 1; }
    int th = argc > 2 ? atoi(argv[2]) : 0, it = argc > 3 ? atoi(argv[3]) : 20;
    double *tt = malloc(it * sizeof *tt), *tp = malloc(it * sizeof *tp);
    for (int i = 0; i < it; i++) {
        int err; uint8_t *buf = NULL;
        double a = now(); brp_result *R = brp_parse_file(argv[1], th, &err, &buf); double b = now();
        if (!R) { fprintf(stderr, "error %d\n", err); return 1; }
        tt[i] = b - a; tp[i] = R->t_par;
        if (i == it - 1)
            printf("threads=%u rec=%u frames=%zu ms=%lld bad=%llu acts=%u | frame %.3fms par %.3fms scan %.3fms ingest %.3fms\n",
                R->nthreads, R->nrec, R->nframes, (long long)R->ms, (unsigned long long)R->bad, R->nacts,
                R->t_frame * 1e3, R->t_par * 1e3, R->t_scan * 1e3, R->t_ingest * 1e3);
        brp_free(R); free(buf);
    }
    qsort(tt, it, sizeof *tt, cmpd); qsort(tp, it, sizeof *tp, cmpd);
    printf("median total (incl. file read) %.3f ms, min %.3f ms | median parallel stage %.3f ms\n", tt[it / 2] * 1e3, tt[0] * 1e3, tp[it / 2] * 1e3);
    return 0;
}
#endif
