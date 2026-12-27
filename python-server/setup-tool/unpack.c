/* Unpacks zlib data (RFC 1950, 1951): AOL packs the text of longer messages this way. */
#include <windows.h>
#include <string.h>
#include "unpack.h"

struct state { const BYTE *in, *end; BYTE *out; size_t size, room; DWORD bits; int count; BOOL bad; };
struct codes { WORD count[16], symbol[288]; };

static int bits(struct state *s, int need) {
    int value;
    while (s->count < need) {
        if (s->in == s->end) { s->bad = TRUE; return 0; }
        s->bits |= (DWORD)*s->in++ << s->count;
        s->count += 8;
    }
    value = s->bits & ((1u << need) - 1);
    s->bits >>= need;
    s->count -= need;
    return value;
}

static void put(struct state *s, BYTE value) {
    if (s->size == s->room) s->bad = TRUE;
    else s->out[s->size++] = value;
}

/* FALSE if there are more codes than fit. */
static BOOL make_codes(struct codes *c, const BYTE *lengths, int n) {
    WORD at[16];
    int i, left = 1;
    memset(c, 0, sizeof *c);
    for (i = 0; i < n; i++) c->count[lengths[i]]++;
    c->count[0] = 0;
    for (i = 1; i < 16; i++) if ((left = left * 2 - c->count[i]) < 0) return FALSE;
    for (at[1] = 0, i = 1; i < 15; i++) at[i + 1] = at[i] + c->count[i];
    for (i = 0; i < n; i++) if (lengths[i]) c->symbol[at[lengths[i]]++] = (WORD)i;
    return TRUE;
}

static int symbol(struct state *s, const struct codes *c) {
    int code = 0, first = 0, index = 0, i;
    for (i = 1; i < 16; i++) {
        code |= bits(s, 1);
        if (s->bad) return 0;
        if (code - first < c->count[i]) return c->symbol[index + code - first];
        index += c->count[i];
        first = (first + c->count[i]) << 1;
        code <<= 1;
    }
    s->bad = TRUE;
    return 0;
}

static void copy(struct state *s, const struct codes *lengths, const struct codes *distances) {
    static const WORD LENGTH[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const BYTE LENGTH_BITS[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const WORD DISTANCE[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073,
                                      4097, 6145, 8193, 12289, 16385, 24577};
    int what, size, back;
    while (!s->bad && (what = symbol(s, lengths)) != 256) {
        if (what < 256) { if (!s->bad) put(s, (BYTE)what); continue; }
        if ((what -= 257) >= 29) { s->bad = TRUE; return; }
        size = LENGTH[what] + bits(s, LENGTH_BITS[what]);
        what = symbol(s, distances);
        if (what >= 30) { s->bad = TRUE; return; }
        back = DISTANCE[what] + bits(s, what < 4 ? 0 : what / 2 - 1);
        if ((size_t)back > s->size) s->bad = TRUE;
        for (; size && !s->bad; size--) put(s, s->out[s->size - back]);
    }
}

static void block(struct state *s, int kind) {
    static const BYTE ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    BYTE sizes[320];
    struct codes lengths, distances;
    int i, n, m, count, what, value;
    if (kind == 0) {
        s->bits = s->count = 0;
        n = bits(s, 16);
        if ((bits(s, 16) ^ 0xFFFF) != n) s->bad = TRUE;
        for (; n && !s->bad; n--) put(s, (BYTE)bits(s, 8));
        return;
    }
    memset(sizes, 0, sizeof sizes);
    if (kind == 1) {
        n = 288, m = 30;
        for (i = 0; i < 288; i++) sizes[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
        for (; i < 318; i++) sizes[i] = 5;
    } else {
        n = bits(s, 5) + 257, m = bits(s, 5) + 1, count = bits(s, 4) + 4;
        if (kind == 3 || n > 286 || m > 30) { s->bad = TRUE; return; }
        for (i = 0; i < count; i++) sizes[ORDER[i]] = (BYTE)bits(s, 3);
        if (!make_codes(&lengths, sizes, 19)) { s->bad = TRUE; return; }
        memset(sizes, 0, sizeof sizes);
        for (i = 0; i < n + m && !s->bad;) {
            if ((what = symbol(s, &lengths)) < 16) { sizes[i++] = (BYTE)what; continue; }
            if (what == 16 && !i) { s->bad = TRUE; return; }
            value = what == 16 ? sizes[i - 1] : 0;
            count = what == 16 ? 3 + bits(s, 2) : what == 17 ? 3 + bits(s, 3) : 11 + bits(s, 7);
            if (i + count > n + m) { s->bad = TRUE; return; }
            while (count--) sizes[i++] = (BYTE)value;
        }
    }
    if (s->bad || !make_codes(&lengths, sizes, n) || !make_codes(&distances, sizes + n, m)) s->bad = TRUE;
    else copy(s, &lengths, &distances);
}

BOOL unpack(const BYTE *data, size_t size, BYTE *to, size_t room, size_t *got) {
    struct state s = {data + 2, data + size, to, 0, room, 0, 0, FALSE};
    int last;
    DWORD a = 1, b = 0, i;
    if (size < 6 || (data[0] & 15) != 8 || (data[0] << 8 | data[1]) % 31 || data[1] & 32) return FALSE;
    do {
        last = bits(&s, 1);
        block(&s, bits(&s, 2));
    } while (!last && !s.bad);
    for (i = 0; i < s.size; i++) a = (a + to[i]) % 65521, b = (b + a) % 65521;
    *got = s.size;
    return !s.bad && s.end - s.in >= 4 && (b << 16 | a) == ((DWORD)s.in[0] << 24 | s.in[1] << 16 | s.in[2] << 8 | s.in[3]);
}
