/* Instant messages that the server's owner cannot read: finding them.
 *
 * AOL's messages run over a TCP connection of its own, whose packets travel inside the main
 * connection (tunnel.py). They must keep their size, or both ends would lose count. So the
 * words are blanked here and go to the server beside them, locked (mail98.c). On the other
 * PC the locked copy comes first, and the words are put back into the blanks.
 *
 * A message is a frame: 2A, channel, number[2], size[2]; for channel 2 family[2], type[2],
 * flags[2], request[4]. 4/6 is a message from AOL, 4/7 one for AOL: cookie[8], channel[2],
 * name, for AOL also who that is, and then fields of type[2], size[2], data. The fields are
 * what gets locked. Frames may be cut anywhere between packets.
 *
 * An away message (field 4 of 2/4) stays on this PC. The server gets a general sentence of the same size, and
 * asks for the words, locked, when somebody wants to read them (mail98.c). They come in field 4 of 2/6, after
 * who that is, and are filled in like those of a message.
 *
 * Whatever does not fit this picture is blanked, never passed on readable.
 */
#include <windows.h>
#include "libc98.h"
#include "im98.h"
#include "words.h"

#define NETWORK_HEAD 40
#define FIN 1
#define SYN 2
#define KEPT 0x10000 /* bytes for AOL that may be sent again; more than AOL's window */
#define MAX_WAITING 64
#define RECEIPT 3    /* fields the server takes out: they hold nothing */
#define STORE 6
/* What a message that was not locked must start with; 0xFF stands for the sizes. */
static const BYTE OPEN[] = "\0\2\xFF\xFF\5\1\0\1\1\1\1\xFF\xFF\0\0\0\0<B>[Not encrypted]</B> ";
static const char CLOSED[] = "[This message could not be unlocked.]";
static const char OPEN_AWAY[] = "<B>[Not encrypted]</B> ";
/* The first that fits is used. */
static const char *const AWAY[] = {"I am away from my computer right now.", "I am away.", "Away", ""};
static const char *const LOCKED_AWAY[] = {"[This away message could not be unlocked.]", "[Not unlocked]", ""};
static const char *const FOR_BUDDIES[] = {"Away. Only people on this member's Buddy List can read the message.", "Away", ""};

enum { START, NAME, ABOUT, FIELDS };
enum { COPY, CHECK, BLANK, SAY_LOCKED, SAY_BUDDIES };
enum { OTHER, MESSAGE, PROFILE, LIST }; /* what a frame is */
enum { AWAY_TYPE = 3, AWAY_TEXT = 4 };

struct side {
    BOOL started, broken;
    DWORD expected;       /* number of the next byte */
    /* the frame */
    DWORD at, size;
    BYTE head[16];
    int part;
    DWORD left;           /* bytes of the name, of "who that is", or of a field */
    BYTE field[4];
    int field_at, about;  /* about: fields still to come that say who the sender is */
    /* the message */
    struct im im;
    BOOL full;
    int how;
    size_t done;
    /* an away message */
    BOOL has_away, wide;  /* wide: two bytes for each letter */
    char type[64];
    size_t type_size;
    BYTE *list;           /* a request about the Buddy List */
};
struct waiting { struct waiting *next; struct im im; };

struct talk {
    BOOL (*leaving)(void *owner, struct im *im);
    void (*listed)(void *owner, BYTE type, const BYTE *data, size_t size);
    void *owner;
    BYTE away[AWAY_ROOM];
    size_t away_size;
    BYTE port[2];         /* AOL's end of the connection */
    struct side out, in;
    struct waiting *waiting; /* oldest first */
    BYTE kept[KEPT];
};

struct talk *talk_new(BOOL (*leaving)(void *owner, struct im *im), void (*listed)(void *owner, BYTE type, const BYTE *data, size_t size), void *owner) {
    struct talk *t = calloc(1, sizeof *t);
    if (t) t->leaving = leaving, t->listed = listed, t->owner = owner;
    return t;
}

static void forget(struct waiting **w) {
    struct waiting *next = (*w)->next;
    memset(*w, 0, sizeof **w);
    free(*w);
    *w = next;
}

void talk_end(struct talk *t) {
    if (!t) return;
    while (t->waiting) forget(&t->waiting);
    free(t->out.list);
    free(t->in.list);
    memset(t, 0, sizeof *t);
    free(t);
}

BOOL talk_arrived(struct talk *t, const struct im *im) {
    struct waiting **w, *new = malloc(sizeof *new);
    int count = 0;
    if (!new) return FALSE;
    new->next = NULL;
    new->im = *im;
    for (w = &t->waiting; *w; w = &(*w)->next) count++;
    *w = new;
    if (count == MAX_WAITING) forget(&t->waiting);
    return TRUE;
}

const BYTE *talk_away(const struct talk *t, size_t *size) {
    *size = t->away_size;
    return t->away_size ? t->away : NULL;
}

/* Byte "i" of a sentence that fills "size" bytes. */
static BYTE sentence(const char *const *choice, size_t i, size_t size, BOOL wide) {
    const char *text;
    size_t length;
    if (wide) {
        if (!(i & 1)) return 0;
        i /= 2, size /= 2;
    }
    while ((length = lstrlen(text = tr(*choice))) > size) choice++;
    return i < length ? text[i] : ' ';
}

BOOL im_automatic(const struct im *im) {
    size_t at, size;
    for (at = 0; at + 4 <= im->size; at += 4 + size) {
        size = im->text[at + 2] << 8 | im->text[at + 3];
        if (!im->text[at] && im->text[at + 1] == 4) return TRUE;
    }
    return FALSE;
}

void im_hide(struct im *im) {
    size_t at, size, part, length, i, end;
    BOOL wide;
    for (at = 0; at + 4 <= im->size; at = end) {
        size = im->text[at + 2] << 8 | im->text[at + 3];
        end = at + 4 + size;
        if (end > im->size) end = im->size;
        if (im->text[at] || (im->text[at + 1] != 2 && im->text[at + 1] != 4)) {
            for (i = at + 4; i < end; i++) im->text[i] = 0;
            continue;
        }
        if (im->text[at + 1] == 4) continue;
        for (part = at + 4; part + 4 <= end; part += 4 + length) { /* kind[2], size[2]; the words have kind 1, and their alphabet[4] first */
            length = im->text[part + 2] << 8 | im->text[part + 3];
            if (im->text[part] != 1) continue;
            wide = part + 6 <= end && im->text[part + 5] == 2;
            for (i = 4; i < length && part + 4 + i < end; i++) im->text[part + 4 + i] = sentence(AWAY, i - 4, length - 4, wide);
        }
    }
}

/* The fields of a message for AOL start here: decide what to put in them. */
static void arriving(struct talk *t, struct side *s) {
    struct waiting **w;
    struct im *im = &s->im;
    size_t size = s->size - s->at, words;
    s->how = CHECK;
    for (w = &t->waiting; *w; w = &(*w)->next)
        if (!memcmp((*w)->im.cookie, im->cookie, 8) && !memcmp((*w)->im.channel, im->channel, 2) && !lstrcmp((*w)->im.name, im->name)) {
            s->how = COPY;
            *im = (*w)->im;
            forget(w);
            break;
        }
    if (s->how == CHECK || im->size == size) return;
    memset(im->text, 0, sizeof im->text); /* it could not be opened, or was put into another place */
    im->size = size < IM_ROOM ? size : IM_ROOM;
    if (im->size < 18) return;
    memcpy(im->text, OPEN, 17);
    im->text[2] = (im->size - 4) >> 8, im->text[3] = (BYTE)(im->size - 4);
    im->text[11] = (im->size - 13) >> 8, im->text[12] = (BYTE)(im->size - 13);
    words = lstrlen(tr(CLOSED));
    if (words > im->size - 17) words = im->size - 17;
    memset(im->text + 17, ' ', im->size - 17);
    memcpy(im->text + 17, tr(CLOSED), words);
}

/* One byte of the fields, on its way to AOL. */
static void put_back(struct side *s, BYTE *b) {
    size_t i = s->done++;
    if (s->how == COPY) *b = i < s->im.size ? s->im.text[i] : 0;
    else {
        if (s->how == CHECK && (s->im.channel[0] || s->im.channel[1] != 1 || (i < sizeof OPEN - 1 && OPEN[i] != 0xFF && OPEN[i] != *b))) s->how = BLANK;
        if (s->how == BLANK) *b = 0;
        else if (i >= 17 && i < sizeof OPEN - 1) *b = tr(OPEN_AWAY)[i - 17]; /* of the same size in every language */
    }
}

static void collect(struct side *s, const BYTE *data, size_t size) {
    if (s->im.size + size > IM_ROOM) s->full = TRUE; /* the server refuses it */
    else memcpy(s->im.text + s->im.size, data, size), s->im.size += size;
}

/* One byte of the fields, on its way to the server. The size of each field stays readable. */
static void take_out(struct side *s, BYTE *b) {
    int kind;
    if (s->field_at < 4) {
        s->field[s->field_at++] = *b;
        if (s->field_at < 4) return;
        kind = s->field[0] << 8 | s->field[1];
        s->left = s->field[2] << 8 | s->field[3];
        if (kind != RECEIPT && kind != STORE) collect(s, s->field, 4);
    } else {
        kind = s->field[0] << 8 | s->field[1];
        if (kind != RECEIPT && kind != STORE) collect(s, b, 1);
        *b = 0;
        s->left--;
    }
    if (!s->left) s->field_at = 0;
}

/* The next byte of a row of fields. TRUE if it belongs to what is in one, not to its head. */
static BOOL in_field(struct side *s, BYTE b) {
    if (s->field_at < 4) {
        s->field[s->field_at++] = b;
        if (s->field_at < 4) return FALSE;
        s->left = s->field[2] << 8 | s->field[3];
        s->done = 0;
        if (s->field[1] == AWAY_TYPE) s->type_size = 0, s->wide = FALSE;
        if (!s->left) s->field_at = 0;
        return FALSE;
    }
    if (!--s->left) s->field_at = 0;
    return TRUE;
}

static BOOL is_field(const struct side *s, BYTE kind) { return !s->field[0] && s->field[1] == kind; }

/* What letters an away message uses: "...; charset=unicode-2-0" has two bytes for each. */
static void type_byte(struct side *s, BYTE b) {
    static const char WIDE[] = "unicode";
    if (s->type_size < sizeof s->type) s->type[s->type_size++] = b >= 'A' && b <= 'Z' ? b + 32 : b;
    if (s->type_size >= sizeof WIDE - 1 && !memcmp(s->type + s->type_size - (sizeof WIDE - 1), WIDE, sizeof WIDE - 1)) s->wide = TRUE;
}

/* One byte of 2/4, on its way to the server. */
static void away_leaving(struct side *s, BYTE *b) {
    BOOL inside = in_field(s, *b);
    if (is_field(s, AWAY_TEXT) && !s->has_away && (inside || !s->field_at || s->field_at == 4)) s->has_away = TRUE, s->im.size = 0;
    if (!inside) return;
    if (is_field(s, AWAY_TYPE)) type_byte(s, *b);
    else if (is_field(s, AWAY_TEXT)) {
        if (s->im.size < AWAY_ROOM) s->im.text[s->im.size++] = *b;
        *b = sentence(AWAY, s->done++, s->field[2] << 8 | s->field[3], s->wide);
    }
}

/* One byte of the fields of 2/6, on its way to AOL. */
static void away_arriving(struct talk *t, struct side *s, BYTE *b) {
    struct waiting **w;
    size_t size, i;
    BOOL inside = in_field(s, *b);
    if (inside && is_field(s, AWAY_TYPE)) type_byte(s, *b);
    if (!inside || !is_field(s, AWAY_TEXT)) return;
    size = s->field[2] << 8 | s->field[3], i = s->done++;
    if (!i) {
        s->how = *b ? CHECK : SAY_BUDDIES;
        for (w = &t->waiting; *w; w = &(*w)->next) /* one without words could not be opened */
            if (!memcmp((*w)->im.cookie, s->im.cookie, 8) && !lstrcmp((*w)->im.name, s->im.name)
                && (!(*w)->im.size || !memcmp((*w)->im.channel, AWAY_CHANNEL, 2))) {
                s->how = (*w)->im.size == size ? COPY : SAY_LOCKED;
                s->im = (*w)->im;
                forget(w);
                break;
            }
    }
    if (s->how == CHECK && i < sizeof OPEN_AWAY - 1 && OPEN_AWAY[i] != *b) s->how = BLANK;
    if (s->how == COPY) *b = s->im.text[i];
    else if (s->how == SAY_LOCKED) *b = sentence(LOCKED_AWAY, i, size, s->wide);
    else if (s->how == SAY_BUDDIES) *b = sentence(FOR_BUDDIES, i, size, s->wide);
    else if (s->how == BLANK) *b = ' ';
    else if (i < sizeof OPEN_AWAY - 1) *b = tr(OPEN_AWAY)[i];
}

static void message_byte(struct talk *t, struct side *s, BYTE *b, BOOL from_aol, BOOL profile) {
    DWORD i = s->at - 17; /* "at" already counts this byte */
    switch (s->part) {
    case START:
        if (profile) { /* it starts with the name */
            memcpy(s->im.cookie, s->head + 12, 4);
            i = 10;
        }
        if (i < 8) s->im.cookie[i] = *b;
        else if (i < 10) s->im.channel[i - 8] = *b;
        else s->left = *b, s->part = *b ? NAME : ABOUT, s->field_at = 0, s->about = -1;
        break;
    case NAME:
        /* capitals and spaces do not matter */
        if (*b != ' ' && s->done < IM_NAME - 1) s->im.name[s->done++] = *b >= 'A' && *b <= 'Z' ? *b + 32 : *b;
        if (!--s->left) s->part = ABOUT;
        break;
    case ABOUT: /* warning[2], count[2], and that many fields */
        s->field[s->field_at < 4 ? s->field_at : 0] = *b;
        if (s->left) { if (!--s->left) s->about--; }
        else if (++s->field_at == 4) {
            s->field_at = 0;
            s->left = s->about < 0 ? 0 : s->field[2] << 8 | s->field[3];
            if (s->about < 0) s->about = s->field[2] << 8 | s->field[3];
            else if (!s->left) s->about--;
        }
        break;
    case FIELDS:
        if (profile) away_arriving(t, s, b);
        else if (from_aol) take_out(s, b);
        else put_back(s, b);
    }
    if (s->part == ABOUT && !s->left && (from_aol || (!s->field_at && !s->about))) {
        s->part = FIELDS, s->field_at = 0, s->done = 0;
        if (!from_aol && !profile) arriving(t, s);
    }
}

static int kind_of(const BYTE *head, BOOL from_aol) { /* family[2], type[2] */
    if (head[0] || head[2]) return OTHER;
    if (head[1] == 4 && head[3] == (from_aol ? 6 : 7)) return MESSAGE;
    if (head[1] == 2 && head[3] == (from_aol ? 4 : 6)) return PROFILE;
    if (head[1] == 0x13 && (from_aol ? head[3] >= 8 && head[3] <= 10 : head[3] == 6)) return LIST;
    return OTHER;
}

static BOOL stream_byte(struct talk *t, struct side *s, BYTE *b, BOOL from_aol) {
    BOOL ok = TRUE;
    int kind;
    if (s->broken) { *b = 0; return TRUE; }
    if (s->at < 16) s->head[s->at] = *b;
    s->at++;
    if (s->at == 1 && *b != 0x2A) { s->broken = TRUE, *b = 0; return TRUE; }
    if (s->at == 6) {
        s->size = 6 + (s->head[4] << 8 | s->head[5]);
        memset(s->head + 6, 0, 10);
        memset(&s->im, 0, sizeof s->im);
        s->part = START, s->full = FALSE, s->done = 0, s->left = 0, s->field_at = 0;
        s->has_away = s->wide = FALSE, s->type_size = 0;
        free(s->list);
        s->list = NULL;
    }
    kind = s->at >= 10 && s->head[1] == 2 ? kind_of(s->head + 6, from_aol) : OTHER;
    if (s->at > 16) {
        if (kind == MESSAGE || (kind == PROFILE && !from_aol)) message_byte(t, s, b, from_aol, kind == PROFILE);
        else if (kind == PROFILE) away_leaving(s, b);
        else if (kind == LIST) {
            if (s->at == 17) s->list = malloc(s->size - 16);
            if (s->list) s->list[s->at - 17] = *b;
        }
    }
    if (s->at >= 6 && s->at == s->size) {
        s->at = 0;
        if (kind == PROFILE && from_aol && s->has_away) {
            memcpy(t->away, s->im.text, s->im.size);
            t->away_size = s->im.size;
        }
        if (kind == LIST && s->list) {
            t->listed(t->owner, s->head[9], s->list, s->size - 16);
            free(s->list);
            s->list = NULL;
        }
        if (kind == MESSAGE && from_aol && s->part == FIELDS && !s->full) ok = t->leaving(t->owner, &s->im);
    }
    return ok;
}

static DWORD u32(const BYTE *p) { return (DWORD)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

static DWORD sum(const BYTE *p, size_t size, DWORD total) {
    for (; size > 1; p += 2, size -= 2) total += p[0] << 8 | p[1];
    return size ? total + (p[0] << 8) : total;
}

static WORD folded(DWORD total) {
    while (total >> 16) total = (total & 0xFFFF) + (total >> 16);
    return (WORD)total;
}

/* A packet whose data changed: its checksum again. */
static void check(BYTE *ip, BYTE *tcp, size_t size) {
    WORD c;
    tcp[16] = tcp[17] = 0;
    c = ~folded(sum(tcp, size, sum(ip + 12, 8, 6 + (DWORD)size)));
    tcp[16] = c >> 8, tcp[17] = (BYTE)c;
}

/* FALSE if nobody may see this packet. */
static BOOL one_packet(struct talk *t, BYTE *ip, size_t size, BOOL from_aol, BOOL *ok) {
    struct side *s = from_aol ? &t->out : &t->in;
    BYTE *tcp, *data, *port;
    size_t head, length, i;
    DWORD number;
    int there;
    if (size < NETWORK_HEAD || ip[0] >> 4 != 4 || ip[9] != 6 || ip[6] & 0x3F || ip[7]) return FALSE; /* only whole TCP */
    head = (ip[0] & 15) * 4;
    length = ip[2] << 8 | ip[3];
    if (head < 20 || length < head + 20 || length > size) return FALSE;
    for (i = length; i < size; i++) ip[i] = 0;
    tcp = ip + head;
    length -= head;
    if (folded(sum(tcp, length, sum(ip + 12, 8, 6 + (DWORD)length))) != 0xFFFF) return FALSE; /* the server would skip it, so we must */
    head = (tcp[12] >> 4) * 4;
    if (head < 20 || head > length) return FALSE;
    data = tcp + head, i = length - head;
    there = from_aol ? tcp[2] << 8 | tcp[3] : tcp[0] << 8 | tcp[1];
    if (there == 11523 || there == 8080) /* web pages (tunnel.py). The server says where AOL connects to, so its messages could come here too: they never leave this way */
        return !(from_aol && i && data[0] == 0x2A && (i == 1 || (data[1] && data[1] <= 5)));
    port = from_aol ? tcp : tcp + 2;
    number = u32(tcp + 4);
    if (tcp[13] & SYN) {
        if (from_aol && (memcmp(t->port, port, 2) || !s->started || s->expected != number + 1)) { /* a new connection */
            memcpy(t->port, port, 2);
            free(t->in.list);
            free(s->list);
            memset(t->away, 0, sizeof t->away);
            t->away_size = 0;
            memset(&t->in, 0, sizeof t->in);
            memset(s, 0, sizeof *s);
        }
        if (!s->started && !memcmp(t->port, port, 2)) s->started = TRUE, s->expected = number + 1;
        return !i;
    }
    if (!i) {
        if (tcp[13] & FIN && s->started && s->expected == number) s->expected++;
        return TRUE;
    }
    if (!s->started || memcmp(t->port, port, 2)) memset(data, 0, i);
    else if (from_aol) {
        /* Everything passed on has arrived, so what comes again only needs an answer. */
        if (number != s->expected) memset(data, 0, i);
        else for (s->expected += i; i; i--, data++) if (!(*ok = stream_byte(t, s, data, TRUE))) return FALSE;
    } else {
        if ((LONG)(number - s->expected) > 0 || s->expected - number > KEPT) return FALSE;
        for (; i; i--, data++, number++) {
            if (number != s->expected) *data = t->kept[number % KEPT];
            else {
                stream_byte(t, s, data, FALSE);
                t->kept[number % KEPT] = *data;
                s->expected++;
            }
        }
    }
    check(ip, tcp, length);
    return TRUE;
}

BOOL talk_packets(struct talk *t, BYTE *data, size_t size, BOOL from_aol) {
    size_t at, length;
    BOOL ok = TRUE;
    while (ok && size >= 2) {
        at = 2 + (data[1] >> 7);
        length = at == 2 ? data[1] : size < 3 ? size : (size_t)((data[1] & 0x7F) << 8 | data[2]);
        if (length > size - (at < size ? at : size)) break;
        if (data[0] ? from_aol : !one_packet(t, data + at, length, from_aol, &ok)) memset(data + at, 0, length);
        data += at + length;
        size -= at + length;
    }
    memset(data, 0, size); /* incomplete: nobody can use it */
    return ok;
}
