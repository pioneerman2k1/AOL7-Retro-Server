/* Lines of a chat room with fonts and colors: the same as ../styled.py, which explains it, for private rooms.
 * What strangers write must not reach AOL's window as it is. It is taken apart into words and a few styles when
 * it is sent, and the one who receives it makes new HTML from those, whatever the sender's program did.
 *
 * A packed line: the words, a zero, at STYLES_AT the number of styles, then for each: where it starts, look, font, red, green, blue.
 */
#include <windows.h>
#include "styled98.h"

#define STYLES_AT (STYLED_TEXT + 1)
#define STYLE 6
#define MOST_STYLES 9
#define DEEPEST 20
#define LONGEST 320 /* bytes of HTML in a line: AOL shows 340, but at 380 its chat stops, and at 1,870 it crashes */
#define BIGGEST 5
#define USUAL 2 /* the size that is stored as 0 */
#define COUNT(list) ((int)(sizeof(list) / sizeof *(list)))

static const char *const FONTS[] = {"Arial", "Arial Black", "Comic Sans MS", "Courier New", "Georgia", "Impact", "Tahoma",
                                    "Times New Roman", "Trebuchet MS", "Verdana"};
static const char *const LEFT_OUT[] = {"html", "head", "body", "title", "a", "img", "hr", "div", "span", "center", "script", "style"};

struct font {
    BYTE size, face, color[3];
};
struct writer {
    BYTE *line, last[STYLE - 1]; /* the style of the character before */
    int length, open[3], depth;
    struct font fonts[DEEPEST];
};

static BOOL blank(char c) { return c == ' ' || (c >= 9 && c <= 13); }
static BOOL digit(char c) { return c >= '0' && c <= '9'; }
static char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }
static BOOL letter(char c) { c = lower(c); return c >= 'a' && c <= 'z'; }

/* "word" is in small letters or not; capitals do not matter */
static BOOL same(const char *p, int size, const char *word) {
    int i;
    for (i = 0; i < size; i++) if (!word[i] || lower(p[i]) != lower(word[i])) return FALSE;
    return !word[size];
}

static void put(struct writer *w, char c) {
    const struct font *f = &w->fonts[w->depth];
    BYTE style[STYLE - 1], *count = w->line + STYLES_AT, *to;
    int i;
    if ((BYTE)c < 32 || ((BYTE)c >= 127 && (BYTE)c <= 160)) c = ' ';
    if (w->length == STYLED_TEXT || (c == ' ' && (!w->length || w->line[w->length - 1] == ' '))) return;
    style[0] = (BYTE)(!!w->open[0] | !!w->open[1] << 1 | !!w->open[2] << 2 | f->size << 3);
    style[1] = f->face;
    for (i = 0; i < 3; i++) style[2 + i] = f->color[i];
    for (i = 0; i < STYLE - 1 && style[i] == w->last[i]; i++) {}
    if (c != ' ' && i < STYLE - 1 && *count < MOST_STYLES) {
        to = count + 1 + STYLE * *count;
        *to = (BYTE)w->length;
        for (i = 0; i < STYLE - 1; i++) to[1 + i] = w->last[i] = style[i];
        ++*count;
    }
    w->line[w->length++] = (BYTE)c;
}

/* <FONT ...>: "p" to "end" is what follows the name of the tag */
static void font(struct writer *w, const char *p, const char *end) {
    struct font f = w->fonts[w->depth];
    const char *name, *value, *stop;
    int size, i, n, hex[6];
    char quote;
    while (p < end) {
        if (!letter(*p)) { p++; continue; }
        for (name = p; p < end && letter(*p); p++) {}
        size = (int)(p - name);
        for (value = p; value < end && blank(*value); value++) {}
        if (value == end || *value != '=') continue;
        for (value++; value < end && blank(*value); value++) {}
        if (value == end) continue;
        if (*value == '"' || *value == '\'') {
            quote = *value++;
            for (stop = value; stop < end && *stop != quote; stop++) {}
            if (stop == end) continue;
            p = stop + 1;
        } else {
            for (stop = value; stop < end && !blank(*stop) && *stop != '"' && *stop != '\''; stop++) {}
            p = stop;
        }
        if (same(name, size, "size")) {
            for (i = 0; value + i < stop && digit(value[i]); i++) {}
            if (!i || value + i < stop) continue;
            for (n = 0, i = 0; i < 3 && value + i < stop; i++) n = n * 10 + value[i] - '0';
            f.size = (BYTE)(n < 1 ? 1 : n > BIGGEST ? BIGGEST : n);
        } else if (same(name, size, "face")) {
            for (f.face = 0, i = 0; i < COUNT(FONTS); i++) if (same(value, (int)(stop - value), FONTS[i])) f.face = (BYTE)(i + 1);
        } else if (same(name, size, "color") && stop - value == 7 && *value == '#') {
            for (i = 0; i < 6; i++) {
                char c = lower(value[1 + i]);
                if (digit(c)) hex[i] = c - '0';
                else if (c >= 'a' && c <= 'f') hex[i] = c - 'a' + 10;
                else break;
            }
            if (i == 6) for (i = 0; i < 3; i++) f.color[i] = (BYTE)(hex[2 * i] << 4 | hex[2 * i + 1]);
        }
    }
    if (f.size == USUAL) f.size = 0; /* what AOL shows anyway is no style */
    if (f.face == 1) f.face = 0;
    if (w->depth < DEEPEST - 1) w->depth++;
    w->fonts[w->depth] = f;
}

/* Returns where the tag ends, or NULL if this is no tag. */
static const char *tag(struct writer *w, const char *p) {
    const char *name, *rest, *end;
    BOOL close = p[1] == '/';
    int size, n;
    for (end = p + 1; *end && *end != '>'; end++) {}
    if (!*end || !(letter(p[1]) || p[1] == '/' || p[1] == '!' || p[1] == '?')) return NULL;
    name = p + 1 + close;
    for (rest = name; letter(*rest) || (rest > name && digit(*rest)); rest++) {}
    size = (int)(rest - name);
    if (size == 1 && (n = lower(*name) == 'b' ? 0 : lower(*name) == 'i' ? 1 : lower(*name) == 'u' ? 2 : 3) < 3) {
        if (!close) w->open[n]++;
        else if (w->open[n]) w->open[n]--;
    } else if (same(name, size, "font")) {
        if (!close) font(w, rest, end);
        else if (w->depth) w->depth--;
    } else if (same(name, size, "br") || same(name, size, "p")) put(w, ' ');
    else if (size) { /* others stay as typed, such as <grin> */
        for (n = 0; n < COUNT(LEFT_OUT); n++) if (same(name, size, LEFT_OUT[n])) return end + 1;
        for (; p <= end; p++) put(w, *p);
    }
    return end + 1;
}

/* Returns where the character ends, or NULL if this is none, such as in "you & me". */
static const char *entity(struct writer *w, const char *p) {
    static const struct { const char *name; char c; } NAMED[] = {{"lt", '<'}, {"gt", '>'}, {"amp", '&'}, {"quot", '"'}, {"nbsp", ' '}};
    int i, n = 0;
    p++;
    if (*p == '#') {
        for (i = 1; i <= 3 && digit(p[i]); i++) n = n * 10 + p[i] - '0';
        if (p[i] != ';' || !n) return NULL;
        put(w, n > 31 && n < 256 ? (char)n : ' ');
        return p + i + 1;
    }
    for (i = 0; letter(p[i]); i++) {}
    if (p[i] != ';') return NULL;
    for (n = 0; n < COUNT(NAMED); n++) if (same(p, i, NAMED[n].name)) { put(w, NAMED[n].c); return p + i + 1; }
    return NULL;
}

int styled_pack(const char *html, BYTE *line) {
    struct writer w;
    const char *next;
    ZeroMemory(&w, sizeof w);
    ZeroMemory(line, STYLED_SIZE);
    w.line = line;
    while (*html) {
        next = *html == '<' ? tag(&w, html) : *html == '&' ? entity(&w, html) : NULL;
        if (next) html = next;
        else put(&w, *html++);
    }
    if (w.length && line[w.length - 1] == ' ') line[--w.length] = 0;
    return w.length;
}

static char *copy(char *to, const char *from) {
    while (*from) *to++ = *from++;
    return to;
}

static int face(const BYTE *style) { return style[2] > 1 && style[2] <= COUNT(FONTS) ? style[2] : 0; }
static int size_of(const BYTE *style) {
    int size = style[1] >> 3 & 7;
    return size == USUAL ? 0 : size > BIGGEST ? BIGGEST : size;
}

/* Only says what changes from one part to the next, to be short. It ends as it began, or AOL writes the next name in the last style. */
static char *build(const BYTE *line, int length, int styles, char *to) {
    static const char LOOKS[] = "BIU", HEX[] = "0123456789abcdef";
    static const BYTE PLAIN[STYLE] = {0};
    const BYTE *before = PLAIN, *style = line + STYLES_AT + 1;
    int i, n, left = styles;
    for (i = 0; i <= length; i++) {
        if (i == length || (left && *style == i)) {
            const BYTE *now = i == length ? PLAIN : style;
            BOOL color = now[3] != before[3] || now[4] != before[4] || now[5] != before[5];
            for (n = 0; n < 3; n++) if (before[1] & ~now[1] & 1 << n) *to++ = '<', *to++ = '/', *to++ = LOOKS[n], *to++ = '>';
            if (face(now) != face(before) || size_of(now) != size_of(before) || color) {
                to = copy(to, "<FONT");
                if (face(now) != face(before)) to = copy(copy(copy(to, " FACE=\""), FONTS[face(now) ? face(now) - 1 : 0]), "\"");
                if (size_of(now) != size_of(before)) to = copy(to, " SIZE="), *to++ = (char)('0' + (size_of(now) ? size_of(now) : USUAL));
                if (color) {
                    to = copy(to, " COLOR=\"#");
                    for (n = 0; n < 3; n++) *to++ = HEX[now[3 + n] >> 4], *to++ = HEX[now[3 + n] & 15];
                    *to++ = '"';
                }
                *to++ = '>';
            }
            for (n = 0; n < 3; n++) if (now[1] & ~before[1] & 1 << n) *to++ = '<', *to++ = LOOKS[n], *to++ = '>';
            if (i == length) break;
            before = style, style += STYLE, left--;
        }
        if (line[i] == '<') to = copy(to, "&lt;");
        else if (line[i] == '>') to = copy(to, "&gt;");
        else if (line[i] == '&') to = copy(to, "&amp;");
        else *to++ = line[i] < 32 || (line[i] >= 127 && line[i] <= 160) ? ' ' : (char)line[i];
    }
    if (styles) *to++ = ' ';
    *to = 0;
    return to;
}

int styled_html(const BYTE *line, char *html) {
    const BYTE *style = line + STYLES_AT + 1;
    int length = 0, styles = 0, count = line[STYLES_AT] < MOST_STYLES ? line[STYLES_AT] : MOST_STYLES, size;
    while (length < STYLED_TEXT && line[length]) length++;
    for (; styles < count && *style < length && (!styles || *style > style[-STYLE]); style += STYLE) styles++; /* they have to be in order */
    /* AOL breaks down over long lines: leave out the last styles, then the last words */
    while ((size = (int)(build(line, length, styles, html) - html)) > LONGEST)
        if (styles) styles--;
        else length--;
    return size;
}
