/* Mail, instant messages and private chat rooms that the server's owner cannot read.
 *
 * AOL's requests and the server's answers pass through here. When AOL sends a mail, its
 * subject and text are taken out and locked for the receivers (seal.c) before anything
 * leaves this PC. The server keeps what it cannot read, and puts marks where the words
 * belong; they are filled in here, just before AOL shows them.
 *
 * With a server that offers this ("aol7-private" during the TLS handshake, sealed.py), each
 * direction is a row of records: kind (1 byte), size (4), data. Kind 0 is AOL's own traffic.
 *   to the server:    P my public key    Q names, ended by zeros    M head, count, (name[32], box)..., text
 *                     X why the mail that follows cannot be sent
 *                     O subject, 0, file name, 0, text: in place of M, a mail to the internet. Not locked, and only
 *                       if every address that was typed has an @: a server cannot cause this
 *                     A the locked name of its file, before M       F more bytes of the file, locked       G its tags: (name[32], tag[32])...
 *                     I cookie[8], name[32], head, box, text: the instant message that follows
 *                     Y cookie[8], why the instant message that follows cannot be sent
 *                     V this relay can lock chat rooms. 1: and knows lines with fonts and colors (styled98.c). Another 1: and away messages
 *                     D cookie[8], name[32], then head, box, text: my away message, for them. Or nothing: it is not for them
 *                     R room[8], head, count, (name[32], box)..., text: the line of a private room that follows
 *                     W why the line that follows cannot be sent
 *   from the server:  H nothing: a sign of life every 30 seconds
 *                     D cookie[8], name[32], their public key: this person wants to read my away message
 *                     N my screen name   K for each name asked: 0 nobody, 1 no key, 2 and the key
 *                     S number[4], head, box                        B number[4], sender's public key, text
 *                     A number[4], the locked name of its file      F number[4], tag: the file that follows
 *                     I cookie[8], sender's name[32] and public key, head, box, text
 *                     L the sender's number in the room and public key, head, box, text: the line that follows
 * Files (files.py): AOL sends them in numbered requests. Their contents are taken out, locked and sent
 * beside them. On the way to AOL the locked bytes are the contents of the blocks, and are replaced by
 * the real ones, with the escapes AOL needs.
 *
 * How instant messages are found in AOL's traffic: im98.c.
 *
 * An away message is kept on this PC. When somebody wants to read it, the server asks, and gets it locked for them
 * if they are on this member's Buddy List (buddies98.c). For them it then arrives like an instant message.
 *
 * Private chat rooms: the server only says that a room begins, and whether it is to be locked. The words that tell
 * the member so are written here, and a line leaves readable only once the window says that the room is not encrypted.
 * Every line is locked for each person in the list that the window shows.
 *
 * The folder "mailkeys" in AOL's folder holds, for each member who signs on here:
 *   <name>.key  the secret (SEED_SIZE bytes). Without it, mail that was received cannot be read.
 *   <name>.bud  who is on the Buddy List, as far as they were added on this PC
 *   <name>.who  the keys of others as first seen, (name[32], SHA-256)...
 *   <name>.got  which instant messages and chat lines were shown, so that the server cannot show one again
 *   codes.txt   the same as short codes, to compare by phone
 */
#include <windows.h>
#include <winsock.h>
#include "picotls.h"
#include "picotls/minicrypto.h"
#include "sha2.h"
#include "secure.h"
#include "seal.h"
#include "unpack.h"
#include "im98.h"
#include "buddies98.h"
#include "mail98.h"
#include "styled98.h"
#include "words.h"

#define MAX_TEXT (256 * 1024)
#define MAX_RECORD (MAX_TEXT + 256 * 1024)
#define MAX_PEOPLE 51 /* 50 and the sender */
#define MAX_KNOWN 4000
#define MAX_SEEN 8192 /* the last ones */
#ifndef SILENCE /* the tests do not wait that long */
#define SILENCE 100 /* seconds without a word from the server */
#endif
#define NAME_ROOM 32
#define PADDING 256   /* hides the exact length of a text */
#define ANSWER_WAIT 20
#define MARK "\1AOL7KEY" /* 8 bytes; then the message's number and the position in its text, 4 bytes each */
#define MARK_SIZE 16
#define MOST 23 /* people in a chat room */
#define LINE_ROOM STYLED_TEXT
#define TYPED_ROOM 8000 /* what AOL sends for it, with the markup */
#define LINE_SIZE STYLED_SIZE /* a locked line, whatever its length */

/* AOL's atoms: protocol << 8 | number (see mail.py) */
enum { STREAM = 0x0001, STREAM_END = 0x0002, STREAM_WAIT = 0x0011, LARGE = 0x0004, LARGE_PART = 0x0005, LARGE_END = 0x0006, TYPE = 0x0016,
       ROW_TEXT = 0x0922, START = 0x1100, END = 0x1102, ATTACHED = 0x1107, ADDRESS = 0x1109, SUBJECT = 0x110A, BODY = 0x110B,
       FIELD = 0x0301, SENDER = 0x110F, KIND = 0x1113, FILE_NAME = 0x1115, RECEIPT = 0x111A, ABOUT = 0x000E };

struct opened { struct opened *next; DWORD number; BOOL ok; BYTE key[32], file_key[32], head[HEAD_SIZE], locked_name[FILE_NAME_ROOM + TAG_SIZE];
                char subject[SUBJECT_ROOM + 1], file[FILE_NAME_ROOM]; };
struct seen { DWORD next; BYTE row[MAX_SEEN][8]; };
struct known { char name[NAME_ROOM]; BYTE digest[32]; };

struct person { char name[NAME_ROOM]; BOOL has_key; BYTE key[PUBLIC_SIZE]; DWORD last; }; /* the number of their last line */

struct mail {
    struct secure *link;
    BOOL (*send)(void *owner, const BYTE *data, size_t size);
    void *owner;
    ptls_buffer_t from_aol, records, from_server; /* what has not come completely yet */
    char folder[MAX_PATH];
    /* the member */
    char name[NAME_ROOM];
    BOOL has_key;
    struct member_key me;
    struct known known[MAX_KNOWN];
    int known_count;
    struct seen seen;
    /* the mail being written */
    char people[MAX_PEOPLE][NAME_ROOM];
    int count;
    BOOL outside;         /* it goes to addresses on the internet */
    char subject[SUBJECT_ROOM + 1];
    ptls_buffer_t text, large;
    int large_kind, large_packed, packed;
    const char *problem;
    BOOL has_file;
    char file_name[FILE_NAME_ROOM];
    /* the file that goes with it */
    BOOL sending, escaped, readable;
    struct file_lock out_lock;
    struct { char name[NAME_ROOM]; BYTE key[32]; } out_to[MAX_PEOPLE];
    int out_count;
    BYTE out_name[FILE_NAME_ROOM + TAG_SIZE];
    BYTE held[2]; /* the last two bytes, which a repeat may change */
    size_t held_count;
    /* the file AOL is taking */
    DWORD wanted;
    BOOL taking;
    struct file_lock in_lock;
    BYTE in_tag[FILE_TAG_SIZE], in_key[32], in_name[FILE_NAME_ROOM + TAG_SIZE];
    BOOL in_own; /* the tag is for this member alone */
    /* the server's answer about keys */
    ptls_buffer_t answer;
    BOOL answered;
    /* mail being read */
    struct opened *opened;
    BYTE *body;
    size_t body_size;
    DWORD body_number;
    BOOL body_ok, locked_subject;
    BYTE body_sender[32];
    char sender[NAME_ROOM];
    int showing;          /* what the text in the window is so far */
    BOOL cut, left_out, named_file, long_form;
    DWORD subject_number;
    size_t next;          /* the byte of the text that has to follow */
    struct talk *talk;
    struct buddies buddies;
    /* the chat room */
    BOOL locked_room, styled; /* its window has fonts and colors */
    BYTE room[8];
    struct person here[MOST + 1]; /* by their number */
    DWORD lines;
    char typed[TYPED_ROOM + 1], heard_line[LINE_SIZE + 1], shown[STYLED_HTML];
    BYTE line[LINE_SIZE]; /* what was typed, packed */
    int typed_size, speaker; /* whose line that is, or 0 */
    /* the server's last frame, to sign AOL off if the server disappears */
    BYTE last[8];
    BOOL over, beats;
    DWORD heard;
};

static BOOL add(ptls_buffer_t *b, const void *data, size_t size) { return !ptls_buffer__do_pushv(b, data, size); }
static void empty(ptls_buffer_t *b) { ptls_buffer_dispose(b); ptls_buffer_init(b, "", 0); }
static DWORD u32(const BYTE *p) { return (DWORD)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

static void drop(ptls_buffer_t *b, size_t size) {
    memmove(b->base, b->base + size, b->off - size);
    b->off -= size;
}

/* Capitals and spaces in a screen name do not matter. */
static void fold(char to[NAME_ROOM], const BYTE *name, size_t size) {
    int n = 0;
    memset(to, 0, NAME_ROOM);
    for (; size && *name && n < NAME_ROOM - 1; name++, size--)
        if (*name != ' ') to[n++] = *name >= 'A' && *name <= 'Z' ? *name + 32 : *name;
}

static BOOL plain_name(const char *name) { /* fit for a file name */
    const char *p;
    for (p = name; *p; p++) if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9'))) return FALSE;
    if (lstrlen(name) == 4 && (!strncmp(name, "com", 3) || !strncmp(name, "lpt", 3))) return FALSE; /* these are devices */
    return p > name && lstrcmp(name, "con") && lstrcmp(name, "prn") && lstrcmp(name, "aux") && lstrcmp(name, "nul");
}

static BOOL ask(const char *text, UINT kind) {
#ifdef TEST
    (void)text, (void)kind;
    return FALSE;
#else
    return MessageBox(NULL, text, tr("AOL 7.0 encryption"), kind | MB_SETFOREGROUND) == IDYES;
#endif
}

static BOOL record(struct mail *m, char kind, const BYTE *data, size_t size) {
    ptls_buffer_t out;
    BYTE head[5] = {kind == '0' ? 0 : kind, size >> 24, size >> 16, size >> 8, size};
    BOOL ok;
    ptls_buffer_init(&out, "", 0);
    ok = add(&out, head, 5) && add(&out, data, size) && secure_write(m->link, out.base, out.off);
    ptls_buffer_dispose(&out);
    return ok;
}

/* ---- keys ---- */

static void key_path(struct mail *m, char *path, const char *name, const char *ending) {
    wsprintf(path, "%s\\mailkeys", m->folder);
    CreateDirectory(path, NULL);
    wsprintf(path + lstrlen(path), "\\%s%s", name, ending);
}

static BOOL write_file(const char *path, const void *data, DWORD size, DWORD how) {
    DWORD done = 0;
    HANDLE file = CreateFile(path, GENERIC_WRITE, 0, NULL, how, 0, NULL);
    BOOL ok;
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(file, data, size, &done, NULL) && done == size && FlushFileBuffers(file);
    CloseHandle(file);
    return ok;
}

static DWORD read_file(const char *path, void *data, DWORD room) {
    DWORD got = 0;
    HANDLE file = CreateFile(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;
    if (!ReadFile(file, data, room, &got, NULL)) got = 0;
    CloseHandle(file);
    return got;
}

/* Never leaves a half-written file in the place of a good one. */
static void replace_file(const char *path, const void *data, DWORD size) {
    char new[MAX_PATH + 66];
    lstrcpy(new, path);
    lstrcat(new, "~");
    if (!write_file(new, data, size, CREATE_ALWAYS)) return;
    DeleteFile(path);
    MoveFile(new, path);
}

/* The server can deliver a message again, days later. TRUE only the first time. */
static BOOL first_time(struct mail *m, const BYTE head[HEAD_SIZE]) {
    const BYTE *id = head + HEAD_SIZE - 32; /* a hash of the locked text, which is never the same twice */
    char path[MAX_PATH + 64];
    HANDLE file;
    DWORD done, i;
    for (i = 0; i < MAX_SEEN; i++) if (!memcmp(m->seen.row[i], id, 8)) return FALSE;
    i = m->seen.next % MAX_SEEN;
    memcpy(m->seen.row[i], id, 8);
    m->seen.next = i + 1;
    key_path(m, path, m->name, ".got");
    file = CreateFile(path, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return TRUE;
    WriteFile(file, &m->seen.next, 4, &done, NULL);
    SetFilePointer(file, 4 + 8 * i, NULL, FILE_BEGIN);
    WriteFile(file, id, 8, &done, NULL);
    CloseHandle(file);
    return TRUE;
}

static void digest_of(const BYTE key[PUBLIC_SIZE], BYTE to[32]) {
    cf_sha256_context hash;
    cf_sha256_init(&hash);
    cf_sha256_update(&hash, key, PUBLIC_SIZE);
    cf_sha256_digest_final(&hash, to);
}

/* Six groups of five digits, about 100 bits. */
static void code_of(const BYTE digest[32], char to[40]) {
    int i;
    for (i = 0; i < 6; i++) to += wsprintf(to, i ? " %05d" : "%05d", (int)((u32(digest + 4 * i) & 0x7FFFFFFF) % 100000));
}

static void write_codes(struct mail *m) {
    char path[MAX_PATH + 64], line[400], code[40]; /* the first line needs up to 235 */
    BYTE digest[32];
    ptls_buffer_t out;
    int i;
    ptls_buffer_init(&out, "", 0);
    digest_of(m->me.open, digest);
    code_of(digest, code);
    add(&out, line, wsprintf(line, tr("Compare these codes by phone or in person. If both PCs show the same code for a person,\r\n"
                             "nobody can read or fake what you send each other.\r\n\r\n%-18s%s   (you)\r\n\r\n"), m->name, code));
    for (i = 0; i < m->known_count; i++) {
        code_of(m->known[i].digest, code);
        add(&out, line, wsprintf(line, "%-18s%s\r\n", m->known[i].name, code));
    }
    key_path(m, path, "codes", ".txt");
    write_file(path, out.base, out.off, CREATE_ALWAYS);
    ptls_buffer_dispose(&out);
}

static struct known *find_known(struct mail *m, const char *name) {
    int i;
    for (i = 0; i < m->known_count; i++) if (!lstrcmp(m->known[i].name, name)) return &m->known[i];
    return NULL;
}

static void remember(struct mail *m, const char *name, const BYTE digest[32]) {
    char path[MAX_PATH + 64];
    struct known *k = find_known(m, name);
    if (!k) {
        if (m->known_count == MAX_KNOWN) return;
        k = &m->known[m->known_count++];
        memset(k, 0, sizeof *k);
        lstrcpy(k->name, name);
    }
    memcpy(k->digest, digest, 32);
    key_path(m, path, m->name, ".who");
    replace_file(path, m->known, m->known_count * sizeof *m->known);
    write_codes(m);
}

/* The server says who signed on: load that member's key, or make it. */
static BOOL signed_on(struct mail *m, const BYTE *name, size_t size) {
    char path[MAX_PATH + 64], who[NAME_ROOM];
    int i;
    fold(who, name, size);
    if (m->has_key && !lstrcmp(who, m->name)) return record(m, 'P', m->me.open, PUBLIC_SIZE) && record(m, 'V', (const BYTE *)"\1\1", 2);
    m->has_key = FALSE;
    memset(&m->buddies, 0, sizeof m->buddies);
    m->known_count = 0;
    memset(&m->seen, 0, sizeof m->seen);
    lstrcpy(m->name, who);
    if (!plain_name(who)) return TRUE;
    key_path(m, path, who, ".bud");
    buddies_open(&m->buddies, path);
    key_path(m, path, who, ".key");
    if (GetFileAttributes(path) == 0xFFFFFFFF) {
        ptls_minicrypto_random_bytes(m->me.seed, SEED_SIZE);
        if (!write_file(path, m->me.seed, SEED_SIZE, CREATE_NEW)) {
            ask(tr("The key for your encrypted mail cannot be saved in AOL's folder, so mail will not work. Is the disk full?"), MB_ICONEXCLAMATION);
            return TRUE;
        }
    } else if (read_file(path, m->me.seed, SEED_SIZE) != SEED_SIZE) { /* never replace it: a copy may exist */
        ask(tr("The key for your encrypted mail (in the folder mailkeys) is damaged, so mail will not work. Put back your copy of it."), MB_ICONEXCLAMATION);
        return TRUE;
    }
    if (!key_from_seed(&m->me)) return TRUE;
    m->has_key = TRUE;
    key_path(m, path, who, ".who");
    if (GetFileAttributes(path) == 0xFFFFFFFF) lstrcat(path, "~"); /* the PC was switched off between the two steps of replace_file */
    m->known_count = read_file(path, m->known, sizeof m->known) / sizeof *m->known;
    key_path(m, path, who, ".got");
    read_file(path, &m->seen, sizeof m->seen);
    for (i = 0; i < m->known_count; i++) m->known[i].name[NAME_ROOM - 1] = 0; /* the file may be damaged */
    write_codes(m);
    return record(m, 'P', m->me.open, PUBLIC_SIZE) && record(m, 'V', (const BYTE *)"\1\1", 2);
}

/* ---- mail that AOL sends ---- */

static void put_atom(ptls_buffer_t *out, int kind, const void *data, size_t size) {
    BYTE head[4] = {kind >> 8, kind, size < 0x80 ? size : 0x80 | size >> 8, size};
    add(out, head, size < 0x80 ? 3 : 4);
    add(out, data, size);
}

/* Reads the next atom. Protocols above 31 come out as -1. FALSE at the end or if it is damaged. */
static BOOL next_atom(const BYTE **p, const BYTE *end, int *kind, const BYTE **data, size_t *size) {
    const BYTE *at = *p;
    int above = 0;
    if (at < end && (*at & 0xE7) == 0xE0) above = 1, at++;
    if (end - at < 3 || *at >> 5) return FALSE;
    *kind = above ? -1 : at[0] << 8 | at[1];
    if (at[2] & 0x80) {
        if (end - at < 4) return FALSE;
        *size = (at[2] & 0x7F) << 8 | at[3], at += 4;
    } else *size = at[2], at += 3;
    if (*size > (size_t)(end - at)) return FALSE;
    *data = at;
    *p = at + *size;
    return TRUE;
}

static void new_draft(struct mail *m) {
    memset(m->people, 0, sizeof m->people);
    memset(m->subject, 0, sizeof m->subject);
    empty(&m->text);
    empty(&m->large);
    m->count = m->large_kind = m->packed = 0;
    m->has_file = m->outside = FALSE;
    memset(m->file_name, 0, sizeof m->file_name);
    m->problem = NULL;
}

/* Only a name, whatever folder came with it. */
static void clean_name(char to[FILE_NAME_ROOM], const BYTE *data, size_t size) {
    size_t i, n = 0;
    memset(to, 0, FILE_NAME_ROOM);
    for (i = 0; i < size && data[i]; i++) if (data[i] == '\\' || data[i] == '/' || data[i] == ':') data += i + 1, size -= i + 1, i = (size_t)-1;
    for (; n < size && data[n] && n < 100; n++) to[n] = data[n] < ' ' || data[n] == 127 || strchr("\"*<>?|", data[n]) ? '_' : data[n];
    if (!n) lstrcpy(to, "file");
}

/* One finished atom of the mail. Only what the server must know goes to "out". */
static void draft_atom(struct mail *m, ptls_buffer_t *out, int kind, const BYTE *data, size_t size, BOOL packed) {
    char name[NAME_ROOM];
    BYTE *to;
    size_t got, i, n;
    int k;
    switch (kind) {
    case ADDRESS:
        if (memchr(data, '@', size)) {
            m->outside = TRUE;
            put_atom(out, kind, data, size);
            break;
        }
        fold(name, data, size);
        for (k = 0; k < m->count && lstrcmp(m->people[k], name); k++) {}
        if (!*name) break;
        if (k == MAX_PEOPLE - 1) m->problem = "A message can go to at most 50 people.";
        else if (k == m->count) lstrcpy(m->people[m->count++], name);
        /* fall through */
    case STREAM: case STREAM_WAIT: case STREAM_END: case START: case KIND: case END:
        put_atom(out, kind, data, size);
        break;
    case RECEIPT:
        put_atom(out, kind, "\1", 1);
        break;
    case ATTACHED:
        m->has_file = TRUE;
        put_atom(out, kind, NULL, 0);
        break;
    case FILE_NAME:
        clean_name(m->file_name, data, size);
        break;
    case SUBJECT: /* one space between words, as the server does it */
        memset(m->subject, 0, sizeof m->subject);
        for (i = n = 0; i < size && n < SUBJECT_ROOM; i++) {
            if (data[i] > ' ') m->subject[n++] = data[i];
            else if (n && m->subject[n - 1] != ' ') m->subject[n++] = ' ';
        }
        while (n && m->subject[n - 1] == ' ') m->subject[--n] = 0;
        break;
    case BODY:
        if (!packed) {
            if (m->text.off + size > MAX_TEXT) m->problem = "This message is too long.";
            else if (!add(&m->text, data, size)) m->problem = "There is not enough memory for this message.";
        } else if (!(to = malloc(MAX_TEXT))) m->problem = "There is not enough memory for this message.";
        else {
            if (!unpack(data, size, to, MAX_TEXT, &got) || m->text.off + got > MAX_TEXT) m->problem = "This message is too long, or could not be read.";
            else if (!add(&m->text, to, got)) m->problem = "There is not enough memory for this message.";
            ptls_clear_memory(to, MAX_TEXT);
            free(to);
        }
    }
}

/* Asks the server for these people's keys and waits for the answer. */
static BOOL ask_keys(struct mail *m, const char people[][NAME_ROOM], int count) {
    static BYTE data[4096];
    ptls_buffer_t names;
    struct timeval wait;
    fd_set ready;
    DWORD started = GetTickCount();
    int i, size;
    BOOL ok = TRUE;
    ptls_buffer_init(&names, "", 0);
    for (i = 0; i < count; i++) ok = ok && add(&names, people[i], lstrlen(people[i]) + 1);
    m->answered = FALSE;
    ok = ok && record(m, 'Q', names.base, names.off);
    ptls_buffer_dispose(&names);
    while (ok && !m->answered && GetTickCount() - started < ANSWER_WAIT * 1000) {
        FD_ZERO(&ready);
        FD_SET(m->link->socket, &ready);
        wait.tv_sec = 1, wait.tv_usec = 0;
        size = select(0, &ready, NULL, NULL, &wait);
        if (size < 0) ok = FALSE;
        if (size <= 0) continue;
        size = recv(m->link->socket, (char *)data, sizeof data, 0);
        ok = size > 0 && secure_read(m->link, data, size, mail_from_server, m);
    }
    return ok && m->answered;
}

/* TRUE if this is the key we know for this person, or the first one. "quiet": do not ask about another one. */
static BOOL trusted(struct mail *m, const char *name, const BYTE key[PUBLIC_SIZE], BOOL quiet) {
    char text[700], old[40], new[40];
    BYTE digest[32];
    struct known *k;
    const char *p;
    for (p = name; *p; p++) if ((BYTE)*p < 33 || (BYTE)*p > 126) return FALSE; /* no screen name: it could write lines of its own into codes.txt */
    if (!*name) return FALSE;
    digest_of(key, digest);
    if ((k = find_known(m, name)) && !memcmp(k->digest, digest, 32)) return TRUE;
    if (k && quiet) return FALSE;
    if (!k && m->known_count == MAX_KNOWN) return FALSE; /* it would have to be trusted blindly every time */
    if (k) {
        code_of(k->digest, old);
        code_of(digest, new);
        wsprintf(text, tr("The key of %s has changed. That happens when they reinstall AOL or move to another computer without their key, "
                 "but it can also mean that somebody is trying to read what you write.\n\nOld code: %s\nNew code: %s\n\n"
                 "Ask them in person or by phone for their code (the file codes.txt in the folder mailkeys).\n\nDo you trust the new key?"), name, old, new);
        if (!ask(text, MB_YESNO | MB_ICONEXCLAMATION | MB_DEFBUTTON2)) return FALSE;
    }
    remember(m, name, digest);
    return TRUE;
}

static BOOL trust(struct mail *m, const char *name, const BYTE key[PUBLIC_SIZE]) { return trusted(m, name, key, FALSE); }

/* The mail is complete: lock it and give it to the server, or say why not. FALSE if the connection failed. */
static BOOL finish_draft(struct mail *m) {
    static char reason[200];
    const BYTE *p, *end, *keys[MAX_PEOPLE];
    BYTE message_key[32], head[HEAD_SIZE], box[BOX_SIZE], name[FILE_NAME_ROOM + TAG_SIZE], count;
    BYTE *locked = NULL;
    ptls_buffer_t out;
    size_t size;
    int i;
    BOOL ok = TRUE;
    ptls_buffer_init(&out, "", 0);
    m->sending = FALSE;
    if (!m->problem && m->outside && m->count) m->problem = "Not sent. Mail to the internet cannot be encrypted. Send it separately from mail to members.";
    if (!m->problem && m->outside) {
        if (m->has_file && !*m->file_name) lstrcpy(m->file_name, "file");
        ok = add(&out, m->subject, lstrlen(m->subject) + 1) && add(&out, m->file_name, lstrlen(m->file_name) + 1)
             && add(&out, m->text.base, m->text.off) && record(m, 'O', out.base, out.off);
        m->sending = m->readable = m->has_file, m->escaped = FALSE, m->held_count = 0;
        ptls_buffer_dispose(&out);
        return ok;
    }
    if (!m->problem && !m->has_key) m->problem = "Not sent. Your mail key could not be read or saved, so the message could not be encrypted.";
    if (!m->problem && !m->count) m->problem = "Enter the screen name of someone to send this to.";
    if (!m->problem) {
        if (!ask_keys(m, m->people, m->count)) return FALSE;
        for (p = m->answer.base, end = p + m->answer.off, i = 0; i < m->count && !m->problem; i++) {
            if (p == end || (*p == 2 && end - p < 1 + PUBLIC_SIZE)) return FALSE;
            if (*p == 2) {
                keys[i] = p + 1;
                p += 1 + PUBLIC_SIZE;
                if (!lstrcmp(m->people[i], m->name)) keys[i] = m->me.open; /* no need to ask anyone */
                else if (!trust(m, m->people[i], keys[i])) {
                    wsprintf(reason, "Not sent. The mail key of %s has changed and you did not accept the new one.", m->people[i]);
                    m->problem = reason;
                }
            } else {
                wsprintf(reason, *p ? "Not sent. %s has no mail key yet, so this could not be encrypted. They must sign on once with "
                         "Start AOL and encryption." : "Not sent. There is no member here called %s.", m->people[i]);
                m->problem = reason;
            }
        }
    }
    if (!m->problem) {
        for (i = 0; i < m->count && lstrcmp(m->people[i], m->name); i++) {}
        if (i == m->count) { /* a box for the sender's own Sent Mail */
            lstrcpy(m->people[i], m->name);
            keys[i] = m->me.open;
            m->count++;
        }
        while (ok && (!m->text.off || m->text.off % PADDING)) ok = add(&m->text, " ", 1);
        size = m->text.off;
        count = (BYTE)m->count;
        if (!ok || !(locked = malloc(size + TAG_SIZE))) m->problem = "There is not enough memory for this message.";
        else {
            seal_message(&m->me, m->has_file, m->subject, m->text.base, size, message_key, head, locked);
            ok = add(&out, head, HEAD_SIZE) && add(&out, &count, 1);
            for (i = 0; i < m->count && ok; i++) {
                ok = seal_box(&m->me, keys[i], head, message_key, box, m->out_to[i].key) && add(&out, m->people[i], NAME_ROOM) && add(&out, box, BOX_SIZE);
                memcpy(m->out_to[i].name, m->people[i], NAME_ROOM);
                if (!ok) m->problem = "Not sent. The message could not be encrypted.";
            }
            if (!m->problem && (!ok || !add(&out, locked, size + TAG_SIZE))) m->problem = "There is not enough memory for this message.";
            if (m->has_file && !m->problem) {
                if (!*m->file_name) lstrcpy(m->file_name, "file");
                file_name_lock(message_key, m->file_name, name);
                memcpy(m->out_name, name, sizeof name);
                m->out_count = m->count;
                file_start(&m->out_lock, message_key);
                m->sending = TRUE, m->readable = FALSE, m->escaped = FALSE, m->held_count = 0;
            }
            ptls_clear_memory(message_key, 32);
            free(locked);
        }
    }
    ok = m->problem ? record(m, 'X', (const BYTE *)m->problem, lstrlen(m->problem))
                    : (!m->sending || record(m, 'A', name, sizeof name)) && record(m, 'M', out.base, out.off);
    ptls_buffer_dispose(&out);
    return ok;
}

/* A piece of a mail from AOL: "out" gets what the server may see of it. */
static BOOL draft(struct mail *m, const BYTE *p, const BYTE *end, ptls_buffer_t *out) {
    const BYTE *data;
    size_t size;
    int kind;
    BOOL finished = FALSE, ok = TRUE;
    while (p < end) {
        if (!next_atom(&p, end, &kind, &data, &size)) {
            m->problem = "This message could not be read.";
            break;
        }
        if (kind == TYPE) m->packed = size && data[0] == 0x44;
        else if (kind == LARGE && size >= 2) {
            m->large_kind = data[0] << 8 | data[1];
            m->large_packed = m->packed;
            m->packed = 0;
            empty(&m->large);
        } else if ((kind == LARGE_PART || kind == LARGE_END) && m->large_kind) {
            if (m->large.off + size > MAX_TEXT || !add(&m->large, data, size)) m->problem = "This message is too long.";
            if (kind == LARGE_END) {
                draft_atom(m, out, m->large_kind, m->large.base, m->large_kind == BODY || m->large.off < 0x7FFF ? m->large.off : 0x7FFF, m->large_packed);
                m->large_kind = 0;
                empty(&m->large);
            }
        } else {
            draft_atom(m, out, kind, data, size, m->packed);
            m->packed = 0;
        }
        if (kind == END) finished = TRUE;
    }
    if (p < end && !finished) { /* unreadable: let the server refuse it */
        put_atom(out, END, NULL, 0);
        finished = TRUE;
    }
    if (finished) {
        ok = finish_draft(m);
        new_draft(m);
    }
    return ok;
}

static struct opened *find_opened(struct mail *m, DWORD number);

/* ---- files ---- */

static BOOL send_file(struct mail *m, BYTE *data, size_t size) {
    if (!size) return TRUE;
    if (!m->readable) file_lock(&m->out_lock, data, size);
    return record(m, 'F', data, size);
}

/* A numbered request with a part of the file AOL sends: "out" gets it without the contents, which go to the server locked. */
static BOOL file_leaving(struct mail *m, const BYTE *p, size_t size, ptls_buffer_t *out) {
    static BYTE plain[8192 + 300];
    BYTE tag[FILE_TAG_SIZE];
    const BYTE *end = p + size, *piece;
    size_t n, i;
    BOOL last = FALSE, ok = TRUE;
    if (!add(out, p, size < 4 ? size : 4)) return FALSE;
    if (!m->sending || size < 4) return TRUE; /* nobody asked for a file: say nothing */
    memcpy(plain, m->held, n = m->held_count);
    for (p += 4; ok && !last && end - p >= 2 && p[1] >= 2 && p[1] <= end - p; p = piece) {
        last = p[0] == 2;
        piece = p + p[1];
        for (p += 2; ok && p < piece; p++) {
            if (*p == 0x5D) m->escaped = TRUE;
            else if (*p != 0x5B) plain[n++] = m->escaped ? *p ^ 0x55 : *p, m->escaped = FALSE;
            else if (n >= 2) { /* repeats: value, count */
                i = plain[n - 1];
                memset(plain + n - 1, plain[n - 2], i);
                n += i - 1;
            }
            if (n >= 8192) {
                ok = send_file(m, plain, n - 2);
                memmove(plain, plain + n - 2, 2);
                n = 2;
            }
        }
    }
    i = last || n < 2 ? (last ? n : 0) : n - 2;
    ok = ok && send_file(m, plain, i);
    memcpy(m->held, plain + i, m->held_count = n - i);
    if (ok && last) {
        if (!m->readable) {
            ptls_buffer_t tags;
            int k;
            file_end(&m->out_lock, tag);
            ptls_buffer_init(&tags, "", 0);
            for (k = 0; k < m->out_count && ok; k++) {
                BYTE own[FILE_TAG_SIZE];
                memcpy(own, tag, sizeof own);
                file_tag(m->out_to[k].key, m->out_name, own);
                ok = add(&tags, m->out_to[k].name, NAME_ROOM) && add(&tags, own, sizeof own);
            }
            ok = ok && record(m, 'G', tags.base, tags.off);
            ptls_buffer_dispose(&tags);
            ptls_clear_memory(m->out_to, sizeof m->out_to);
        }
        m->sending = FALSE;
        ok = ok && add(out, "\2\2", 2);
    }
    ptls_clear_memory(plain, sizeof plain);
    return ok;
}

/* The server is about to send the file of a locked message. */
static BOOL got_file(struct mail *m, const BYTE *data, size_t size) {
    struct opened *o;
    m->taking = FALSE;
    if (size != 4 + FILE_TAG_SIZE) return FALSE;
    if (!(o = find_opened(m, u32(data))) || !o->ok || o->number != m->wanted) return TRUE;
    file_start(&m->in_lock, o->key);
    memcpy(m->in_tag, data + 4, FILE_TAG_SIZE);
    memcpy(m->in_key, o->file_key, 32);
    memcpy(m->in_name, o->locked_name, sizeof m->in_name);
    m->in_own = HAS_FILE(o->head);
    m->taking = TRUE;
    return TRUE;
}

/* A block of it, on its way to AOL. FALSE if the file is not the one that was sent. */
static BOOL file_arriving(struct mail *m, BYTE *data, size_t size, BOOL last, ptls_buffer_t *out) {
    static BYTE packed[2 * 2048];
    BYTE tag[FILE_TAG_SIZE];
    size_t i, n = 0;
    BOOL ok;
    if (size > sizeof packed / 2) return FALSE;
    file_open(&m->in_lock, data, size);
    for (i = 0; i < size; i++) {
        BYTE b = data[i];
        BOOL change = b == 0x0D || b == 0x5B || b == 0x5D || b == 0x8D; /* and no others: files.py */
        if (change) packed[n++] = 0x5D;
        packed[n++] = change ? b ^ 0x55 : b;
    }
    ok = add(out, packed, n);
    ptls_clear_memory(packed, sizeof packed);
    if (!last || !ok) return ok;
    file_end(&m->in_lock, tag);
    if (m->in_own) file_tag(m->in_key, m->in_name, tag); /* older programs made one tag for everybody */
    m->taking = FALSE;
    if (!memcmp(tag, m->in_tag, sizeof tag)) return TRUE;
    ask(tr("The file was changed on its way and is not safe to open. Delete what was downloaded."), MB_ICONEXCLAMATION);
    return FALSE;
}

/* ---- instant messages ---- */

/* Stands in the place of a subject: the message fits only here. */
static void im_label(char label[SUBJECT_ROOM + 1], const BYTE cookie[8], const BYTE channel[2]) {
    memset(label, 0, SUBJECT_ROOM + 1);
    memcpy(label, "\1IM", 3);
    memcpy(label + 4, channel, 2);
    memcpy(label + 6, cookie, 8);
}

#define LOCKED_IM (8 + NAME_ROOM + HEAD_SIZE + BOX_SIZE + TAG_SIZE) /* and its text */

/* cookie[8], name[32], head, box, text. FALSE if it cannot be locked for this key. */
static BOOL lock_im(struct mail *m, const struct im *im, const BYTE key[PUBLIC_SIZE], BYTE *out) {
    BYTE message_key[32], *head = out + 8 + NAME_ROOM, *box = head + HEAD_SIZE;
    char label[SUBJECT_ROOM + 1];
    BOOL ok;
    memcpy(out, im->cookie, 8);
    memcpy(out + 8, im->name, NAME_ROOM);
    im_label(label, im->cookie, im->channel);
    seal_message(&m->me, FALSE, label, im->text, im->size, message_key, head, box + BOX_SIZE);
    ok = seal_box(&m->me, key, head, message_key, box, NULL);
    ptls_clear_memory(message_key, 32);
    return ok;
}

static void listed(void *owner, BYTE type, const BYTE *data, size_t size) { buddies_list(&((struct mail *)owner)->buddies, type, data, size); }

/* Somebody wants to read this member's away message: cookie[8], name[32], their key. The member is not there, so nothing
 * is asked on the screen: a person whose key has changed does not get it before a message to them was sent. */
static BOOL away_asked(struct mail *m, const BYTE *data, size_t size) {
    static BYTE out[LOCKED_IM + AWAY_ROOM];
    static struct im im;
    const BYTE *key = data + 8 + NAME_ROOM, *text;
    BOOL ok;
    if (size != 8 + NAME_ROOM + PUBLIC_SIZE) return FALSE;
    memset(&im, 0, sizeof im);
    memcpy(im.cookie, data, 8);
    memcpy(im.channel, AWAY_CHANNEL, 2);
    fold(im.name, data + 8, NAME_ROOM);
    text = talk_away(m->talk, &im.size);
    ok = m->has_key && text && *im.name && !memcmp(im.cookie + 4, "\0\0\0", 4);
    if (ok) ok = lstrcmp(im.name, m->name) ? buddies_has(&m->buddies, im.name) && trusted(m, im.name, key, TRUE)
                                           : !memcmp(key, m->me.open, PUBLIC_SIZE);
    if (ok) memcpy(im.text, text, im.size);
    ok = ok && lock_im(m, &im, key, out);
    if (!ok) {
        memcpy(out, im.cookie, 8);
        memcpy(out + 8, im.name, NAME_ROOM);
    }
    ok = record(m, 'D', out, ok ? LOCKED_IM + im.size : 8 + NAME_ROOM);
    ptls_clear_memory(&im, sizeof im);
    return ok;
}

/* AOL sends one: give it to the server locked, or say why not. FALSE if the connection failed. */
static BOOL im_leaving(void *owner, struct im *im) {
    static BYTE out[LOCKED_IM + IM_ROOM];
    static char reason[300];
    struct mail *m = owner;
    const BYTE *answer = NULL;
    char person[1][NAME_ROOM];
    const char *problem = NULL;
    memcpy(person[0], im->name, NAME_ROOM);
    if (im_automatic(im) && !buddies_has(&m->buddies, im->name)) im_hide(im); /* the away message, sent by AOL itself */
    if (!m->has_key) problem = "Your key could not be read or saved, so the message could not be encrypted.";
    else {
        if (!ask_keys(m, person, 1)) return FALSE;
        answer = m->answer.base;
        if (!m->answer.off || (*answer == 2 && m->answer.off < 1 + PUBLIC_SIZE)) return FALSE;
        if (*answer == 2) {
            answer = lstrcmp(im->name, m->name) ? answer + 1 : m->me.open;
            if (answer != m->me.open && !trust(m, im->name, answer)) {
                wsprintf(reason, "The key of %s has changed and you did not accept the new one.", im->name);
                problem = reason;
            }
        } else {
            wsprintf(reason, *answer ? "%s has no key yet, so this could not be encrypted. They must sign on once with Start AOL and encryption."
                             : "There is no member here called %s.", im->name);
            problem = reason;
        }
    }
    if (!problem && !lock_im(m, im, answer, out)) problem = "The message could not be encrypted.";
    if (!problem) return record(m, 'I', out, LOCKED_IM + im->size);
    memcpy(out, im->cookie, 8);
    lstrcpy((char *)out + 8, problem);
    return record(m, 'Y', out, 8 + lstrlen(problem));
}

/* One arrives. If it cannot be opened nothing is kept, and im98.c shows no words. */
static BOOL got_im(struct mail *m, const BYTE *data, size_t size) {
    static struct im im;
    const BYTE *public = data + 8 + NAME_ROOM, *head = public + PUBLIC_SIZE, *box = head + HEAD_SIZE, *locked = box + BOX_SIZE;
    const size_t before = 8 + NAME_ROOM + PUBLIC_SIZE + HEAD_SIZE + BOX_SIZE;
    char label[SUBJECT_ROOM + 1], expected[SUBJECT_ROOM + 1];
    BYTE message_key[32];
    BOOL ok;
    if (size < before + TAG_SIZE || size - before - TAG_SIZE > IM_ROOM) return FALSE;
    memset(&im, 0, sizeof im);
    memcpy(im.cookie, data, 8);
    fold(im.name, data + 8, NAME_ROOM);
    im.size = size - before - TAG_SIZE;
    ok = m->has_key && open_box(&m->me, head, box, message_key, label, NULL) && open_text(public, head, message_key, locked, im.size + TAG_SIZE, im.text);
    ptls_clear_memory(message_key, 32);
    if (ok) {
        memcpy(im.channel, label + 4, 2);
        im_label(expected, im.cookie, im.channel);
        ok = !memcmp(label, expected, SUBJECT_ROOM)
             && (lstrcmp(im.name, m->name) ? trust(m, im.name, public) : !memcmp(public, m->me.open, PUBLIC_SIZE))
             && first_time(m, head);
    }
    if (!ok) im.size = 0, im.channel[0] = 0, im.channel[1] = 1; /* says so in its place */
    ok = talk_arrived(m->talk, &im);
    ptls_clear_memory(&im, sizeof im);
    return ok;
}

/* ---- private chat rooms ---- */

/* Stands in the place of a subject: the line fits only here, and only once. */
static void line_label(char label[SUBJECT_ROOM + 1], const BYTE room[8], DWORD number) {
    memset(label, 0, SUBJECT_ROOM + 1);
    memcpy(label, "\1ROOM", 5);
    memcpy(label + 8, room, 8);
    label[16] = (char)(number >> 24), label[17] = (char)(number >> 16), label[18] = (char)(number >> 8), label[19] = (char)number;
}

/* Capitals do not matter. "word" has none. */
static BOOL starts(const BYTE *p, const char *word) {
    for (; *word; p++, word++) if ((*p >= 'A' && *p <= 'Z' ? *p + 32 : *p) != (BYTE)*word) return FALSE;
    return TRUE;
}

/* "//roll -dice2 -sides6" and nothing else: the server rolls, so that nobody can cheat. */
static BOOL only_dice(const char *p) {
    int digits;
    if (!starts((const BYTE *)p, "//roll")) return FALSE;
    for (p += 6; *p;) {
        while (*p == ' ') p++;
        if (!*p) break;
        if (*p++ != '-') return FALSE;
        while (*p == ' ') p++;
        if (starts((const BYTE *)p, "dice")) p += 4;
        else if (starts((const BYTE *)p, "sides")) p += 5;
        else return FALSE;
        while (*p == ' ') p++;
        for (digits = 0; *p >= '0' && *p <= '9'; p++) digits++;
        if (!digits || digits > 3) return FALSE;
    }
    return TRUE;
}

/* Gets the keys of those in the room that are not known yet. FALSE if the connection failed; "problem" if one cannot be had.
   People may come and go while the server's answer is on its way. */
static BOOL room_keys(struct mail *m, const char **problem) {
    static char reason[200];
    static char names[MOST][NAME_ROOM];
    const BYTE *p, *end;
    int count, i, n, tries;
    for (tries = 0; tries < 5; tries++) {
        for (count = 0, i = 1; i <= MOST; i++) {
            struct person *who = &m->here[i];
            if (!*who->name || who->has_key) continue;
            if (!lstrcmp(who->name, m->name)) memcpy(who->key, m->me.open, PUBLIC_SIZE), who->has_key = TRUE;
            else memcpy(names[count++], who->name, NAME_ROOM);
        }
        if (!count) return TRUE;
        if (!ask_keys(m, (const char (*)[NAME_ROOM])names, count)) return FALSE;
        for (p = m->answer.base, end = p + m->answer.off, i = 0; i < count; i++, p += 1 + PUBLIC_SIZE) {
            if (p == end || (*p == 2 && end - p < 1 + PUBLIC_SIZE)) return FALSE;
            if (*p != 2 || !trust(m, names[i], p + 1)) {
                wsprintf(reason, *p == 2 ? "Not sent. The key of %s has changed and you did not accept the new one."
                                         : "Not sent. %s has no key, so this could not be encrypted.", names[i]);
                *problem = reason;
                return TRUE;
            }
            for (n = 1; n <= MOST; n++)
                if (!lstrcmp(m->here[n].name, names[i])) memcpy(m->here[n].key, p + 1, PUBLIC_SIZE), m->here[n].has_key = TRUE;
        }
    }
    *problem = "Not sent. People are coming and going too fast. Please try again.";
    return TRUE;
}

/* A line was typed: give it to the server locked, or say why not. FALSE if the connection failed. */
static BOOL line_leaving(struct mail *m) {
    BYTE locked[LINE_SIZE + TAG_SIZE], message_key[32], head[HEAD_SIZE], box[BOX_SIZE], room[8], count = 0;
    char label[SUBJECT_ROOM + 1];
    const char *problem = NULL;
    ptls_buffer_t out;
    BOOL ok = TRUE;
    int i;
    memcpy(room, m->room, 8);
    if (!m->has_key) problem = "Not sent. Your key could not be read or saved, so this could not be encrypted.";
    else if (!room_keys(m, &problem)) return FALSE;
    if (!m->locked_room || memcmp(room, m->room, 8)) problem = "Not sent. You left the room."; /* while the server answered */
    ptls_buffer_init(&out, "", 0);
    if (!problem) {
        line_label(label, room, ++m->lines);
        seal_message(&m->me, FALSE, label, m->line, LINE_SIZE, message_key, head, locked);
        for (i = 1; i <= MOST; i++) if (*m->here[i].name) count++;
        ok = add(&out, room, 8) && add(&out, head, HEAD_SIZE) && add(&out, &count, 1);
        for (i = 1; i <= MOST && ok; i++)
            if (*m->here[i].name)
                ok = seal_box(&m->me, m->here[i].key, head, message_key, box, NULL) && add(&out, m->here[i].name, NAME_ROOM) && add(&out, box, BOX_SIZE);
        ptls_clear_memory(message_key, 32);
        if (!ok || !add(&out, locked, sizeof locked)) problem = "Not sent. This could not be encrypted.";
    }
    ok = problem ? record(m, 'W', (const BYTE *)problem, lstrlen(problem)) : record(m, 'R', out.base, out.off);
    ptls_buffer_dispose(&out);
    return ok;
}

/* AOL sends what was typed in a private room, perhaps in pieces: "out" gets the request without it. */
static BOOL typing(struct mail *m, const BYTE *p, const BYTE *end, ptls_buffer_t *out) {
    const BYTE *data;
    size_t size;
    int kind;
    BOOL ok = TRUE;
    while (ok && p < end) {
        if (!next_atom(&p, end, &kind, &data, &size)) kind = STREAM_END, size = 0, p = end; /* never pass on what is not understood */
        if (kind == FIELD || kind == LARGE_PART || kind == LARGE_END) {
            for (; size; data++, size--) {
                char c = *data < 32 || (*data >= 127 && *data < 160) ? ' ' : (char)*data;
                if (m->typed_size < (m->styled ? TYPED_ROOM : LINE_ROOM) && (c != ' ' || (m->typed_size && m->typed[m->typed_size - 1] != ' '))) m->typed[m->typed_size++] = c;
            }
        } else if (kind == STREAM || kind == STREAM_END) {
            if (kind == STREAM_END) {
                while (m->typed_size && m->typed[m->typed_size - 1] == ' ') m->typed_size--;
                m->typed[m->typed_size] = 0;
                memset(m->line, 0, LINE_SIZE);
                if (m->styled) styled_pack(m->typed, m->line);
                else lstrcpy((char *)m->line, m->typed);
                if (only_dice((const char *)m->line)) put_atom(out, FIELD, m->line, lstrlen((const char *)m->line));
                else if (*m->line) ok = line_leaving(m);
                ptls_clear_memory(m->typed, sizeof m->typed);
                ptls_clear_memory(m->line, LINE_SIZE);
                m->typed_size = 0;
            }
            put_atom(out, kind, NULL, 0);
        }
    }
    return ok;
}

/* A line for this member, just before the frame it belongs to. */
static BOOL got_line(struct mail *m, const BYTE *data, size_t size) {
    const BYTE *public = data + 1, *head = public + PUBLIC_SIZE, *box = head + HEAD_SIZE, *locked = box + BOX_SIZE;
    char label[SUBJECT_ROOM + 1], expected[SUBJECT_ROOM + 1];
    BYTE message_key[32];
    struct person *who;
    DWORD number;
    BOOL ok;
    m->speaker = 0;
    if (size != 1 + PUBLIC_SIZE + HEAD_SIZE + BOX_SIZE + LINE_SIZE + TAG_SIZE) return FALSE;
    if (!m->locked_room || !m->has_key || !data[0] || data[0] > MOST || !*(who = &m->here[data[0]])->name) return TRUE;
    memset(m->heard_line, 0, sizeof m->heard_line);
    ok = open_box(&m->me, head, box, message_key, label, NULL)
         && open_text(public, head, message_key, locked, LINE_SIZE + TAG_SIZE, (BYTE *)m->heard_line);
    ptls_clear_memory(message_key, 32);
    if (!ok) return TRUE;
    number = u32((const BYTE *)label + 16);
    line_label(expected, m->room, number);
    if (memcmp(label, expected, SUBJECT_ROOM) || number <= who->last) return TRUE; /* from another room, or not for the first time */
    if (lstrcmp(who->name, m->name) ? !trust(m, who->name, public) : memcmp(public, m->me.open, PUBLIC_SIZE)) return TRUE;
    if (!first_time(m, head)) return TRUE; /* the server chose the number of the room, and could use an old one */
    who->last = number;
    m->speaker = data[0];
    return TRUE;
}

/* Whether a word about encryption starts here, in English or German, or in a styled room something that could hide one. */
static BOOL about_encryption(const BYTE *text, size_t size, BOOL styled) {
    static const char *const WORDS[] = {"ncrypt", "chl\xFCssel", "chl\xDCssel", "chluessel"};
    int i;
    for (i = 0; i < 4; i++) if (size >= strlen(WORDS[i]) && starts(text, WORDS[i])) return TRUE;
    if (!styled || (*text != '<' && *text != '&')) return FALSE;
    return !(size >= 4 && (starts(text, "&lt;") || starts(text, "&gt;"))) && !(size >= 5 && starts(text, "&amp;"));
}

/* What the server sends to the chat window: who is there, and the lines. "out" gets it as AOL shall see it; FALSE if it stays as it is. */
static BOOL chatting(struct mail *m, const BYTE *p, size_t size, ptls_buffer_t *out, BOOL *ok) {
    static const char LOCKED[] = "This room is encrypted. Only the people in the list can read what is said here.",
                      READABLE[] = "This room is not encrypted. The owner of the server can read what is said here.",
                      LOST[] = "[This line could not be decrypted.]", OPEN[] = "[A line that was not encrypted was left out.]";
    const BYTE *end = p + size, *text;
    BYTE part[3] = {0};
    const char *shown;
    char *c;
    if (size < 3) return FALSE;
    if (p[0] == 'C' && (p[1] == 'A' || p[1] == 'B')) {
        if (!m->locked_room) return FALSE;
        if (!p[2] || p[2] > MOST) *ok = FALSE; /* somebody who would not be counted */
        else {
            memset(&m->here[p[2]], 0, sizeof *m->here);
            if (p[1] == 'A') fold(m->here[p[2]].name, p + 3, size - 3);
            if (p[1] == 'A' && !*m->here[p[2]].name) *ok = FALSE;
        }
        return FALSE;
    }
    if (p[0] != 'A' || (p[1] != 'A' && p[1] != 'b')) return FALSE;
    if (p[1] == 'b') { /* the server speaks: a name and words, each after its size and 2 zeros, which are part of the size */
        text = p + 3 + p[2];
        if (end - text < 3) return FALSE;
        text += 3;
        if ((size_t)(end - text) >= sizeof MARK - 1 + 9 && !memcmp(text, MARK, sizeof MARK - 1)) { /* a room begins */
            m->locked_room = text[sizeof MARK - 1] == 1;
            memcpy(m->room, text + sizeof MARK, 8);
            m->styled = end - text > sizeof MARK - 1 + 9 && text[sizeof MARK + 8] == 1;
            memset(m->here, 0, sizeof m->here);
            m->lines = 0, m->speaker = 0;
            shown = m->locked_room ? LOCKED : READABLE;
        } else { /* nobody else may say whether a room is encrypted */
            for (; text < end && !about_encryption(text, end - text, m->styled); text++) {}
            if (text == end) return FALSE;
            text = p + 6 + p[2];
            shown = "[...]";
        }
        shown = tr(shown);
        part[0] = (BYTE)(lstrlen(shown) + 2);
        *ok = add(out, p, text - 3 - p) && add(out, part, 3) && add(out, shown, lstrlen(shown));
        return TRUE;
    } else {
        if (!m->locked_room) return FALSE;
        text = p + 3;
        if ((size_t)(end - text) < sizeof MARK - 1 || memcmp(text, MARK, sizeof MARK - 1)) shown = tr(OPEN);
        else if (!m->speaker || m->speaker != p[2]) shown = tr(LOST);
        else if (m->styled) {
            styled_html((const BYTE *)m->heard_line, m->shown);
            shown = m->shown;
        } else {
            m->heard_line[LINE_ROOM] = 0;
            for (c = m->heard_line; *c; c++) if ((BYTE)*c < 32) *c = ' ';
            shown = m->heard_line;
        }
        m->speaker = 0;
    }
    *ok = add(out, p, text - p) && add(out, shown, lstrlen(shown) + 1);
    return TRUE;
}

/* ---- mail that AOL shows ---- */

static struct opened *find_opened(struct mail *m, DWORD number) {
    struct opened *o;
    for (o = m->opened; o && o->number != number; o = o->next) {}
    return o;
}

/* The head and my box of a message; both come before it appears in a list. */
static BOOL got_head(struct mail *m, const BYTE *data, size_t size) {
    struct opened *o;
    if (size != 4 + HEAD_SIZE + BOX_SIZE || !(o = find_opened(m, u32(data)) ? NULL : calloc(1, sizeof *o))) return size == 4 + HEAD_SIZE + BOX_SIZE;
    o->number = u32(data);
    memcpy(o->head, data + 4, HEAD_SIZE);
    o->ok = m->has_key && open_box(&m->me, o->head, data + 4 + HEAD_SIZE, o->key, o->subject, o->file_key)
            && (BYTE)*o->subject != 1; /* an instant message or a line, see im_label */
    if (!o->ok) memset(o->subject, 0, sizeof o->subject), lstrcpy(o->subject, tr("(Locked with another key)"));
    else if (!*o->subject) lstrcpy(o->subject, tr("(No Subject)"));
    o->next = m->opened;
    m->opened = o;
    return TRUE;
}

static BOOL got_file_name(struct mail *m, const BYTE *data, size_t size) {
    struct opened *o;
    char name[FILE_NAME_ROOM];
    if (size != 4 + FILE_NAME_ROOM + TAG_SIZE) return FALSE;
    if (!(o = find_opened(m, u32(data))) || !o->ok || !file_name_open(o->key, data + 4, name)) return TRUE;
    memcpy(o->locked_name, data + 4, sizeof o->locked_name);
    clean_name(o->file, (const BYTE *)name, FILE_NAME_ROOM);
    return TRUE;
}

static BOOL got_body(struct mail *m, const BYTE *data, size_t size) {
    struct opened *o;
    if (size < 4 + PUBLIC_SIZE + TAG_SIZE) return FALSE;
    if (m->body) ptls_clear_memory(m->body, m->body_size), free(m->body);
    m->body_number = u32(data);
    m->body_size = size - 4 - PUBLIC_SIZE - TAG_SIZE;
    if (!(m->body = calloc(1, m->body_size + 1))) return FALSE;
    o = find_opened(m, m->body_number);
    m->body_ok = o && o->ok && open_text(data + 4, o->head, o->key, data + 4 + PUBLIC_SIZE, size - 4 - PUBLIC_SIZE, m->body);
    digest_of(data + 4, m->body_sender);
    return TRUE;
}

/* Words of this program in a mail. The German AOL takes bytes above 126 in there for UTF-8, so they are written as &#252; and the like. */
static void put_words(ptls_buffer_t *out, const char *text) {
    static char html[600];
    char *to = html;
    for (text = tr(text); *text && to < html + sizeof html - 7; text++) {
        if ((BYTE)*text > 126) to += wsprintf(to, "&#%d;", (BYTE)*text);
        else *to++ = *text;
    }
    put_atom(out, BODY, html, to - html);
}

static void put_text(ptls_buffer_t *out, const char *text) {
    put_words(out, text);
    put_atom(out, TYPE, "\x40", 2); /* for the text that follows */
}

/* What stands above the text of an encrypted message, if anything. */
static void note_sender(struct mail *m, ptls_buffer_t *out) {
    static const char CHANGED[] = "<B>[Warning: this was not locked with the key you know of this sender. It may be from somebody else.]</B><BR><BR>";
    struct known *k = find_known(m, m->sender);
    BYTE mine[32];
    digest_of(m->me.open, mine);
    if (!lstrcmp(m->sender, m->name) ? !memcmp(mine, m->body_sender, 32) : k && !memcmp(k->digest, m->body_sender, 32)) return;
    if (!k && lstrcmp(m->sender, m->name) && m->known_count < MAX_KNOWN && plain_name(m->sender)) remember(m, m->sender, m->body_sender);
    else put_text(out, CHANGED);
}

enum { NOTHING, READABLE_TEXT, LOCKED_TEXT };

static void put_notice(ptls_buffer_t *out, const char *text) {
    put_atom(out, TYPE, "\x40", 2);
    put_words(out, text);
}

/* A marked piece of a text. The server decides what it puts into the window and when, so the pieces have to come in their order, each
 * once and all of them, below the subject and the sender they belong to. */
static void show_piece(struct mail *m, DWORD number, size_t at, size_t size, ptls_buffer_t *out) {
    static const char LOCKED[] = "This message is locked with a key that is not on this computer, or it was damaged. Keys are in the folder mailkeys in AOL's folder.";
    static const char SUBJECT_WRONG[] = "<B>[Warning: the subject above was not encrypted with this message. The server may have changed it.]</B><BR><BR>";
    static const char NO_FILE[] = "<B>[Warning: a file belongs to this message, but the server did not deliver it.]</B><BR><BR>";
    struct opened *o = find_opened(m, number);
    if (m->cut) return;
    if (m->body && m->body_ok && o && number == m->body_number && at == m->next && size && size <= m->body_size - at) {
        if (!at) {
            note_sender(m, out);
            if (m->subject_number != number) put_text(out, SUBJECT_WRONG);
            if (HAS_FILE(o->head) && !m->named_file) put_text(out, NO_FILE);
        }
        put_atom(out, BODY, m->body + at, size);
        m->next = at + size;
    } else {
        if (m->showing == LOCKED_TEXT) put_notice(out, "<BR><BR><B>[Part of this message is missing. The server may have left it out.]</B>");
        else put_words(out, LOCKED);
        m->cut = TRUE;
    }
    m->showing = LOCKED_TEXT;
}

/* Fills the words in at the marks. What was not encrypted is said to be so, and never stands in one window with what was. */
static void show(struct mail *m, const BYTE *p, const BYTE *end, ptls_buffer_t *out) {
    static const char OPEN[] = "<B>[Not encrypted: the owner of the server can read this message.]</B><BR><BR>";
    const BYTE *data, *before = p;
    struct opened *o;
    char line[SUBJECT_ROOM + 1], name[NAME_ROOM];
    size_t size, at;
    int kind;
    for (; next_atom(&p, end, &kind, &data, &size); before = p) {
        BOOL marked = size >= MARK_SIZE && !memcmp(data, MARK, 8);
        if (kind == LARGE) { /* this server never sends the parts of a mail in this form */
            int what = size >= 2 ? data[0] << 8 | data[1] : 0;
            m->long_form = what == BODY || what == SUBJECT || what == SENDER || what == FILE_NAME || what == ROW_TEXT;
        }
        if ((kind == LARGE || kind == LARGE_PART || kind == LARGE_END) && m->long_form) {
            if (kind == LARGE_END) m->long_form = FALSE;
            continue;
        }
        if (kind == START) {
            m->showing = NOTHING, m->next = 0, m->subject_number = 0;
            m->locked_subject = m->cut = m->left_out = m->named_file = FALSE;
            memset(m->sender, 0, sizeof m->sender);
        }
        if (kind == SENDER) {
            fold(name, data, size);
            if (m->showing != NOTHING || (*m->sender && lstrcmp(m->sender, name))) continue; /* the key was checked for another one */
            memcpy(m->sender, name, sizeof name);
        }
        if (kind == SUBJECT) {
            if (m->showing != NOTHING) continue;
            m->locked_subject = marked;
            m->subject_number = marked ? u32(data + 8) : 0;
        }
        if (marked && (kind == ROW_TEXT || kind == SUBJECT)) {
            o = find_opened(m, u32(data + 8));
            at = o ? strlen(o->subject) : 0;
            if (kind == ROW_TEXT && at > 100) at = 100;
            memcpy(line, o ? o->subject : "", at);
            line[at] = 0;
            put_atom(out, kind, line, at + 1);
        } else if (kind == FILE_NAME && (marked || m->locked_subject)) {
            o = marked ? find_opened(m, u32(data + 8)) : NULL;
            m->named_file = o && o->number == m->subject_number;
            data = (const BYTE *)(o && *o->file ? o->file : tr("(cannot be opened)"));
            put_atom(out, kind, data, strlen((const char *)data) + 1);
        } else if (kind == BODY && (marked || m->showing == LOCKED_TEXT)) {
            if (marked && m->showing != READABLE_TEXT) show_piece(m, u32(data + 8), u32(data + 12), size, out);
            else if (!m->left_out) put_notice(out, "<BR><BR><B>[Text that was not encrypted was left out here.]</B>"), m->left_out = TRUE;
        } else {
            if (kind == BODY && m->showing == NOTHING) put_text(out, OPEN), m->showing = READABLE_TEXT;
            if ((kind == END || kind == STREAM_END) && m->showing == LOCKED_TEXT && !m->cut && m->next < m->body_size) {
                put_notice(out, "<BR><BR><B>[The rest of this message is missing. The server may have left it out.]</B>");
                m->cut = TRUE;
            }
            add(out, before, p - before);
        }
    }
    add(out, before, end - before);
}

/* ---- AOL's traffic, in both directions ---- */

static WORD crc16(const BYTE *data, size_t size) {
    WORD crc = 0;
    int i;
    while (size--) for (crc ^= *data++, i = 0; i < 8; i++) crc = crc & 1 ? crc >> 1 ^ 0xA001 : crc >> 1;
    return crc;
}

/* The size of the frame at the front: 0 if more is needed; "payload" is where its data starts, or 0 if it is of no interest. */
static size_t frame(const ptls_buffer_t *in, size_t *payload, size_t *size) {
    const BYTE *p = in->base;
    size_t length;
    *payload = 0;
    if (p[0] == 0x2A) { /* FLAP, US builds */
        if (in->off < 6 || in->off < 6 + (length = p[4] << 8 | p[5])) return 0;
        if (p[1] == 2) *payload = 6, *size = length;
        return 6 + length;
    }
    if (p[0] != 0x5A) return 1;
    if (in->off < 5) return 0; /* P3, UK builds */
    length = p[3] << 8 | p[4];
    if (length < 3 || length > 0x2000) return 1;
    if (in->off < 6 + length) return 0;
    if (p[5 + length] != 0x0D) return 1;
    if ((p[7] & 0x7F) == 0x20) *payload = 8, *size = length - 3;
    return 6 + length;
}

/* A frame changed in place: its checksum again. */
static void recheck(BYTE *p) {
    size_t size = p[3] << 8 | p[4];
    WORD crc;
    if (p[0] != 0x5A || (p[1] == '*' && p[2] == '*')) return;
    crc = crc16(p + 3, 2 + size);
    p[1] = crc >> 8, p[2] = (BYTE)crc;
}

/* The same frame with other data. */
static BOOL reframe(const BYTE *old, const ptls_buffer_t *data, ptls_buffer_t *out) {
    BYTE head[8];
    WORD crc;
    size_t at = out->off;
    if (old[0] == 0x2A) {
        memcpy(head, old, 6);
        head[4] = data->off >> 8, head[5] = (BYTE)data->off;
        return add(out, head, 6) && add(out, data->base, data->off);
    }
    memcpy(head, old, 8);
    head[3] = (data->off + 3) >> 8, head[4] = (BYTE)(data->off + 3);
    if (!add(out, head, 8) || !add(out, data->base, data->off)) return FALSE;
    if (old[1] != '*' || old[2] != '*') {
        crc = crc16(out->base + at + 3, 5 + data->off);
        out->base[at + 1] = crc >> 8, out->base[at + 2] = (BYTE)crc;
    }
    return add(out, "\r", 1);
}

/* Which message a request is about. */
static DWORD number_in(const BYTE *p, const BYTE *end) {
    const BYTE *data;
    size_t size;
    int kind;
    while (next_atom(&p, end, &kind, &data, &size)) if (kind == ABOUT && size == 4) return u32(data);
    return 0;
}

BOOL mail_from_aol(struct mail *m, const BYTE *data, size_t size) {
    ptls_buffer_t out, changed;
    size_t whole, at, length;
    BOOL ok, file, line;
    if (!add(&m->from_aol, data, size)) return FALSE;
    ptls_buffer_init(&out, "", 0);
    for (ok = TRUE; ok && m->from_aol.off && (whole = frame(&m->from_aol, &at, &length)); drop(&m->from_aol, whole)) {
        BYTE *p = m->from_aol.base;
        if (at && length >= 2 && p[at] == 'y' && p[at + 1] == 'c') { /* AOL's inner network, with its instant messages */
            ok = talk_packets(m->talk, p + at + 2, length - 2, TRUE);
            recheck(p);
        } else if (at && length > 21 && p[at] == 'z' && p[at + 1] == 'F') { /* about its file: leave only the size */
            memset(p + at + 21, 0, length - 21);
            recheck(p);
        } else if (at && length > 4 && p[at] == 'e' && p[at + 1] == 'D') m->wanted = number_in(p + at + 4, p + at + length);
        file = at && length >= 2 && p[at] == 'u' && p[at + 1] == 'Q';
        line = at && length >= 4 && p[at] == 'z' && p[at + 1] == 'T' && m->locked_room;
        if (!file && !line && (!at || length < 4 || p[at] != 'm' || p[at + 1] != 'N')) {
            ok = ok && add(&out, p, whole);
            continue;
        }
        if (out.off) ok = record(m, '0', out.base, out.off); /* what was said before this */
        empty(&out);
        ptls_buffer_init(&changed, "", 0);
        ok = ok && add(&changed, p + at, file ? 2 : 4)
             && (file ? file_leaving(m, p + at + 2, length - 2, &changed) : line ? typing(m, p + at + 4, p + at + length, &changed) : draft(m, p + at + 4, p + at + length, &changed))
             && reframe(p, &changed, &out);
        ptls_buffer_dispose(&changed);
    }
    if (ok && out.off) ok = record(m, '0', out.base, out.off);
    ptls_buffer_dispose(&out);
    return ok;
}

static BOOL to_aol(struct mail *m, const BYTE *data, size_t size) {
    ptls_buffer_t out, changed;
    struct opened *o;
    size_t whole, at, length, skip;
    BOOL ok;
    if (!add(&m->from_server, data, size)) return FALSE;
    ptls_buffer_init(&out, "", 0);
    for (ok = TRUE; ok && m->from_server.off && (whole = frame(&m->from_server, &at, &length)); drop(&m->from_server, whole)) {
        BYTE *p = m->from_server.base;
        if (whole >= 6) memcpy(m->last, p, whole < 8 ? whole : 8);
        if (at && length >= 2) m->over = p[at] == 'X' && p[at + 1] == 'S';
        if (at && length >= 2 && p[at] == 'y' && p[at + 1] == 'c') {
            talk_packets(m->talk, p + at + 2, length - 2, FALSE);
            recheck(p);
        }
        if (at) {
            ptls_buffer_init(&changed, "", 0);
            if (chatting(m, p + at, length, &changed, &ok)) {
                ok = ok && reframe(p, &changed, &out);
                ptls_buffer_dispose(&changed);
                if (!ok) break;
                continue;
            }
            ptls_buffer_dispose(&changed);
            if (!ok) break;
        }
        if (at && length >= 3 && p[at] == 't' && p[at + 1] == 'f' && !(p[at + 2] & 0x80) && (o = find_opened(m, m->wanted)) && o->ok) {
            /* The file of a locked message comes locked, or not at all. */
            if (!m->taking || length < 21) {
                ok = FALSE;
                break;
            }
            ptls_buffer_init(&changed, "", 0);
            p[at + 10] = (BYTE)lstrlen(o->file);
            ok = add(&changed, p + at, 21) && add(&changed, o->file, lstrlen(o->file) + 1) && add(&changed, "", 1) && reframe(p, &changed, &out);
            ptls_buffer_dispose(&changed);
            continue;
        }
        if (at && length >= 2 && p[at] == 'F' && p[at + 1] >= '7' && p[at + 1] <= '9' && m->taking) {
            ptls_buffer_init(&changed, "", 0);
            ok = add(&changed, p + at, 2) && file_arriving(m, p + at + 2, length - 2, p[at + 1] == '9', &changed) && reframe(p, &changed, &out);
            ptls_buffer_dispose(&changed);
            if (!ok) break;
            continue;
        }
        if (!at || length < 6 || p[at] != 'a' || (p[at + 1] != 'T' && p[at + 1] != 't')) {
            ok = add(&out, p, whole);
            continue;
        }
        skip = p[at + 1] == 'T' ? 2 : 6; /* long ones come in numbered pieces */
        ptls_buffer_init(&changed, "", 0);
        ok = add(&changed, p + at, skip);
        show(m, p + at + skip, p + at + length, &changed);
        ok = ok && reframe(p, &changed, &out);
        ptls_buffer_dispose(&changed);
    }
    ok = ok && (!out.off || m->send(m->owner, out.base, out.off));
    ptls_buffer_dispose(&out);
    return ok;
}

BOOL mail_from_server(void *mail, const BYTE *data, size_t size) {
    struct mail *m = mail;
    size_t length;
    BOOL ok = TRUE;
    m->heard = GetTickCount();
    if (!add(&m->records, data, size)) return FALSE;
    while (ok && m->records.off >= 5) {
        const BYTE *p = m->records.base;
        if ((length = u32(p + 1)) > MAX_RECORD) return FALSE;
        if (m->records.off < 5 + length) break;
        switch (p[0]) {
        case 0: ok = to_aol(m, p + 5, length); break;
        case 'H': m->beats = TRUE; break;
        case 'N': ok = signed_on(m, p + 5, length); break;
        case 'S': ok = got_head(m, p + 5, length); break;
        case 'B': ok = got_body(m, p + 5, length); break;
        case 'A': ok = got_file_name(m, p + 5, length); break;
        case 'F': ok = got_file(m, p + 5, length); break;
        case 'I': ok = got_im(m, p + 5, length); break;
        case 'D': ok = away_asked(m, p + 5, length); break;
        case 'L': ok = got_line(m, p + 5, length); break;
        case 'K':
            empty(&m->answer);
            ok = m->answered = add(&m->answer, p + 5, length);
        }
        drop(&m->records, 5 + length);
    }
    return ok;
}

BOOL mail_silent(struct mail *m) { return m->beats && GetTickCount() - m->heard > SILENCE * 1000; }

BOOL mail_lost(struct mail *m) {
    static const BYTE OFF[] = "XS"; /* and a zero */
    ptls_buffer_t data, out;
    BYTE *p = m->last;
    BOOL ok;
    if (m->over || !*p || !*m->name) return FALSE;
    if (p[0] == 0x2A) {
        p[1] = 2;
        if (!++p[3]) p[2]++;
    } else {
        p[5] = p[5] >= 0x7F ? 0x10 : p[5] + 1;
        p[7] = 0x20;
    }
    m->over = TRUE;
    ptls_buffer_init(&data, "", 0);
    ptls_buffer_init(&out, "", 0);
    ok = add(&data, OFF, sizeof OFF) && reframe(p, &data, &out) && m->send(m->owner, out.base, out.off);
    ptls_buffer_dispose(&data);
    ptls_buffer_dispose(&out);
    return ok;
}

struct mail *mail_new(struct secure *link, const char *folder, BOOL (*send)(void *owner, const BYTE *data, size_t size), void *owner) {
    struct mail *m = calloc(1, sizeof *m);
    if (!m) return NULL;
    if (!(m->talk = talk_new(im_leaving, listed, m))) {
        free(m);
        return NULL;
    }
    m->link = link;
    m->send = send;
    m->owner = owner;
    lstrcpyn(m->folder, folder, sizeof m->folder);
    ptls_buffer_init(&m->from_aol, "", 0);
    ptls_buffer_init(&m->records, "", 0);
    ptls_buffer_init(&m->from_server, "", 0);
    ptls_buffer_init(&m->text, "", 0);
    ptls_buffer_init(&m->large, "", 0);
    ptls_buffer_init(&m->answer, "", 0);
    return m;
}

void mail_end(struct mail *m) {
    struct opened *o, *next;
    if (!m) return;
    ptls_buffer_dispose(&m->from_aol);
    ptls_buffer_dispose(&m->records);
    ptls_buffer_dispose(&m->from_server);
    ptls_buffer_dispose(&m->text);
    ptls_buffer_dispose(&m->large);
    ptls_buffer_dispose(&m->answer);
    for (o = m->opened; o; o = next) next = o->next, ptls_clear_memory(o, sizeof *o), free(o);
    if (m->body) ptls_clear_memory(m->body, m->body_size), free(m->body);
    talk_end(m->talk);
    ptls_clear_memory(m, sizeof *m);
    free(m);
}
