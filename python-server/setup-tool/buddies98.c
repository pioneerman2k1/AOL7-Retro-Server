/* Who may read this member's away message: the people they put on their Buddy List.
 *
 * The server stores that list, so its owner could write a name into it. This PC therefore keeps a
 * record of its own of what AOL added here, and only people in both count. The first time there is
 * no record yet, and the server's list is taken as it is.
 *
 * Buddies added on another PC are not in the record, unless the folder "mailkeys" is copied from there.
 * The chat bot never counts: it runs on the server.
 */
#include <windows.h>
#include "libc98.h"
#include "buddies98.h"

#define BOT "cleverkid"

static void save(const struct buddies *b) {
    DWORD done;
    HANDLE file = CreateFile(b->path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    WriteFile(file, b->row, b->count * sizeof *b->row, &done, NULL);
    CloseHandle(file);
}

void buddies_open(struct buddies *b, const char *path) {
    DWORD got = 0;
    HANDLE file;
    int i;
    memset(b, 0, sizeof *b);
    lstrcpyn(b->path, path, sizeof b->path);
    b->open = TRUE;
    file = CreateFile(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        b->first = GetLastError() == ERROR_FILE_NOT_FOUND; /* any other reason: nobody counts */
        return;
    }
    if (!ReadFile(file, b->row, sizeof b->row, &got, NULL)) got = 0;
    CloseHandle(file);
    b->count = got / sizeof *b->row;
    for (i = 0; i < b->count; i++) b->row[i].name[BUDDY_NAME - 1] = 0, b->row[i].gone = 0;
}

static struct buddy *find(struct buddies *b, WORD group, WORD number) {
    int i;
    for (i = 0; i < b->count; i++) if (b->row[i].group == group && b->row[i].number == number) return &b->row[i];
    return NULL;
}

void buddies_list(struct buddies *b, BYTE type, const BYTE *data, size_t size) {
    const BYTE *end = data + size;
    char name[BUDDY_NAME];
    struct buddy *found;
    size_t length, i, n;
    WORD group, number, kind;
    int k;
    if (!b->open) return;
    if (type == 6) {
        if (size < 3) return;
        data += 3; /* version, count[2]; a time follows the last one */
        for (k = 0; k < b->count; k++) b->row[k].gone = 1;
    }
    while (end - data >= 10) {
        length = data[0] << 8 | data[1];
        if ((size_t)(end - data) < 10 + length) break;
        memset(name, 0, sizeof name);
        for (i = n = 0; i < length && n < BUDDY_NAME - 1; i++)
            if (data[2 + i] != ' ') name[n++] = data[2 + i] >= 'A' && data[2 + i] <= 'Z' ? data[2 + i] + 32 : data[2 + i];
        data += 2 + length;
        group = data[0] << 8 | data[1], number = data[2] << 8 | data[3], kind = data[4] << 8 | data[5];
        length = data[6] << 8 | data[7];
        data += 8;
        if (length > (size_t)(end - data)) break;
        data += length;
        if (kind || !*name) continue; /* 0: a buddy */
        found = find(b, group, number);
        if (type == 10) {
            if (found) *found = b->row[--b->count];
        } else if (type == 6 && !b->first) {
            if (found && !lstrcmp(found->name, name)) found->gone = 0;
        } else if (found || (type != 9 && b->count < MAX_BUDDIES)) {
            if (!found) found = &b->row[b->count++];
            memset(found, 0, sizeof *found);
            found->group = group, found->number = number;
            lstrcpy(found->name, name);
        }
    }
    if (type != 6 || b->first) save(b);
    b->first = FALSE;
}

BOOL buddies_has(const struct buddies *b, const char *name) {
    int i;
    if (lstrcmp(name, BOT)) for (i = 0; i < b->count; i++) if (!b->row[i].gone && !lstrcmp(b->row[i].name, name)) return TRUE;
    return FALSE;
}
