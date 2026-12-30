/* Prepares an installed AOL 7.0 for a private server, on the old PC itself.
 *
 * It does what SETUP.md describes by hand: turns off the security handshake (one byte
 * in tool\sec.cct, see patch_client.py) and points AmericaOnline.aol.com at the server
 * in the hosts file. With several servers it picks one each time AOL is started
 * (servers.c). For a server whose certificate it has, it encrypts everything (relay98.c). It can also add the sounds of dialing in (dialup.c). It speaks English or German (words.c). Undo reverses everything.
 *
 * Runs on Windows 98 and later: only old Windows calls, and no C library. See build.bat.
 */
#include <windows.h>
#include <winsock.h>
#include <shlobj.h>
#include "aol7patch.h"
#include "relay98.h"
#include "words.h"
#ifdef TEST
#include "words.c"
#endif

#define AOL_NAME "AmericaOnline.aol.com"
#define AOL_PORT 5190
#define WAIT_SECONDS 5      /* for a server to answer */
#define MAX_SERVERS 8
#define STARTER_NAME "aol7start.exe"
#define MAX_FILE (16 * 1024 * 1024)

#ifdef TEST
#define API __declspec(dllexport)
#else
#define API static
#endif

/* ---- files ---- */

/* The whole file followed by a zero byte, or NULL. Free it with GlobalFree. */
static BYTE *read_all(HANDLE file, DWORD *size) {
    DWORD got;
    BYTE *data;
    *size = GetFileSize(file, NULL);
    if (*size > MAX_FILE || !(data = GlobalAlloc(GPTR, *size + 1))) return NULL;
    if (ReadFile(file, data, *size, &got, NULL) && got == *size) return data;
    GlobalFree(data);
    return NULL;
}

static DWORD u32(const BYTE *p) { return p[0] | p[1] << 8 | p[2] << 16 | (DWORD)p[3] << 24; }
static DWORD u16(const BYTE *p) { return p[0] | p[1] << 8; }

/* ---- the security flag, found the same way as in patch_client.py ---- */

#define ANY -1
static const short READER1[] = {0x39, 0x05, ANY, ANY, ANY, ANY, 0x74, 0x0D, 0xFF, 0x74, 0x24, 0x08, 0xFF, 0x74, 0x24, 0x08,
                                0xE8, ANY, ANY, ANY, ANY, 0xC3, 0x55, 0x8B, 0xEC};
static const short READER2[] = {0x39, 0x05, ANY, ANY, ANY, ANY, 0x74, 0x09, 0xFF, 0x74, 0x24, 0x04,
                                0xE8, ANY, ANY, ANY, ANY, 0xC3, 0x56, 0x8B, 0xF1};

/* The address used by the only place that matches, or 0 if there is none or more than one. */
static DWORD reader_address(const BYTE *data, DWORD size, const short *pattern, DWORD length) {
    DWORD i, k, found = 0;
    for (i = 0; i + length <= size; i++) {
        for (k = 0; k < length && (pattern[k] == ANY || pattern[k] == data[i + k]); k++) {}
        if (k < length) continue;
        if (found) return 0;
        found = u32(data + i + 2);
    }
    return found;
}

/* The flag's position in the file, or 0 unless it is certain. */
API DWORD find_flag(const BYTE *data, DWORD size) {
    DWORD address = reader_address(data, size, READER1, sizeof READER1 / sizeof *READER1);
    DWORD pe, section, count, start, length, raw;
    if (!address || address != reader_address(data, size, READER2, sizeof READER2 / sizeof *READER2)) return 0;
    if (size < 0x40 || data[0] != 'M' || data[1] != 'Z') return 0;
    pe = u32(data + 0x3C);
    if (pe > size || size - pe < 24 + 32 || u32(data + pe) != 0x4550) return 0;
    address -= u32(data + pe + 24 + 28); /* where the program is loaded */
    section = pe + 24 + u16(data + pe + 20);
    for (count = u16(data + pe + 6); count--; section += 40) {
        if (section > size || size - section < 40) return 0;
        start = u32(data + section + 12), length = u32(data + section + 16), raw = u32(data + section + 20);
        if (address < start || address - start >= length || length - (address - start) < 4) continue;
        raw += address - start;
        return raw < size && size - raw >= 4 && u32(data + raw) <= 1 ? raw : 0;
    }
    return 0;
}

API DWORD crc32(const BYTE *data, DWORD size) {
    DWORD crc = ~0u, i;
    while (size--) {
        crc ^= *data++;
        for (i = 0; i < 8; i++) crc = crc >> 1 ^ (crc & 1 ? 0xEDB88320 : 0);
    }
    return ~crc;
}

/* 1 if this build has signed on to the server before; "data" must have the flag on. */
static BOOL tested(const BYTE *data, DWORD size) {
    DWORD crc = crc32(data, size);
    return crc == CRC_UK_540 || crc == CRC_US_566 || crc == CRC_CA_68A;
}

/* Returns NULL when done, or what went wrong. Nothing is changed then. */
API const char *patch_client(const char *folder, BOOL undo, BOOL *known) {
    char path[MAX_PATH + 16];
    const char *problem = NULL;
    HANDLE file;
    BYTE *data, value = undo ? 1 : 0;
    DWORD size, flag, done;
    if (!*folder || lstrlen(folder) >= MAX_PATH) return "Choose the folder AOL 7.0 is installed in.";
    lstrcpy(path, folder);
    lstrcat(path, "\\tool\\sec.cct");
    file = CreateFile(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        done = GetLastError();
        return done == ERROR_FILE_NOT_FOUND || done == ERROR_PATH_NOT_FOUND || done == ERROR_INVALID_NAME
            ? "AOL 7.0 was not found in that folder." : "AOL's file cannot be changed. Close AOL and try again.";
    }
    if (!(data = read_all(file, &size))) {
        problem = "AOL's file cannot be read.";
    } else if (!(flag = find_flag(data, size))) {
        problem = "This version of AOL is not supported.";
    } else {
        if (data[flag] != value && (SetFilePointer(file, flag, NULL, FILE_BEGIN) != flag
                                    || !WriteFile(file, &value, 1, &done, NULL) || done != 1))
            problem = "AOL's file cannot be changed. Is the disk full or write-protected?";
        data[flag] = 1;
        *known = tested(data, size);
    }
    if (data) GlobalFree(data);
    CloseHandle(file);
    return problem;
}

/* ---- the hosts file ---- */

static BOOL blank(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

/* Copies "a.b.c.d" without surrounding blanks or leading zeros. FALSE if it is anything else. */
API BOOL read_address(const char *text, char *address) {
    int part[4], i;
    while (blank(*text)) text++;
    for (i = 0; i < 4; i++) {
        if (*text < '0' || *text > '9') return FALSE;
        for (part[i] = 0; *text >= '0' && *text <= '9'; text++)
            if ((part[i] = part[i] * 10 + *text - '0') > 255) return FALSE;
        if (i < 3 && *text++ != '.') return FALSE;
    }
    while (blank(*text)) text++;
    if (*text || !part[0] || part[0] > 223) return FALSE; /* 0.x and 224 up are not computers */
    wsprintf(address, "%d.%d.%d.%d", part[0], part[1], part[2], part[3]);
    return TRUE;
}

static BOOL is_aol(const char *word, DWORD length) {
    char name[sizeof AOL_NAME];
    if (length != sizeof AOL_NAME - 1) return FALSE;
    lstrcpyn(name, word, sizeof name);
    return !lstrcmpi(name, AOL_NAME);
}

/* Copies one line without AOL's name; leaves the line out if it had no other name. */
static char *copy_line(char *to, const char *line, const char *end) {
    const char *p = line, *word;
    char *start = to;
    DWORD words = 0;
    BOOL found = FALSE;
    while (p < end && *p != '#') {
        if (blank(*p)) { *to++ = *p++; continue; }
        for (word = p; p < end && !blank(*p) && *p != '#'; p++) {}
        if (words && is_aol(word, (DWORD)(p - word))) { found = TRUE; continue; }
        words++;
        while (word < p) *to++ = *word++;
    }
    if (found && words < 2) return start;
    while (p < end) *to++ = *p++;
    return to;
}

/* Points AOL's name at "address", or removes it if that is NULL. Every other line stays
   as it is. Returns NULL when done, or what went wrong. */
API const char *change_hosts(const char *path, const char *address) {
    static const char FAILED[] = "The hosts file cannot be changed. On newer Windows, right-click this program and choose Run as administrator.";
    char copy[MAX_PATH + 8];
    BYTE *old = NULL;
    char *text, *to;
    const char *p, *end, *problem = NULL;
    DWORD size = 0, done, attributes = GetFileAttributes(path);
    HANDLE file = CreateFile(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file != INVALID_HANDLE_VALUE) {
        old = read_all(file, &size);
        CloseHandle(file);
        if (!old) return "The hosts file cannot be read.";
    } else if (GetLastError() != ERROR_FILE_NOT_FOUND) {
        return FAILED;
    } else if (!address) {
        return NULL; /* nothing to remove */
    }
    if (!(text = GlobalAlloc(GPTR, size + 64))) {
        if (old) GlobalFree(old);
        return "There is not enough memory.";
    }
    to = text;
    for (p = (char *)old, end = p + size; p < end;) {
        const char *line = p;
        while (p < end && *p++ != '\n') {}
        to = copy_line(to, line, p);
    }
    if (address) {
        if (to > text && to[-1] != '\n') *to++ = '\r', *to++ = '\n';
        to += wsprintf(to, "%s\t%s\r\n", address, AOL_NAME);
    }
    if (old && size == (DWORD)(to - text)) { /* nothing to write if it is right already */
        for (done = 0; done < size && old[done] == (BYTE)text[done]; done++) {}
        if (done == size) goto end;
    }
    /* Keep the first original, then write the new file under another name before replacing it. */
    if (old) {
        lstrcpy(copy, path);
        lstrcat(copy, ".old");
        CopyFile(path, copy, TRUE);
    }
    lstrcpy(copy, path);
    lstrcat(copy, ".new");
    file = CreateFile(copy, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        problem = FAILED;
    } else {
        size = (DWORD)(to - text);
        if (!WriteFile(file, text, size, &done, NULL) || done != size) problem = "The hosts file cannot be written. Is the disk full?";
        CloseHandle(file);
        if (old) SetFileAttributes(path, FILE_ATTRIBUTE_NORMAL); /* it may be read-only */
        if (!problem && !CopyFile(copy, path, FALSE)) problem = FAILED;
        if (old) SetFileAttributes(path, attributes);
        DeleteFile(copy);
    }
end:
    GlobalFree(text);
    if (old) GlobalFree(old);
    return problem;
}

#include "dialup.c"
#include "servers.c"
#include "icons.c"

/* ---- the window ---- */
#ifndef TEST

static void hosts_path(char *path) {
    if (GetVersion() & 0x80000000) { /* Windows 95, 98 and Me */
        GetWindowsDirectory(path, MAX_PATH - 32);
        lstrcat(path, "\\hosts");
    } else {
        GetSystemDirectory(path, MAX_PATH - 32);
        lstrcat(path, "\\drivers\\etc\\hosts");
    }
}

/* TRUE if something accepts connections there. */
static BOOL answers(const char *address, u_short port) {
    WSADATA started;
    SOCKET s;
    struct sockaddr_in to;
    struct timeval wait;
    fd_set ready, failed;
    u_long nonblocking = 1;
    BOOL ok;
    if (WSAStartup(0x101, &started)) return FALSE;
    s = socket(AF_INET, SOCK_STREAM, 0);
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    to.sin_addr.s_addr = inet_addr(address);
    ioctlsocket(s, FIONBIO, &nonblocking);
    connect(s, (struct sockaddr *)&to, sizeof to);
    FD_ZERO(&ready);
    FD_SET(s, &ready);
    FD_ZERO(&failed);
    FD_SET(s, &failed); /* refused: no need to wait any longer */
    wait.tv_sec = WAIT_SECONDS, wait.tv_usec = 0;
    ok = select(0, NULL, &ready, &failed, &wait) > 0 && FD_ISSET(s, &ready);
    closesocket(s);
    WSACleanup();
    return ok;
}

/* Lists every folder in Program Files that has AOL's security file. */
static void find_aol(HWND list) {
    char base[MAX_PATH], path[MAX_PATH * 2 + 16];
    DWORD size = sizeof base;
    WIN32_FIND_DATA item;
    HANDLE search;
    HKEY key;
    lstrcpy(base, "C:\\Program Files");
    if (!RegOpenKeyEx(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", 0, KEY_READ, &key)) {
        if (RegQueryValueEx(key, "ProgramFilesDir", NULL, NULL, (BYTE *)base, &size)) lstrcpy(base, "C:\\Program Files");
        RegCloseKey(key);
    }
    lstrcpy(path, base);
    lstrcat(path, "\\*");
    search = FindFirstFile(path, &item);
    if (search == INVALID_HANDLE_VALUE) return;
    do {
        DWORD folder;
        if (item.cFileName[0] == '.') continue;
        lstrcpy(path, base);
        lstrcat(path, "\\");
        lstrcat(path, item.cFileName);
        folder = lstrlen(path);
        lstrcat(path, "\\tool\\sec.cct");
        if (GetFileAttributes(path) == 0xFFFFFFFF) continue;
        path[folder] = 0;
        SendMessage(list, CB_ADDSTRING, 0, (LPARAM)path);
    } while (FindNextFile(search, &item));
    FindClose(search);
    SendMessage(list, CB_SETCURSEL, 0, 0);
}

static void say(HWND window, const char *text) {
    SetDlgItemText(window, ID_STATUS, tr(text));
    UpdateWindow(window);
}

/* The first server that answers, or -1. Tells the window which one it is trying. A server with
   a certificate in AOL's folder is only ever used encrypted. */
static int find_server(HWND window, int status, const char *folder, char list[][16], int count) {
    char text[100], path[MAX_PATH + 32];
    int i;
    for (i = 0; i < count; i++) {
        wsprintf(text, tr("Checking server %d of %d: %s"), i + 1, count, list[i]);
        SetDlgItemText(window, status, text);
        UpdateWindow(window);
        UpdateWindow(GetDlgItem(window, status));
        cert_path(path, folder, list[i]);
        if (answers(list[i], GetFileAttributes(path) != 0xFFFFFFFF ? SECURE_PORT : AOL_PORT)) return i;
    }
    return -1;
}

/* This program's path. Returns the position of its name in it. */
static char *own_path(char *path) {
    char *name = path, *p;
    GetModuleFileName(NULL, path, MAX_PATH);
    for (p = path; *p; p = CharNext(p)) if (*p == '\\') name = p + 1;
    return name;
}

/* A server's owner can give its certificate along with this program, as server.crt or, with
   several servers, <address>.crt. Copies them to AOL's folder. Returns how many servers now have
   one, or -1 if a file is no certificate. */
static int bring_certificates(const char *folder, char list[][16], int count) {
    static BYTE cert[MAX_CERT];
    char from[MAX_PATH + 32], to[MAX_PATH + 32], *name = own_path(from);
    int i, encrypted = 0;
    size_t size;
    for (i = 0; i < count; i++) {
        wsprintf(name, "%s.crt", list[i]);
        if (count == 1 && GetFileAttributes(from) == 0xFFFFFFFF) lstrcpy(name, "server.crt");
        cert_path(to, folder, list[i]);
        if (GetFileAttributes(from) != 0xFFFFFFFF) {
            if (!relay_certificate(from, cert, &size)) return -1;
            SetFileAttributes(to, FILE_ATTRIBUTE_NORMAL); /* an older copy may be read-only */
            if (!CopyFile(from, to, FALSE)) return -1;
            SetFileAttributes(to, FILE_ATTRIBUTE_NORMAL); /* files from a CD are read-only */
        }
        if (GetFileAttributes(to) != 0xFFFFFFFF) encrypted++;
    }
    return encrypted;
}

/* ---- the list of servers in the window ---- */

static int listed(HWND window, char list[][16]) {
    int i, count = (int)SendDlgItemMessage(window, ID_LIST, LB_GETCOUNT, 0, 0);
    for (i = 0; i < count; i++) SendDlgItemMessage(window, ID_LIST, LB_GETTEXT, i, (LPARAM)list[i]);
    return count;
}

static void show_servers(HWND window, char list[][16], int count, int selected) {
    int i;
    SendDlgItemMessage(window, ID_LIST, LB_RESETCONTENT, 0, 0);
    for (i = 0; i < count; i++) SendDlgItemMessage(window, ID_LIST, LB_ADDSTRING, 0, (LPARAM)list[i]);
    SendDlgItemMessage(window, ID_LIST, LB_SETCURSEL, selected, 0);
}

/* The player's own list if AOL has one, else server.txt, which a server's owner can put
   next to this program. */
static void show_saved_servers(HWND window, const char *folder) {
    char path[MAX_PATH + 32], list[MAX_SERVERS][16];
    int count = 0;
    if (*folder && lstrlen(folder) < MAX_PATH) {
        join(path, folder, SERVERS_FILE);
        count = load_servers(path, list);
    }
    if (!count) {
        lstrcpy(own_path(path), "server.txt");
        count = load_servers(path, list);
    }
    if (count) show_servers(window, list, count, 0);
}

/* Moves the typed address to the list. FALSE if it is no address or the list is full. */
static BOOL add_typed(HWND window) {
    char text[64], address[16], list[MAX_SERVERS][16];
    int i, count = listed(window, list);
    GetDlgItemText(window, ID_SERVER, text, sizeof text);
    for (i = 0; blank(text[i]); i++) {}
    if (!text[i]) return TRUE;
    if (!read_address(text, address)) {
        say(window, "Type the server's address as four numbers with dots, such as 192.0.2.10. Ask the server's owner for it.");
        SetFocus(GetDlgItem(window, ID_SERVER));
        return FALSE;
    }
    for (i = 0; i < count && lstrcmp(list[i], address); i++) {}
    if (i == MAX_SERVERS) {
        say(window, "The list is full. Remove a server first.");
        return FALSE;
    }
    if (i == count) lstrcpy(list[count++], address);
    show_servers(window, list, count, i);
    SetDlgItemText(window, ID_SERVER, "");
    return TRUE;
}

/* Moves the selected server up (-1) or down (1), or removes it (0). */
static void change_list(HWND window, int move) {
    char list[MAX_SERVERS][16], kept[16];
    int count = listed(window, list), at = (int)SendDlgItemMessage(window, ID_LIST, LB_GETCURSEL, 0, 0), i;
    if (at < 0 || at >= count) return;
    if (!move) {
        for (i = at; i < count - 1; i++) lstrcpy(list[i], list[i + 1]);
        count--;
        if (at == count) at--;
    } else if (at + move >= 0 && at + move < count) {
        lstrcpy(kept, list[at]);
        lstrcpy(list[at], list[at + move]);
        lstrcpy(list[at += move], kept);
    }
    show_servers(window, list, count, at);
}

static void browse(HWND window) {
    char path[MAX_PATH];
    BROWSEINFO ask;
    LPITEMIDLIST choice;
    memset(&ask, 0, sizeof ask);
    ask.hwndOwner = window;
    ask.pszDisplayName = path;
    ask.lpszTitle = tr("Choose the folder AOL 7.0 is installed in.");
    ask.ulFlags = BIF_RETURNONLYFSDIRS;
    choice = SHBrowseForFolder(&ask);
    if (choice && SHGetPathFromIDList(choice, path)) SetDlgItemText(window, ID_FOLDER, path);
}

/* Ticks the box for the sounds, unless the AOL in the chosen folder was set up without them. */
static void show_sounds(HWND window, const char *folder) {
    CheckDlgButton(window, ID_SOUNDS, wants_sounds(folder) ? BST_CHECKED : BST_UNCHECKED);
}

/* Adds or removes the sounds as the checkbox says. */
static const char *run_sounds(HWND window, const char *folder, BOOL undo) {
    HRSRC sound = FindResource(NULL, MAKEINTRESOURCE(ID_SOUND), RT_RCDATA);
    if (undo || IsDlgButtonChecked(window, ID_SOUNDS) != BST_CHECKED) return set_sounds(folder, NULL, 0);
    return set_sounds(folder, LockResource(LoadResource(NULL, sound)), SizeofResource(NULL, sound));
}

static BOOL special_folder(HWND window, int which, char *path) {
    LPITEMIDLIST place;
    *path = 0;
    return !SHGetSpecialFolderLocation(window, which, &place) && SHGetPathFromIDList(place, path);
}

/* Replaces AOL's shortcuts everywhere Windows has them. FALSE if one could not be replaced. */
static BOOL replace_icons(HWND window, const char *folder) {
    static const int PLACES[] = {CSIDL_DESKTOPDIRECTORY, CSIDL_STARTMENU, CSIDL_COMMON_DESKTOPDIRECTORY, CSIDL_COMMON_STARTMENU};
    char path[MAX_PATH + 64];
    BOOL ok = TRUE;
    int i;
    for (i = 0; i < (int)(sizeof PLACES / sizeof *PLACES); i++)
        if (special_folder(window, PLACES[i], path) && !replace_shortcuts(folder, path, i % 2 ? MAX_DEPTH : 0)) ok = FALSE;
    if (special_folder(window, CSIDL_APPDATA, path)) {
        lstrcat(path, "\\Microsoft\\Internet Explorer\\Quick Launch");
        if (!replace_shortcuts(folder, path, 0)) ok = FALSE;
    }
    return ok;
}

static void run(HWND window, BOOL undo) {
    char folder[MAX_PATH], hosts[MAX_PATH], program[MAX_PATH + 32], desktop[MAX_PATH] = "", list[MAX_SERVERS][16];
    static char message[3000];
    const char *problem, *silent, *unlisted;
    BOOL known = FALSE, icons = TRUE, starter;
    int count = 0, found = -1, encrypted = 0;
    GetDlgItemText(window, ID_FOLDER, folder, sizeof folder);
    if (!undo) {
        if (!add_typed(window)) return;
        if (!(count = listed(window, list))) {
            say(window, "Type the address of a server first. Ask the server's owner for it.");
            SetFocus(GetDlgItem(window, ID_SERVER));
            return;
        }
    }
    if ((problem = patch_client(folder, undo, &known))) {
        wsprintf(message, tr("%s\r\n\r\nNothing was changed."), tr(problem));
        say(window, message);
        return;
    }
    hosts_path(hosts);
    if (!undo && (encrypted = bring_certificates(folder, list, count)) < 0) {
        say(window, "The server's certificate (the .crt file next to this program) cannot be used. Ask the server's owner for a new copy.\r\n\r\n"
            "AOL itself was prepared, but not pointed at the server.");
        return;
    }
    if (!undo) {
        found = find_server(window, ID_STATUS, folder, list, count);
        cert_path(program, folder, list[found < 0 ? 0 : found]);
    }
    if ((problem = change_hosts(hosts, undo ? NULL : GetFileAttributes(program) != 0xFFFFFFFF ? "127.0.0.1" : list[found < 0 ? 0 : found]))) {
        wsprintf(message, tr(undo ? "%s\r\n\r\nOnly half done: AOL itself was restored." : "%s\r\n\r\nOnly half done: AOL itself was prepared."), tr(problem));
        say(window, message);
        return;
    }
    own_path(program);
    special_folder(window, CSIDL_DESKTOPDIRECTORY, desktop);
    starter = count > 1 || encrypted > 0;
    if (!starter) icons = restore_shortcuts(folder);
    unlisted = set_servers(folder, desktop, program, list, count, encrypted > 0);
    if (starter && !unlisted) icons = replace_icons(window, folder);
    silent = run_sounds(window, folder, undo);
    save_language(folder, !undo && IsDlgButtonChecked(window, ID_GERMAN) == BST_CHECKED); /* else Start AOL speaks English */
    show_sounds(window, folder);
    if (undo) {
        wsprintf(message, tr(silent ? "Undone, except for the dial-up sounds. %s" : "Undone. AOL is as it was before."), silent ? tr(silent) : "");
        if (!icons) lstrcat(message, tr("\r\n\r\nSome of AOL's own icons could not be put back. They are in the folder aol7icons in AOL's folder."));
        say(window, message);
        return;
    }
    if (found < 0) lstrcpy(message, tr(count > 1 ? "AOL is ready, but none of the servers answers right now." :
                           "AOL is ready, but the server does not answer right now. Check the address, and that the server is running."));
    else if (count > 1) wsprintf(message, tr("AOL is ready. Server %d (%s) is the first that answers."), found + 1, list[found]);
    else lstrcpy(message, tr("AOL is ready, and the server answers."));
    if (encrypted == count) lstrcat(message, tr("\r\n\r\nEncrypted: everything is encrypted on this computer before it leaves."));
    else lstrcat(message, tr(encrypted ? "\r\n\r\nSome of these servers are NOT encrypted: their certificate is missing."
                 : "\r\n\r\nNOT encrypted: use this only on a network you trust, or ask the server's owner for the certificate."));
    if (unlisted) lstrcat(message, tr(encrypted ? "\r\n\r\nAOL cannot connect yet. " : "\r\n\r\nOnly one server will be used. ")), lstrcat(message, tr(unlisted));
    else if (count == 1 && encrypted) lstrcat(message, tr("\r\n\r\nAlways use Start AOL on the desktop: it does the encryption."));
    else if (count > 1) lstrcat(message, tr("\r\n\r\nFrom now on, use Start AOL on the desktop: it picks the first server in your list that answers. "
                                "You need an account on each of them."));
    if (starter && !unlisted) lstrcat(message, tr(icons ? "\r\n\r\nStart AOL also replaces AOL's own icons on the desktop and in the Start menu. "
                                      "The one beside the clock is gone after the next restart. Undo brings them back."
                                      : "\r\n\r\nSome of AOL's own icons could not be replaced. Do not use them."));
    lstrcat(message, tr("\r\n\r\nIn AOL, choose Existing Member and ISP/LAN Connection, then Sign On. "
                     "No such location in the list? Click Setup, Expert Setup, and choose TCP/IP."));
    if (silent) lstrcat(message, tr("\r\n\r\nThe dial-up sounds were not changed. ")), lstrcat(message, tr(silent));
    if (!known) lstrcat(message, tr("\r\n\r\nThis version of AOL was not tried with the server yet. Please report whether it works."));
    say(window, message);
}

/* What the copy in AOL's folder does: find a server, then start AOL, and encrypt for it if it can. */
static void start_aol(void) {
    static BYTE cert[MAX_CERT];
    char folder[MAX_PATH], path[MAX_PATH + 32], hosts[MAX_PATH], list[MAX_SERVERS][16], message[400];
    const char *problem = NULL;
    SOCKET listener = INVALID_SOCKET;
    size_t size = 0;
    HWND window;
    int count, found;
    if ((window = FindWindow("AOL Frame25", NULL))) { /* already running, perhaps with its relay */
        SetForegroundWindow(window);
        return;
    }
    own_path(folder)[-1] = 0;
    speak_german(wants_german(folder));
    join(path, folder, SERVERS_FILE);
    count = load_servers(path, list);
    window = CreateDialogParam(GetModuleHandle(NULL), MAKEINTRESOURCE(ID_STARTING), NULL, NULL, 0);
    ShowWindow(window, SW_SHOW);
    found = find_server(window, ID_STATUS, folder, list, count);
    if (found < 0) {
        DestroyWindow(window);
        if (MessageBox(NULL, tr(count ? "None of your servers answers right now. Start AOL anyway?"
                       : "Your list of servers cannot be read. Run aol7patch again.\n\nStart AOL anyway?"),
                       "Start AOL", MB_YESNO | MB_ICONEXCLAMATION) != IDYES) return;
    } else {
        hosts_path(hosts);
        cert_path(path, folder, list[found]);
        if (GetFileAttributes(path) != 0xFFFFFFFF) {
            if (!relay_certificate(path, cert, &size)) problem = "The server's certificate cannot be read. Run aol7patch again.";
            else if ((listener = relay_open()) == INVALID_SOCKET) problem = "The encryption could not be started. Restart the computer and try again.";
            if (problem) { /* never go on without encryption */
                DestroyWindow(window);
                MessageBox(NULL, tr(problem), "Start AOL", MB_ICONEXCLAMATION);
                return;
            }
        }
        DestroyWindow(window);
        problem = change_hosts(hosts, size ? "127.0.0.1" : list[found]);
        if (problem) MessageBox(NULL, tr(problem), "Start AOL", MB_ICONEXCLAMATION);
        else if (found) {
            wsprintf(message, tr("%s does not answer, so AOL will use %s, number %d in your list.\n\n"
                     "Sign on with your account there."), list[0], list[found], found + 1);
            MessageBox(NULL, message, "Start AOL", MB_ICONINFORMATION);
        }
    }
    join(path, folder, "\\aol.exe");
    if ((INT_PTR)ShellExecute(NULL, "open", path, NULL, folder, SW_SHOWNORMAL) <= 32)
        MessageBox(NULL, tr("AOL could not be started."), "Start AOL", MB_ICONEXCLAMATION);
    else if (size) relay_run(listener, folder, list[found], cert, size);
}

/* The window in the language that is chosen, and what to do first. */
static void show_language(HWND window, BOOL german) {
    static const struct { int id; const char *text; } LABELS[] = {
        {ID_FOLDER_NAME, "&AOL folder:"}, {ID_BROWSE, "&Browse..."}, {ID_SERVER_NAME, "Ser&ver address:"}, {ID_ADD, "A&dd"},
        {ID_LIST_NAME, "Tried in this order:"}, {ID_UP, "U&p"}, {ID_DOWN, "Do&wn"}, {ID_REMOVE, "&Remove"},
        {ID_NOTE, "Encrypted if the server's certificate is beside this program."},
        {ID_SOUNDS, "Dial-up &modem sounds (adds 20 seconds)"}, {ID_SETUP, "&Set up"}, {ID_UNDO, "&Undo"}, {IDCANCEL, "Close"},
    };
    int i;
    speak_german(german);
    CheckRadioButton(window, ID_ENGLISH, ID_GERMAN, german ? ID_GERMAN : ID_ENGLISH);
    SetWindowText(window, tr("AOL 7.0 private server setup"));
    for (i = 0; i < (int)(sizeof LABELS / sizeof *LABELS); i++) SetDlgItemText(window, LABELS[i].id, tr(LABELS[i].text));
    say(window, SendDlgItemMessage(window, ID_FOLDER, CB_GETCOUNT, 0, 0) > 0
        ? SendDlgItemMessage(window, ID_LIST, LB_GETCOUNT, 0, 0) > 0 ? "Close AOL, then click Set up."
            : "Close AOL, type the server's address, and click Set up."
        : "AOL 7.0 was not found. Install it first, or click Browse to choose its folder.");
}

static INT_PTR CALLBACK window_event(HWND window, UINT event, WPARAM detail, LPARAM unused) {
    HCURSOR before;
    char folder[MAX_PATH];
    if (event == WM_INITDIALOG) {
        find_aol(GetDlgItem(window, ID_FOLDER));
        GetDlgItemText(window, ID_FOLDER, folder, sizeof folder);
        show_sounds(window, folder);
        show_saved_servers(window, folder);
        show_language(window, wants_german(folder));
        SetFocus(GetDlgItem(window, ID_SERVER)); /* the first language would be chosen by getting it */
        return FALSE;
    }
    if (event != WM_COMMAND) return FALSE;
    switch (LOWORD(detail)) {
    case ID_FOLDER: /* another AOL was picked from the list */
        if (HIWORD(detail) != CBN_SELCHANGE) return FALSE;
        folder[0] = 0;
        SendDlgItemMessage(window, ID_FOLDER, CB_GETLBTEXT, SendDlgItemMessage(window, ID_FOLDER, CB_GETCURSEL, 0, 0), (LPARAM)folder);
        show_sounds(window, folder);
        return TRUE;
    case ID_BROWSE:
        browse(window);
        GetDlgItemText(window, ID_FOLDER, folder, sizeof folder);
        show_sounds(window, folder);
        return TRUE;
    case ID_ENGLISH:
    case ID_GERMAN:
        show_language(window, LOWORD(detail) == ID_GERMAN);
        return TRUE;
    case ID_ADD:
        add_typed(window);
        return TRUE;
    case ID_UP:
        change_list(window, -1);
        return TRUE;
    case ID_DOWN:
        change_list(window, 1);
        return TRUE;
    case ID_REMOVE:
        change_list(window, 0);
        return TRUE;
    case ID_SETUP:
    case ID_UNDO:
        before = SetCursor(LoadCursor(NULL, IDC_WAIT));
        run(window, LOWORD(detail) == ID_UNDO);
        SetCursor(before);
        return TRUE;
    case IDCANCEL:
        EndDialog(window, 0);
        return TRUE;
    }
    return FALSE;
}

void __cdecl start(void) {
    char path[MAX_PATH];
    if (!lstrcmpi(own_path(path), STARTER_NAME)) {
        start_aol();
        ExitProcess(0);
    }
    ExitProcess((UINT)DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(ID_WINDOW), NULL, window_event, 0));
}
#endif
