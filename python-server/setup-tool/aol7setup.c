/* Prepares an installed AOL 7.0 for a private server, on the old PC itself.
 *
 * It does what SETUP.md describes by hand: turns off the security handshake (one byte
 * in tool\sec.cct, see patch_client.py) and points AmericaOnline.aol.com at the server
 * in the hosts file. It can also add the sounds of dialing in (dialup.c). Undo reverses
 * everything.
 *
 * Runs on Windows 98 and later: only old Windows calls, and no C library. See build.bat.
 */
#include <windows.h>
#include <winsock.h>
#include <shlobj.h>
#include "aol7setup.h"

#define AOL_NAME "AmericaOnline.aol.com"
#define AOL_PORT 5190
#define WAIT_SECONDS 5
#define MAX_FILE (16 * 1024 * 1024)

#ifdef TEST
#define API __declspec(dllexport)
#else
#define API static
#endif

#ifndef TEST
/* The compiler may call these by itself. */
void *memcpy(void *to, const void *from, size_t size) {
    char *t = to; const char *f = from;
    while (size--) *t++ = *f++;
    return to;
}
void *memset(void *to, int value, size_t size) {
    char *t = to;
    while (size--) *t++ = (char)value;
    return to;
}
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
    return crc == CRC_UK_540 || crc == CRC_US_566;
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
    GlobalFree(text);
    if (old) GlobalFree(old);
    return problem;
}

#include "dialup.c"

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
static BOOL answers(const char *address) {
    WSADATA started;
    SOCKET s;
    struct sockaddr_in to;
    struct timeval wait;
    fd_set ready;
    u_long nonblocking = 1;
    BOOL ok;
    if (WSAStartup(0x101, &started)) return FALSE;
    s = socket(AF_INET, SOCK_STREAM, 0);
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons(AOL_PORT);
    to.sin_addr.s_addr = inet_addr(address);
    ioctlsocket(s, FIONBIO, &nonblocking);
    connect(s, (struct sockaddr *)&to, sizeof to);
    FD_ZERO(&ready);
    FD_SET(s, &ready);
    wait.tv_sec = WAIT_SECONDS, wait.tv_usec = 0;
    ok = select(0, NULL, &ready, NULL, &wait) == 1;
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

/* A server owner can put the address in server.txt next to this program. */
static void read_server_txt(HWND window) {
    char path[MAX_PATH + 16], text[64], address[16], *name = path, *p;
    DWORD got = 0;
    HANDLE file;
    GetModuleFileName(NULL, path, MAX_PATH);
    for (p = path; *p; p = CharNext(p)) if (*p == '\\') name = p + 1;
    lstrcpy(name, "server.txt");
    file = CreateFile(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return;
    if (!ReadFile(file, text, sizeof text - 1, &got, NULL)) got = 0;
    CloseHandle(file);
    text[got] = 0;
    if (read_address(text, address)) SetDlgItemText(window, ID_SERVER, address);
}

static void browse(HWND window) {
    char path[MAX_PATH];
    BROWSEINFO ask;
    LPITEMIDLIST choice;
    memset(&ask, 0, sizeof ask);
    ask.hwndOwner = window;
    ask.pszDisplayName = path;
    ask.lpszTitle = "Choose the folder AOL 7.0 is installed in.";
    ask.ulFlags = BIF_RETURNONLYFSDIRS;
    choice = SHBrowseForFolder(&ask);
    if (choice && SHGetPathFromIDList(choice, path)) SetDlgItemText(window, ID_FOLDER, path);
}

static void say(HWND window, const char *text) {
    SetDlgItemText(window, ID_STATUS, text);
    UpdateWindow(window);
}

/* Shows whether the AOL in the chosen folder has the sounds. */
static void show_sounds(HWND window, const char *folder) {
    CheckDlgButton(window, ID_SOUNDS, has_sounds(folder) ? BST_CHECKED : BST_UNCHECKED);
}

/* Adds or removes the sounds as the checkbox says. */
static const char *run_sounds(HWND window, const char *folder, BOOL undo) {
    HRSRC sound = FindResource(NULL, MAKEINTRESOURCE(ID_SOUND), RT_RCDATA);
    if (undo || IsDlgButtonChecked(window, ID_SOUNDS) != BST_CHECKED) return set_sounds(folder, NULL, 0);
    return set_sounds(folder, LockResource(LoadResource(NULL, sound)), SizeofResource(NULL, sound));
}

static void run(HWND window, BOOL undo) {
    char folder[MAX_PATH], text[64], address[16], hosts[MAX_PATH], message[900];
    const char *problem, *silent;
    BOOL known = FALSE;
    GetDlgItemText(window, ID_FOLDER, folder, sizeof folder);
    GetDlgItemText(window, ID_SERVER, text, sizeof text);
    if (!undo && !read_address(text, address)) {
        say(window, "Type the server's address as four numbers with dots, such as 192.0.2.10. Ask the server's owner for it.");
        SetFocus(GetDlgItem(window, ID_SERVER));
        return;
    }
    if ((problem = patch_client(folder, undo, &known))) {
        wsprintf(message, "%s\r\n\r\nNothing was changed.", problem);
        say(window, message);
        return;
    }
    hosts_path(hosts);
    if ((problem = change_hosts(hosts, undo ? NULL : address))) {
        wsprintf(message, "%s\r\n\r\nOnly half done: AOL itself was %s.", problem, undo ? "restored" : "prepared");
        say(window, message);
        return;
    }
    silent = run_sounds(window, folder, undo);
    show_sounds(window, folder);
    if (undo) {
        wsprintf(message, silent ? "Undone, except for the dial-up sounds. %s" : "Undone. AOL is as it was before.", silent);
        say(window, message);
        return;
    }
    say(window, "AOL is ready. Checking whether the server answers...");
    wsprintf(message, "AOL is ready, %s\r\n\r\nIn AOL, choose Existing Member and ISP/LAN Connection, then Sign On.%s%s%s",
             answers(address) ? "and the server answers." : "but the server does not answer right now. Check the address, and that the server is running.",
             silent ? "\r\n\r\nThe dial-up sounds were not changed. " : "", silent ? silent : "",
             known ? "" : "\r\n\r\nThis version of AOL was not tried with the server yet. Please report whether it works.");
    say(window, message);
}

static INT_PTR CALLBACK window_event(HWND window, UINT event, WPARAM detail, LPARAM unused) {
    HCURSOR before;
    char folder[MAX_PATH];
    if (event == WM_INITDIALOG) {
        find_aol(GetDlgItem(window, ID_FOLDER));
        GetDlgItemText(window, ID_FOLDER, folder, sizeof folder);
        show_sounds(window, folder);
        read_server_txt(window);
        say(window, SendDlgItemMessage(window, ID_FOLDER, CB_GETCOUNT, 0, 0) > 0
            ? GetWindowTextLength(GetDlgItem(window, ID_SERVER)) ? "Close AOL, then click Set up."
                : "Close AOL, type the server's address, and click Set up."
            : "AOL 7.0 was not found. Install it first, or click Browse to choose its folder.");
        return TRUE;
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
    ExitProcess((UINT)DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(ID_WINDOW), NULL, window_event, 0));
}
#endif
