/* The "Dial-up sounds" option: AOL's network sign-on acts out a phone call first.
 *
 * csl\\tcp.csl is the script AOL follows to connect. Ours shows the dialing steps, waits
 * for the sound and then connects as before. Scripts cannot play sounds, so tool\\csl.cct,
 * which runs them, gets a small section of code: the TITLE command, which does nothing
 * by itself, now plays its text if that is the path of a file. Stopping a script stops
 * the sound. Undo puts both files back byte for byte.
 */

/* csl.cct is the same program in every AOL 7.0 seen (4114.540 and 4114.566, and a US build
   of December 2001); only dates and build paths differ. So fixed positions are safe once
   the code and data are recognized. The German one has the same program and a script with a German title. The section headers make position and address equal. */
#define CSL_SIZE_MIN 0x8000
#define CSL_SIZE_MAX 0x9000
#define CSL_BASE 0x6AD00000
#define CSL_SECTIONS 0xE6      /* how many */
#define CSL_IMAGE_SIZE 0x130
#define CSL_IMPORTS 0x160      /* address and size of the list of libraries */
#define CSL_NEW_HEADER 0x2A0   /* room for a sixth section header */
#define CSL_STOP 0x1210        /* pointer to the code for "stop the script" */
#define CSL_TITLE 0x50F4       /* pointer to the code for TITLE */
#define NEW_ADDRESS 0xA000     /* our section, once loaded */
#define NEW_SIZE 0x1000
#define NEW_KEPT 0xF0          /* in it: the file's original size */
#define NEW_PLAY 0x100
#define NEW_STOP 0x180
API DWORD csl_code_crc = 0xEB28CB8B, csl_data_crc = 0x0D12FB0E;

/* TITLE: if the current line has a quoted text with ":" second, sndPlaySound(text,
   SND_ASYNC | SND_NODEFAULT). Then on to the original code at 24A0. The assembly:

   pushad / call $+5 / pop ebx / sub ebx,106h        ebx = start of our section
   mov esi,[ebx-3884h] / test esi,esi / jz done      the script line
   find: lodsb / test al,al / jz done / cmp al,'"' / jne find
   cmp byte [esi+1],':' / jne done
   lea edi,[ebx+200h] / push 250 / pop ecx
   copy: lodsb / cmp al,'"' / je play / test al,al / je play / stosb / loop copy
   play: mov byte [edi],0 / push 3 / lea eax,[ebx+200h] / push eax / call [ebx+98h]
   done: popad / jmp 24A0h */
static const BYTE PLAY_CODE[] = {
    0x60, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x5B, 0x81, 0xEB, 0x06, 0x01, 0x00, 0x00, 0x8B, 0xB3, 0x7C,
    0xC7, 0xFF, 0xFF, 0x85, 0xF6, 0x74, 0x39, 0xAC, 0x84, 0xC0, 0x74, 0x34, 0x3C, 0x22, 0x75, 0xF7,
    0x80, 0x7E, 0x01, 0x3A, 0x75, 0x2A, 0x8D, 0xBB, 0x00, 0x02, 0x00, 0x00, 0x68, 0xFA, 0x00, 0x00,
    0x00, 0x59, 0xAC, 0x3C, 0x22, 0x74, 0x07, 0x84, 0xC0, 0x74, 0x03, 0xAA, 0xE2, 0xF4, 0xC6, 0x07,
    0x00, 0x6A, 0x03, 0x8D, 0x83, 0x00, 0x02, 0x00, 0x00, 0x50, 0xFF, 0x93, 0x98, 0x00, 0x00, 0x00,
    0x61, 0xE9, 0x4A, 0x83, 0xFF, 0xFF,
};
/* pushad / call $+5 / pop ebx / push 0 / push 0 / call [ebx-0EEh] / popad / jmp 1166h */
static const BYTE STOP_CODE[] = {
    0x60, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x5B, 0x6A, 0x00, 0x6A, 0x00, 0xFF, 0x93, 0x12, 0xFF, 0xFF,
    0xFF, 0x61, 0xE9, 0xCF, 0x6F, 0xFF, 0xFF,
};

#define TITLE_LINE "TITLE       \"%s\"\r\n"
/* What differs between the languages of AOL. The German steps are worded as AOL's own. */
static const struct { const char *title, *dialing, *connected; } LANGUAGES[] = {
    {"Direct TCP/IP Connection", "Step 2: Dialing 555-0100...", "Connected at 33600 bps"},
    {"Direkte TCP/IP Verbindung", "Schritt 2: W\xE4hle 555-0100...", "Schritt 3: Verbunden mit 33600 bps..."},
};
static const char SCRIPT[] = /* with the title */
    "#\r\n#  TCP.CSL: connect to the service via TCP.\r\n# \r\n\r\n"
    TITLE_LINE "HARDWARE    \"TCPIP\"\r\n\r\n"
    "   EXTERN FUDGEDNS\r\n   EXTERN CONNECT AmericaOnline.aol.com 5190\r\n   SUCCESS\r\n\r\n\r\n";
#define DIAL_MARK "# Dial-up sounds, added by aol7patch.\r\n"
/* WAIT is in seconds; the sound takes 17.5. 8450 and 8455 are AOL's own texts. */
static const char DIAL_SCRIPT[] =
    DIAL_MARK
    TITLE_LINE "HARDWARE    \"TCPIP\"\r\n\r\n"
    "   PICTURE 0\r\n   MSG 8450\r\n   WAIT 1\r\n"
    "   PICTURE 4\r\n   MSG 0 \"%s\"\r\n"
    "   TITLE \"%s\\dialup.wav\"\r\n   WAIT 17\r\n"
    "   PICTURE 6\r\n   MSG 0 \"%s\"\r\n   WAIT 2\r\n   MSG 8455\r\n"
    "   EXTERN FUDGEDNS\r\n   EXTERN CONNECT AmericaOnline.aol.com 5190\r\n"
    "   PICTURE 7\r\n   SUCCESS\r\n";

static void put32(BYTE *p, DWORD value) { p[0] = (BYTE)value, p[1] = (BYTE)(value >> 8), p[2] = (BYTE)(value >> 16), p[3] = (BYTE)(value >> 24); }

static BOOL same(const BYTE *a, const char *b, DWORD size) {
    while (size && *a == (BYTE)*b) a++, b++, size--;
    return !size;
}

static BOOL csl_original(const BYTE *data, DWORD size) {
    return size >= CSL_SIZE_MIN && size <= CSL_SIZE_MAX && u32(data + 0x3C) == 0xE0 && u32(data + 0xE0) == 0x4550
        && u16(data + CSL_SECTIONS) == 5 && u32(data + CSL_IMAGE_SIZE) == NEW_ADDRESS && u32(data + CSL_IMPORTS) == 0x40FC
        && crc32(data + 0x1000, 0x3000) == csl_code_crc && crc32(data + 0x5000, 0x1000) == csl_data_crc;
}

/* Takes our section out again. Returns the original size, or "size" if it is not there. */
API DWORD csl_restore(BYTE *data, DWORD size) {
    DWORD kept;
    if (size != CSL_SIZE_MAX + NEW_SIZE || !same(data + CSL_NEW_HEADER, ".dial", 6)) return size;
    kept = u32(data + CSL_SIZE_MAX + NEW_KEPT);
    if (kept > CSL_SIZE_MAX) return size;
    data[CSL_SECTIONS] = 5;
    put32(data + CSL_IMAGE_SIZE, NEW_ADDRESS);
    put32(data + CSL_IMPORTS, 0x40FC), put32(data + CSL_IMPORTS + 4, 0x78);
    put32(data + CSL_STOP, CSL_BASE + 0x1166), put32(data + CSL_TITLE, CSL_BASE + 0x24A0);
    memset(data + CSL_NEW_HEADER, 0, 40);
    return kept;
}

/* Adds our section to an original file. "data" must have room for it. Returns the new size. */
API DWORD csl_add(BYTE *data, DWORD size) {
    BYTE *section = data + CSL_SIZE_MAX, *header = data + CSL_NEW_HEADER;
    memset(data + size, 0, CSL_SIZE_MAX + NEW_SIZE - size);
    /* the list of libraries, plus WINMM.dll with sndPlaySoundA; an empty entry ends it */
    memcpy(section, data + 0x40FC, 5 * 20);
    put32(section + 100, NEW_ADDRESS + 0x90), put32(section + 112, NEW_ADDRESS + 0xA0), put32(section + 116, NEW_ADDRESS + 0x98);
    put32(section + 0x90, NEW_ADDRESS + 0xB0), put32(section + 0x98, NEW_ADDRESS + 0xB0);
    memcpy(section + 0xA0, "WINMM.dll", 10);
    memcpy(section + 0xB2, "sndPlaySoundA", 14);
    put32(section + NEW_KEPT, size);
    memcpy(section + NEW_PLAY, PLAY_CODE, sizeof PLAY_CODE);
    memcpy(section + NEW_STOP, STOP_CODE, sizeof STOP_CODE);
    memcpy(header, ".dial", 6);
    put32(header + 8, NEW_SIZE), put32(header + 12, NEW_ADDRESS), put32(header + 16, NEW_SIZE), put32(header + 20, CSL_SIZE_MAX);
    put32(header + 36, 0xE0000060); /* code and data; run, read, write */
    data[CSL_SECTIONS] = 6;
    put32(data + CSL_IMAGE_SIZE, NEW_ADDRESS + NEW_SIZE);
    put32(data + CSL_IMPORTS, NEW_ADDRESS), put32(data + CSL_IMPORTS + 4, 7 * 20);
    put32(data + CSL_STOP, CSL_BASE + NEW_ADDRESS + NEW_STOP), put32(data + CSL_TITLE, CSL_BASE + NEW_ADDRESS + NEW_PLAY);
    return CSL_SIZE_MAX + NEW_SIZE;
}

/* The file with room behind it for our section, or NULL. */
static BYTE *load(const char *path, DWORD *size) {
    BYTE *data = NULL, *roomy = NULL;
    HANDLE file = CreateFile(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return NULL;
    data = read_all(file, size);
    CloseHandle(file);
    if (data && (roomy = GlobalAlloc(GPTR, *size + CSL_SIZE_MAX + NEW_SIZE))) memcpy(roomy, data, *size);
    if (data) GlobalFree(data);
    return roomy;
}

/* Writes the new file completely before the old one goes. */
static BOOL replace(const char *path, const void *data, DWORD size) {
    char fresh[MAX_PATH + 32];
    DWORD done = 0;
    BOOL ok;
    HANDLE file;
    lstrcpy(fresh, path);
    lstrcat(fresh, ".new");
    file = CreateFile(fresh, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ok = WriteFile(file, data, size, &done, NULL) && done == size;
    CloseHandle(file);
    if (ok && (DeleteFile(path) || GetLastError() == ERROR_FILE_NOT_FOUND) && MoveFile(fresh, path)) return TRUE;
    DeleteFile(fresh);
    return FALSE;
}

static void join(char *path, const char *folder, const char *name) {
    lstrcpy(path, folder);
    lstrcat(path, name);
}

/* Which language the script is in, ours or AOL's own; -1 if it is neither. */
static int language(const BYTE *script, DWORD size, BOOL ours) {
    char text[sizeof SCRIPT + 64];
    int i;
    for (i = 0; i < (int)(sizeof LANGUAGES / sizeof *LANGUAGES); i++) {
        wsprintf(text, ours ? DIAL_MARK TITLE_LINE : SCRIPT, LANGUAGES[i].title);
        if ((ours ? size > (DWORD)lstrlen(text) : size == (DWORD)lstrlen(text)) && same(script, text, lstrlen(text))) return i;
    }
    return -1;
}

/* TRUE if AOL in this folder has the sounds. */
API BOOL has_sounds(const char *folder) {
    char path[MAX_PATH + 32];
    BYTE *data;
    DWORD size;
    BOOL ours;
    if (!*folder || lstrlen(folder) > 200) return FALSE;
    join(path, folder, "\\csl\\tcp.csl");
    if (!(data = load(path, &size))) return FALSE;
    ours = same(data, DIAL_MARK, sizeof DIAL_MARK - 1);
    GlobalFree(data);
    return ours;
}

/* Adds the sounds, or takes them out if "wav" is NULL. NULL when done, or what went wrong. */
API const char *set_sounds(const char *folder, const void *wav, DWORD wav_size) {
    static const char CLOSED[] = "AOL's files cannot be changed. Close AOL and try again.";
    char tool[MAX_PATH + 32], script[MAX_PATH + 32], sound[MAX_PATH + 32], text[sizeof DIAL_SCRIPT + MAX_PATH + 128];
    const char *problem = NULL;
    BYTE *code = NULL, *old = NULL;
    DWORD code_size, old_size, original;
    BOOL ours;
    int lang;
    if (!*folder || lstrlen(folder) > 200) return "The name of AOL's folder is too long.";
    join(tool, folder, "\\tool\\csl.cct");
    join(script, folder, "\\csl\\tcp.csl");
    join(sound, folder, "\\dialup.wav");
    if (!(code = load(tool, &code_size)) || !(old = load(script, &old_size))) {
        problem = wav ? "AOL's connection files were not found." : NULL;
        goto end;
    }
    ours = same(old, DIAL_MARK, sizeof DIAL_MARK - 1);
    lang = language(old, old_size, ours);
    original = csl_restore(code, code_size);
    if (!wav) {
        wsprintf(text, SCRIPT, LANGUAGES[lang < 0 ? 0 : lang].title);
        if (ours && !replace(script, text, lstrlen(text))) problem = CLOSED;
        else if (original != code_size && !replace(tool, code, original)) problem = CLOSED;
        else if (ours) DeleteFile(sound);
    } else if (folder[1] != ':') {
        problem = "AOL's folder must be on a drive, such as C:.";
    } else if (!csl_original(code, original) || lang < 0) {
        problem = "This AOL's connection files are different from the known ones.";
    } else {
        wsprintf(text, DIAL_SCRIPT, LANGUAGES[lang].title, LANGUAGES[lang].dialing, folder, LANGUAGES[lang].connected);
        code_size = csl_add(code, original);
        if (!replace(sound, wav, wav_size)) problem = "The sound cannot be written. Is the disk full?";
        else if (!replace(tool, code, code_size)) problem = CLOSED;
        else if (!replace(script, text, lstrlen(text))) problem = CLOSED;
        if (problem && !ours) { /* leave nothing half done */
            set_sounds(folder, NULL, 0);
            DeleteFile(sound);
        }
    }
end:
    if (code) GlobalFree(code);
    if (old) GlobalFree(old);
    return problem;
}
