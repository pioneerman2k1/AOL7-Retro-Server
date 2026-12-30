/* The relay on the old PC itself: AOL connects to this program, which passes everything on to
 * the server over TLS 1.3 (secure.c). Mail and instant messages are locked for their receivers on the way (mail98.c). It ends together with AOL.
 */
#include <windows.h>
#include "picotls.h"
#include "secure.h"
#include "mail98.h"
#include "relay98.h"
#include "words.h"

#ifndef LOCAL_PORT /* the tests use others */
#define LOCAL_PORT 5190
#endif
#define VISITS 4          /* connections at once; AOL uses one */
#define START_WAIT 180    /* seconds for AOL's window to appear */
#define END_WAIT 5        /* seconds without it before this program ends too */
#define OPEN_WAIT 15      /* seconds for the program of an AOL that was just closed to end */

static struct visit { SOCKET near_side; struct secure far_side; struct mail *mail; } visits[VISITS];
static char problem[400];

static SOCKET dial(const char *address, u_short port) {
    struct sockaddr_in to;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    to.sin_addr.s_addr = inet_addr(address);
    if (s != INVALID_SOCKET && !connect(s, (struct sockaddr *)&to, sizeof to)) return s;
    closesocket(s);
    return INVALID_SOCKET;
}

static BOOL to_aol(void *visit, const BYTE *data, size_t size) {
    SOCKET s = ((struct visit *)visit)->near_side;
    int done;
    for (; size; data += done, size -= done) if ((done = send(s, (const char *)data, size, 0)) <= 0) return FALSE;
    return TRUE;
}

static void hang_up(struct visit *v) {
    if (!v->near_side) return;
    closesocket(v->near_side);
    secure_end(&v->far_side);
    mail_end(v->mail);
    v->mail = NULL;
    v->near_side = 0;
}

/* The server or the network is gone. AOL would sit there forever. */
static void lost(struct visit *v) {
    if (v->mail && mail_lost(v->mail))
        lstrcpy(problem, tr("The connection to the server was lost, so AOL was signed off. Try again in a few minutes."));
    hang_up(v);
}

static BOOL from_aol(struct visit *v, const BYTE *data, size_t size) {
    return v->mail ? mail_from_aol(v->mail, data, size) : secure_write(&v->far_side, data, size);
}

static BOOL from_server(struct visit *v, const BYTE *data, size_t size) {
    return v->mail ? secure_read(&v->far_side, data, size, mail_from_server, v->mail) : secure_read(&v->far_side, data, size, to_aol, v);
}

/* AOL called: call the server. */
static void answer(SOCKET from, const char *folder, const char *address, const BYTE *cert, size_t cert_size) {
    static BOOL warned;
    struct visit *v = visits;
    SOCKET s;
    while (v < visits + VISITS && v->near_side) v++;
    if (from == INVALID_SOCKET) return;
    if (v == visits + VISITS || (s = dial(address, SECURE_PORT)) == INVALID_SOCKET) {
        closesocket(from);
        return;
    }
    v->near_side = from;
    memcpy(v->far_side.cert, cert, cert_size);
    v->far_side.cert_size = cert_size;
    if (!secure_start(&v->far_side, s)) {
        if (v->far_side.wrong_server)
            wsprintf(problem, tr("The server at %s is not the one you have a certificate for. Somebody may be posing as it, or its owner "
                     "made a new certificate.\n\nNothing was sent. Ask the server's owner."), address);
        hang_up(v);
        return;
    }
    if (!v->far_side.locks_mail && !warned) {
        warned = TRUE;
        lstrcpy(problem, tr("This server is too old for encrypted messages. Your connection is encrypted, but the server's owner can read your mail and instant messages."));
    }
    if (v->far_side.locks_mail && !(v->mail = mail_new(&v->far_side, folder, to_aol, v))) hang_up(v);
    else if (v->far_side.early_size && !from_server(v, v->far_side.early, v->far_side.early_size)) hang_up(v);
}

BOOL relay_certificate(const char *path, BYTE *cert, size_t *size) {
    char text[8192];
    DWORD got = 0;
    HANDLE file = CreateFile(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    ReadFile(file, text, sizeof text - 1, &got, NULL);
    CloseHandle(file);
    text[got] = 0;
    return (*size = secure_certificate(text, cert, MAX_CERT)) > 0;
}

SOCKET relay_open(void) {
    WSADATA started;
    struct sockaddr_in here;
    DWORD begun = GetTickCount();
    SOCKET s;
    if (WSAStartup(0x101, &started)) return INVALID_SOCKET;
    memset(&here, 0, sizeof here);
    here.sin_family = AF_INET;
    here.sin_port = htons(LOCAL_PORT);
    here.sin_addr.s_addr = htonl(INADDR_LOOPBACK); /* nobody else can connect */
    for (;;) {
        s = socket(AF_INET, SOCK_STREAM, 0);
        if (!bind(s, (struct sockaddr *)&here, sizeof here) && !listen(s, VISITS)) return s;
        closesocket(s);
        if (GetTickCount() - begun > OPEN_WAIT * 1000) return INVALID_SOCKET;
        Sleep(250);
    }
}

void relay_run(SOCKET listener, const char *folder, const char *address, const BYTE *cert, size_t cert_size) {
    static BYTE data[8192];
    DWORD started = GetTickCount(), seen = 0, now;
    BOOL appeared = FALSE;
    struct visit *v;
    struct timeval wait;
    fd_set ready;
    int size;
    for (;;) {
        FD_ZERO(&ready);
        FD_SET(listener, &ready);
        for (v = visits; v < visits + VISITS; v++) if (v->near_side) {
            FD_SET(v->near_side, &ready);
            FD_SET(v->far_side.socket, &ready);
        }
        wait.tv_sec = 1, wait.tv_usec = 0;
        if (select(0, &ready, NULL, NULL, &wait) == SOCKET_ERROR) FD_ZERO(&ready);
        for (v = visits; v < visits + VISITS; v++) {
            if (v->near_side && FD_ISSET(v->near_side, &ready)) {
                size = recv(v->near_side, (char *)data, sizeof data, 0);
                if (size <= 0) { hang_up(v); continue; }
                if (!from_aol(v, data, size)) { lost(v); continue; }
                secure_stir(NULL, 0);
            }
            if (v->near_side && FD_ISSET(v->far_side.socket, &ready)) {
                size = recv(v->far_side.socket, (char *)data, sizeof data, 0);
                if (size <= 0 || !from_server(v, data, size)) lost(v);
            } else if (v->near_side && v->mail && mail_silent(v->mail)) lost(v);
        }
        if (FD_ISSET(listener, &ready)) answer(accept(listener, NULL, NULL), folder, address, cert, cert_size);
        if (*problem) {
#ifndef TEST
            MessageBox(NULL, problem, "Start AOL", MB_ICONEXCLAMATION | MB_SETFOREGROUND);
#endif
            *problem = 0;
        }
        now = GetTickCount();
        if (FindWindow("AOL Frame25", NULL)) appeared = TRUE, seen = now;
        else if (appeared ? now - seen > END_WAIT * 1000 : now - started > START_WAIT * 1000) break;
    }
    for (v = visits; v < visits + VISITS; v++) hang_up(v);
}
