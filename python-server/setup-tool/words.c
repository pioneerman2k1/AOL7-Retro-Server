/* What this program says in German. German is looked up by the English text, as german.py does on the server; what is
 * not here stays English. test_words.py checks that nothing is missing and that the places in formats agree.
 *
 * Reasons why something was not sent go to the server in English: it shows them in the language of the member's AOL.
 *
 * TODO: these texts should be reviewed by a native speaker.
 */
#include "words.h"

/* Written in UTF-8. AOL and Windows 98 want one byte per letter, see speak_german. */
static struct { const char *english, *german; } WORDS[] = {
    /* the window */
    {"AOL 7.0 private server setup", "AOL 7.0 für einen privaten Server einrichten"},
    {"&AOL folder:", "&AOL-Ordner:"},
    {"&Browse...", "&Durchsuchen"},
    {"Ser&ver address:", "Ser&veradresse:"},
    {"A&dd", "&Hinzufügen"},
    {"Tried in this order:", "Reihenfolge:"},
    {"U&p", "Nach &oben"},
    {"Do&wn", "Nach &unten"},
    {"&Remove", "&Entfernen"},
    {"Encrypted if the server's certificate is beside this program.", "Verschlüsselt, wenn das Zertifikat des Servers neben diesem Programm liegt."},
    {"Dial-up &modem sounds (adds 20 seconds)", "&Modemgeräusche beim Anmelden (20 Sekunden länger)"},
    {"&Set up", "Ein&richten"},
    {"&Undo", "Rück&gängig"},
    {"Close", "Schließen"},
    {"Close AOL, then click Set up.", "Schließen Sie AOL und klicken Sie dann auf \"Einrichten\"."},
    {"Close AOL, type the server's address, and click Set up.", "Schließen Sie AOL, geben Sie die Adresse des Servers ein und klicken Sie auf \"Einrichten\"."},
    {"AOL 7.0 was not found. Install it first, or click Browse to choose its folder.",
     "AOL 7.0 wurde nicht gefunden. Installieren Sie es zuerst, oder klicken Sie auf \"Durchsuchen\", um den Ordner auszuwählen."},
    {"Type the server's address as four numbers with dots, such as 192.0.2.10. Ask the server's owner for it.",
     "Geben Sie die Adresse des Servers als vier Zahlen mit Punkten ein, zum Beispiel 192.0.2.10. Sie erfahren sie vom Betreiber des Servers."},
    {"The list is full. Remove a server first.", "Die Liste ist voll. Entfernen Sie zuerst einen Server."},
    {"Type the address of a server first. Ask the server's owner for it.",
     "Geben Sie zuerst die Adresse eines Servers ein. Sie erfahren sie vom Betreiber des Servers."},
    {"Checking server %d of %d: %s", "Server %d von %d wird geprüft: %s"},

    /* what went wrong */
    {"Choose the folder AOL 7.0 is installed in.", "Wählen Sie den Ordner aus, in dem AOL 7.0 installiert ist."},
    {"AOL 7.0 was not found in that folder.", "AOL 7.0 wurde in diesem Ordner nicht gefunden."},
    {"AOL's file cannot be changed. Close AOL and try again.",
     "Die Datei von AOL kann nicht geändert werden. Schließen Sie AOL und versuchen Sie es noch einmal."},
    {"AOL's file cannot be read.", "Die Datei von AOL kann nicht gelesen werden."},
    {"This version of AOL is not supported.", "Diese Version von AOL wird nicht unterstützt."},
    {"AOL's file cannot be changed. Is the disk full or write-protected?",
     "Die Datei von AOL kann nicht geändert werden. Ist der Datenträger voll oder schreibgeschützt?"},
    {"The hosts file cannot be changed. On newer Windows, right-click this program and choose Run as administrator.",
     "Die Datei hosts kann nicht geändert werden. Klicken Sie in neueren Windows-Versionen mit der rechten Maustaste auf dieses Programm und "
     "wählen Sie \"Als Administrator ausführen\"."},
    {"The hosts file cannot be read.", "Die Datei hosts kann nicht gelesen werden."},
    {"There is not enough memory.", "Es ist nicht genug Speicher frei."},
    {"The hosts file cannot be written. Is the disk full?", "Die Datei hosts kann nicht geschrieben werden. Ist der Datenträger voll?"},
    {"%s\r\n\r\nNothing was changed.", "%s\r\n\r\nEs wurde nichts geändert."},
    {"The server's certificate (the .crt file next to this program) cannot be used. Ask the server's owner for a new copy.\r\n\r\n"
     "AOL itself was prepared, but not pointed at the server.",
     "Das Zertifikat des Servers (die .crt-Datei neben diesem Programm) ist nicht verwendbar. Bitten Sie den Betreiber des Servers um eine "
     "neue Kopie.\r\n\r\nAOL selbst wurde vorbereitet, aber noch nicht auf den Server eingestellt."},
    {"%s\r\n\r\nOnly half done: AOL itself was restored.", "%s\r\n\r\nNur halb fertig: AOL selbst wurde wiederhergestellt."},
    {"%s\r\n\r\nOnly half done: AOL itself was prepared.", "%s\r\n\r\nNur halb fertig: AOL selbst wurde vorbereitet."},
    {"The name of a folder is too long.", "Der Name eines Ordners ist zu lang."},
    {"The list of servers cannot be written. Is the disk full?", "Die Liste der Server kann nicht geschrieben werden. Ist der Datenträger voll?"},
    {"The program that finds a server cannot be copied to AOL's folder.",
     "Das Programm, das einen Server sucht, kann nicht in den AOL-Ordner kopiert werden."},
    {"The Start AOL shortcut could not be made.", "Die Verknüpfung \"Start AOL\" konnte nicht angelegt werden."},
    {"AOL's files cannot be changed. Close AOL and try again.",
     "Die Dateien von AOL können nicht geändert werden. Schließen Sie AOL und versuchen Sie es noch einmal."},
    {"The name of AOL's folder is too long.", "Der Name des AOL-Ordners ist zu lang."},
    {"AOL's connection files were not found.", "Die Verbindungsdateien von AOL wurden nicht gefunden."},
    {"AOL's folder must be on a drive, such as C:.", "Der AOL-Ordner muss auf einem Laufwerk liegen, zum Beispiel C:."},
    {"This AOL's connection files are different from the known ones.",
     "Die Verbindungsdateien dieser AOL-Version unterscheiden sich von den bekannten."},
    {"The sound cannot be written. Is the disk full?", "Die Klangdatei kann nicht geschrieben werden. Ist der Datenträger voll?"},

    /* what was done */
    {"Undone. AOL is as it was before.", "Rückgängig gemacht. AOL ist wieder wie vorher."},
    {"Undone, except for the dial-up sounds. %s", "Rückgängig gemacht, bis auf die Modemgeräusche. %s"},
    {"\r\n\r\nSome of AOL's own icons could not be put back. They are in the folder aol7icons in AOL's folder.",
     "\r\n\r\nEinige Symbole von AOL konnten nicht wiederhergestellt werden. Sie sind im Ordner aol7icons im AOL-Ordner."},
    {"AOL is ready, but none of the servers answers right now.", "AOL ist bereit, aber zurzeit antwortet keiner der Server."},
    {"AOL is ready, but the server does not answer right now. Check the address, and that the server is running.",
     "AOL ist bereit, aber der Server antwortet zurzeit nicht. Prüfen Sie die Adresse und ob der Server läuft."},
    {"AOL is ready. Server %d (%s) is the first that answers.", "AOL ist bereit. Server %d (%s) antwortet als erster in Ihrer Liste."},
    {"AOL is ready, and the server answers.", "AOL ist bereit, und der Server antwortet."},
    {"\r\n\r\nEncrypted: everything is encrypted on this computer before it leaves.",
     "\r\n\r\nVerschlüsselt: Alles wird auf diesem Computer verschlüsselt, bevor es ihn verlässt."},
    {"\r\n\r\nSome of these servers are NOT encrypted: their certificate is missing.",
     "\r\n\r\nEinige dieser Server sind NICHT verschlüsselt: Ihr Zertifikat fehlt."},
    {"\r\n\r\nNOT encrypted: use this only on a network you trust, or ask the server's owner for the certificate.",
     "\r\n\r\nNICHT verschlüsselt: Verwenden Sie dies nur in einem Netzwerk, dem Sie vertrauen, oder bitten Sie den Betreiber des Servers um das "
     "Zertifikat."},
    {"\r\n\r\nAOL cannot connect yet. ", "\r\n\r\nAOL kann noch keine Verbindung herstellen. "},
    {"\r\n\r\nOnly one server will be used. ", "\r\n\r\nEs wird nur ein Server verwendet. "},
    {"\r\n\r\nAlways use Start AOL on the desktop: it does the encryption.",
     "\r\n\r\nVerwenden Sie immer \"Start AOL\" auf dem Desktop: Es übernimmt die Verschlüsselung."},
    {"\r\n\r\nFrom now on, use Start AOL on the desktop: it picks the first server in your list that answers. You need an account on each of them.",
     "\r\n\r\nVerwenden Sie ab jetzt \"Start AOL\" auf dem Desktop: Es nimmt den ersten Server in Ihrer Liste, der antwortet. "
     "Sie brauchen auf jedem davon ein Konto."},
    {"\r\n\r\nStart AOL also replaces AOL's own icons on the desktop and in the Start menu. The one beside the clock is gone after the next "
     "restart. Undo brings them back.",
     "\r\n\r\n\"Start AOL\" ersetzt auch die Symbole von AOL auf dem Desktop und im Startmenü. Das Symbol neben der Uhr verschwindet nach dem "
     "nächsten Neustart. \"Rückgängig\" bringt sie zurück."},
    {"\r\n\r\nSome of AOL's own icons could not be replaced. Do not use them.",
     "\r\n\r\nEinige Symbole von AOL konnten nicht ersetzt werden. Verwenden Sie diese nicht."},
    {"\r\n\r\nIn AOL, choose Existing Member and ISP/LAN Connection, then Sign On. No such location in the list? Click Setup, Expert Setup, and "
     "choose TCP/IP.",
     "\r\n\r\nWählen Sie in AOL \"Bereits Mitglied\" und als Standort \"ISP/LAN-Verbindung\" und klicken Sie auf \"Anmelden\". "
     "Fehlt dieser Standort in der Liste? Klicken Sie auf \"Einstellungen\" und \"Profi-Einstellungen\" und wählen Sie TCP/IP."},
    {"\r\n\r\nThe dial-up sounds were not changed. ", "\r\n\r\nDie Modemgeräusche wurden nicht geändert. "},
    {"\r\n\r\nThis version of AOL was not tried with the server yet. Please report whether it works.",
     "\r\n\r\nDiese Version von AOL wurde mit dem Server noch nicht ausprobiert. Bitte berichten Sie, ob sie funktioniert."},

    /* Start AOL */
    {"None of your servers answers right now. Start AOL anyway?", "Zurzeit antwortet keiner Ihrer Server. AOL trotzdem starten?"},
    {"Your list of servers cannot be read. Run aol7patch again.\n\nStart AOL anyway?",
     "Die Liste Ihrer Server kann nicht gelesen werden. Führen Sie aol7patch noch einmal aus.\n\nAOL trotzdem starten?"},
    {"The server's certificate cannot be read. Run aol7patch again.",
     "Das Zertifikat des Servers kann nicht gelesen werden. Führen Sie aol7patch noch einmal aus."},
    {"The encryption could not be started. Restart the computer and try again.",
     "Die Verschlüsselung konnte nicht gestartet werden. Starten Sie den Computer neu und versuchen Sie es noch einmal."},
    {"%s does not answer, so AOL will use %s, number %d in your list.\n\nSign on with your account there.",
     "%s antwortet nicht. AOL verwendet daher %s, Nummer %d in Ihrer Liste.\n\nMelden Sie sich mit Ihrem dortigen Konto an."},
    {"AOL could not be started.", "AOL konnte nicht gestartet werden."},
    {"The connection to the server was lost, so AOL was signed off. Try again in a few minutes.",
     "Die Verbindung zum Server wurde unterbrochen, daher wurde AOL abgemeldet. Versuchen Sie es in ein paar Minuten noch einmal."},
    {"The server at %s is not the one you have a certificate for. Somebody may be posing as it, or its owner made a new certificate.\n\n"
     "Nothing was sent. Ask the server's owner.",
     "Der Server unter %s passt nicht zu Ihrem Zertifikat. Vielleicht gibt sich jemand als dieser Server aus, oder der Betreiber hat ein neues "
     "Zertifikat erstellt.\n\nEs wurde nichts gesendet. Fragen Sie den Betreiber des Servers."},
    {"This server is too old for encrypted messages. Your connection is encrypted, but the server's owner can read your mail and instant messages.",
     "Dieser Server ist zu alt für verschlüsselte Nachrichten. Ihre Verbindung ist verschlüsselt, aber der Betreiber des Servers kann Ihre eMails "
     "und Telegramme lesen."},

    /* mail and keys */
    {"AOL 7.0 encryption", "AOL 7.0 Verschlüsselung"},
    {"Compare these codes by phone or in person. If both PCs show the same code for a person,\r\n"
     "nobody can read or fake what you send each other.\r\n\r\n%-18s%s   (you)\r\n\r\n",
     "Vergleichen Sie diese Codes am Telefon oder persönlich. Wenn beide PCs für eine Person\r\n"
     "denselben Code zeigen, kann niemand mitlesen oder fälschen, was Sie einander schicken.\r\n\r\n%-18s%s   (Sie)\r\n\r\n"},
    {"The key for your encrypted mail cannot be saved in AOL's folder, so mail will not work. Is the disk full?",
     "Der Schlüssel für Ihre verschlüsselten eMails kann nicht im AOL-Ordner gespeichert werden. eMails funktionieren daher nicht. "
     "Ist der Datenträger voll?"},
    {"The key for your encrypted mail (in the folder mailkeys) is damaged, so mail will not work. Put back your copy of it.",
     "Der Schlüssel für Ihre verschlüsselten eMails (im Ordner mailkeys) ist beschädigt. eMails funktionieren daher nicht. "
     "Ersetzen Sie ihn durch Ihre Sicherungskopie."},
    {"The key of %s has changed. That happens when they reinstall AOL or move to another computer without their key, "
     "but it can also mean that somebody is trying to read what you write.\n\nOld code: %s\nNew code: %s\n\n"
     "Ask them in person or by phone for their code (the file codes.txt in the folder mailkeys).\n\nDo you trust the new key?",
     "Der Schlüssel von %s hat sich geändert. Das passiert, wenn jemand AOL neu installiert oder ohne den Schlüssel auf einen anderen Computer "
     "umzieht. Es kann aber auch bedeuten, dass jemand versucht mitzulesen, was Sie schreiben.\n\nAlter Code: %s\nNeuer Code: %s\n\n"
     "Fragen Sie persönlich oder am Telefon nach dem Code (in der Datei codes.txt im Ordner mailkeys).\n\nVertrauen Sie dem neuen Schlüssel?"},
    {"The file was changed on its way and is not safe to open. Delete what was downloaded.",
     "Die Datei wurde unterwegs verändert und ist nicht sicher. Öffnen Sie sie nicht und löschen Sie, was heruntergeladen wurde."},
    {"(Locked with another key)", "(Mit anderem Schlüssel verschlüsselt)"},
    {"(No Subject)", "(Kein Thema)"},
    {"(cannot be opened)", "(kann nicht geöffnet werden)"},
    {"<B>[Warning: this was not locked with the key you know of this sender. It may be from somebody else.]</B><BR><BR>",
     "<B>[Achtung: Diese eMail wurde nicht mit dem Schlüssel verschlüsselt, den Sie von diesem Absender kennen. Sie kann von jemand anderem "
     "stammen.]</B><BR><BR>"},
    {"This message is locked with a key that is not on this computer, or it was damaged. Keys are in the folder mailkeys in AOL's folder.",
     "Diese eMail wurde mit einem Schlüssel verschlüsselt, der nicht auf diesem Computer ist, oder sie wurde beschädigt. Die Schlüssel sind im "
     "Ordner mailkeys im AOL-Ordner."},
    {"<B>[Warning: the subject above was not encrypted with this message. The server may have changed it.]</B><BR><BR>",
     "<B>[Achtung: Das Thema oben wurde nicht mit dieser eMail verschlüsselt. Der Server hat es vielleicht geändert.]</B><BR><BR>"},
    {"<B>[Warning: a file belongs to this message, but the server did not deliver it.]</B><BR><BR>",
     "<B>[Achtung: Zu dieser eMail gehört eine Datei, aber der Server hat sie nicht geliefert.]</B><BR><BR>"},
    {"<BR><BR><B>[Part of this message is missing. The server may have left it out.]</B>",
     "<BR><BR><B>[Ein Teil dieser eMail fehlt. Der Server hat ihn vielleicht weggelassen.]</B>"},
    {"<BR><BR><B>[The rest of this message is missing. The server may have left it out.]</B>",
     "<BR><BR><B>[Der Rest dieser eMail fehlt. Der Server hat ihn vielleicht weggelassen.]</B>"},
    {"<BR><BR><B>[Text that was not encrypted was left out here.]</B>", "<BR><BR><B>[Hier wurde unverschlüsselter Text weggelassen.]</B>"},
    {"<B>[Not encrypted: the owner of the server can read this message.]</B><BR><BR>",
     "<B>[Nicht verschlüsselt: Der Betreiber des Servers kann diese eMail lesen.]</B><BR><BR>"},

    /* chat rooms */
    {"This room is encrypted. Only the people in the list can read what is said here.",
     "Dieser Raum ist verschlüsselt. Nur die Personen in der Liste können lesen, was hier gesagt wird."},
    {"This room is not encrypted. The owner of the server can read what is said here.",
     "Dieser Raum ist nicht verschlüsselt. Der Betreiber des Servers kann lesen, was hier gesagt wird."},
    {"[This line could not be decrypted.]", "[Diese Zeile konnte nicht entschlüsselt werden.]"},
    {"[A line that was not encrypted was left out.]", "[Eine unverschlüsselte Zeile wurde weggelassen.]"},

    /* instant messages; these fill a given size, and the second has to have the size of the first */
    {"[This message could not be unlocked.]", "[Nachricht nicht entschlüsselbar]"},
    {"<B>[Not encrypted]</B> ", "<B>Unverschlüsselt </B>"},
    {"[This away message could not be unlocked.]", "[Nachricht nicht entschlüsselbar]"},
    {"[Not unlocked]", "[Verschlüsselt]"},
    {"Away. Only people on this member's Buddy List can read the message.", "Abwesend. Nur wer auf der Buddy-Liste steht, kann den Text lesen."},
    {"Away", "Abwesend"},
};
#define COUNT (sizeof WORDS / sizeof *WORDS)

static BOOL german;

/* From UTF-8 to Latin-1, which is shorter. */
static void narrow(BYTE *to, const BYTE *from) {
    for (; *from; from++) {
        if (*from < 0x80) *to++ = *from;
        else if (from[1]) *to++ = (BYTE)(from[0] << 6 | (from[1] & 0x3F)), from++;
    }
    *to = 0;
}

void speak_german(BOOL yes) {
    static BOOL ready;
    size_t i;
    char *text;
    for (i = 0; yes && !ready && i < COUNT; i++) {
        if (!(text = GlobalAlloc(GPTR, lstrlen(WORDS[i].german) + 1))) return; /* so English stays */
        narrow((BYTE *)text, (const BYTE *)WORDS[i].german);
        WORDS[i].german = text;
    }
    if (yes) ready = TRUE;
    german = yes;
}

static BOOL equal(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}

const char *tr(const char *english) {
    size_t i;
    for (i = 0; german && i < COUNT; i++) if (equal(WORDS[i].english, english)) return WORDS[i].german;
    return english;
}
