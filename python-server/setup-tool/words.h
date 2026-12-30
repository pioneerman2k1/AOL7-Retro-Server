/* The language of what aol7patch.exe itself says: English, or German if that was chosen in its window. */
#ifndef WORDS_H
#define WORDS_H
#include <windows.h>
void speak_german(BOOL german);
/* The German for an English text of this program, or the text itself. A format has the same places in the same order. */
const char *tr(const char *english);
#endif
