#pragma once
#include <stdint.h>
namespace fipsos::ui {
// GUI receives legacy US bytes from PS/2 and boot HID. Translate physical
// punctuation once, before routing to either the terminal or Wayland.
inline bool spanish_layout;
inline bool spanish_acute_dead;

inline void reset_dead_keys() noexcept {
    spanish_acute_dead = false;
}

inline uint8_t desktop_key(uint8_t key) noexcept {
    if (!spanish_layout) { spanish_acute_dead = false; return key; }
    if (spanish_acute_dead) {
        spanish_acute_dead = false;
        switch (key) {
            case 'a': return 0xe1; case 'A': return 0xc1;
            case 'e': return 0xe9; case 'E': return 0xc9;
            case 'i': return 0xed; case 'I': return 0xcd;
            case 'o': return 0xf3; case 'O': return 0xd3;
            case 'u': return 0xfa; case 'U': return 0xda;
            case ' ': return 0xb4;
        }
    }
    switch (key) {
        case '\'': spanish_acute_dead = true; return 0;
        case ';': return 0xf1; case ':': return 0xd1;
        case '@': return '"'; case '^': return '&';
        case '&': return '/'; case '*': return '(';
        case '(': return ')'; case ')': return '=';
        case '-': return '\''; case '_': return '?';
        case '=': return 0xa1; case '+': return 0xbf;
        case '[': return 0x60; case '{': return '^';
        case ']': return '+'; case '}': return '*';
        case '\\': return 0xe7; case '|': return 0xc7;
        case '<': return ';'; case '>': return ':';
        case '/': return '-'; case '?': return '_';
        case 0x90: return '@';
        default: return key;
    }
}
}
