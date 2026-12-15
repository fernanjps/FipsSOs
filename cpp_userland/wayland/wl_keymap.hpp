#pragma once
#include <stdint.h>
#include <stddef.h>

namespace fipsos::wl {

// Minimal, valid XKB v1 keymap (compatible with libxkbcommon) using evdev+8 keycodes.
inline constexpr char kFipsosXkbKeymap[] =
"xkb_keymap {\n"
"xkb_keycodes \"(unnamed)\" {\n"
"  minimum = 8;\n"
"  maximum = 255;\n"
"  <ESC>  = 9;\n"
"  <AE01> = 10; <AE02> = 11; <AE03> = 12; <AE04> = 13; <AE05> = 14;\n"
"  <AE06> = 15; <AE07> = 16; <AE08> = 17; <AE09> = 18; <AE10> = 19;\n"
"  <AE11> = 20; <AE12> = 21; <BKSP> = 22;\n"
"  <TAB>  = 23;\n"
"  <AD01> = 24; <AD02> = 25; <AD03> = 26; <AD04> = 27; <AD05> = 28;\n"
"  <AD06> = 29; <AD07> = 30; <AD08> = 31; <AD09> = 32; <AD10> = 33;\n"
"  <AD11> = 34; <AD12> = 35; <RTRN> = 36;\n"
"  <LCTL> = 37;\n"
"  <AC01> = 38; <AC02> = 39; <AC03> = 40; <AC04> = 41; <AC05> = 42;\n"
"  <AC06> = 43; <AC07> = 44; <AC08> = 45; <AC09> = 46; <AC10> = 47;\n"
"  <AC11> = 48; <TLDE> = 49; <LFSH> = 50; <BKSL> = 51;\n"
"  <AB01> = 52; <AB02> = 53; <AB03> = 54; <AB04> = 55; <AB05> = 56;\n"
"  <AB06> = 57; <AB07> = 58; <AB08> = 59; <AB09> = 60; <AB10> = 61;\n"
"  <RTSH> = 62; <LALT> = 64; <SPCE> = 65; <CAPS> = 66;\n"
"  <UP>   = 111; <LEFT> = 113; <RGHT> = 114; <DOWN> = 116;\n"
"};\n"
"xkb_types \"(unnamed)\" {\n"
"  virtual_modifiers NumLock,Alt,LevelThree;\n"
"  type \"ONE_LEVEL\" { modifiers = none; level_name[Level1] = \"Any\"; };\n"
"  type \"TWO_LEVEL\" { modifiers = Shift; map[Shift] = Level2; level_name[Level1] = \"Base\"; level_name[Level2] = \"Shift\"; };\n"
"  type \"ALPHABETIC\" { modifiers = Shift+Lock; map[Shift] = Level2; map[Lock] = Level2; level_name[Level1] = \"Base\"; level_name[Level2] = \"Caps\"; };\n"
"};\n"
"xkb_compatibility \"(unnamed)\" {\n"
"  interpret Any+AnyOf(all) { action = SetMods(modifiers=modMapMods,clearLocks); };\n"
"};\n"
"xkb_symbols \"(unnamed)\" {\n"
"  key <ESC>  { [ Escape ] };\n"
"  key <AE01> { [ 1, exclam ] };       key <AE02> { [ 2, at ] };\n"
"  key <AE03> { [ 3, numbersign ] };   key <AE04> { [ 4, dollar ] };\n"
"  key <AE05> { [ 5, percent ] };      key <AE06> { [ 6, asciicircum ] };\n"
"  key <AE07> { [ 7, ampersand ] };    key <AE08> { [ 8, asterisk ] };\n"
"  key <AE09> { [ 9, parenleft ] };    key <AE10> { [ 0, parenright ] };\n"
"  key <AE11> { [ minus, underscore ] }; key <AE12> { [ equal, plus ] };\n"
"  key <BKSP> { [ BackSpace ] };       key <TAB>  { [ Tab ] };\n"
"  key <AD01> { [ q, Q ] }; key <AD02> { [ w, W ] }; key <AD03> { [ e, E ] };\n"
"  key <AD04> { [ r, R ] }; key <AD05> { [ t, T ] }; key <AD06> { [ y, Y ] };\n"
"  key <AD07> { [ u, U ] }; key <AD08> { [ i, I ] }; key <AD09> { [ o, O ] };\n"
"  key <AD10> { [ p, P ] }; key <AD11> { [ bracketleft, braceleft ] };\n"
"  key <AD12> { [ bracketright, braceright ] }; key <RTRN> { [ Return ] };\n"
"  key <LCTL> { [ Control_L ] };\n"
"  key <AC01> { [ a, A ] }; key <AC02> { [ s, S ] }; key <AC03> { [ d, D ] };\n"
"  key <AC04> { [ f, F ] }; key <AC05> { [ g, G ] }; key <AC06> { [ h, H ] };\n"
"  key <AC07> { [ j, J ] }; key <AC08> { [ k, K ] }; key <AC09> { [ l, L ] };\n"
"  key <AC10> { [ semicolon, colon ] }; key <AC11> { [ apostrophe, quotedbl ] };\n"
"  key <TLDE> { [ grave, asciitilde ] }; key <LFSH> { [ Shift_L ] };\n"
"  key <BKSL> { [ backslash, bar ] };\n"
"  key <AB01> { [ z, Z ] }; key <AB02> { [ x, X ] }; key <AB03> { [ c, C ] };\n"
"  key <AB04> { [ v, V ] }; key <AB05> { [ b, B ] }; key <AB06> { [ n, N ] };\n"
"  key <AB07> { [ m, M ] }; key <AB08> { [ comma, less ] };\n"
"  key <AB09> { [ period, greater ] }; key <AB10> { [ slash, question ] };\n"
"  key <RTSH> { [ Shift_R ] }; key <LALT> { [ Alt_L ] };\n"
"  key <SPCE> { [ space ] };   key <CAPS> { [ Caps_Lock ] };\n"
"  key <UP>   { [ Up ] };      key <DOWN> { [ Down ] };\n"
"  key <LEFT> { [ Left ] };    key <RGHT> { [ Right ] };\n"
"  modifier_map Shift   { <LFSH>, <RTSH> };\n"
"  modifier_map Lock    { <CAPS> };\n"
"  modifier_map Control { <LCTL> };\n"
"  modifier_map Mod1    { <LALT> };\n"
"};\n"
"};\n";

constexpr uint32_t kFipsosXkbKeymapSize = static_cast<uint32_t>(sizeof(kFipsosXkbKeymap));

struct EvdevKeyMapping {
    uint32_t evdev_code;
    uint32_t mods_depressed; // bit0=Shift, bit2=Control
};

inline EvdevKeyMapping map_key_to_evdev(uint8_t key) noexcept {
    constexpr uint32_t kShift = 1U;
    constexpr uint32_t kCtrl  = 4U;
    static constexpr uint8_t kAlphaEvdev[26] = {
        30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50,
        49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44
    };
    if (key >= 'a' && key <= 'z') return {kAlphaEvdev[key - 'a'], 0U};
    if (key >= 'A' && key <= 'Z') return {kAlphaEvdev[key - 'A'], kShift};
    if (key >= '1' && key <= '9') return {static_cast<uint32_t>(2 + (key - '1')), 0U};
    if (key == '0')               return {11U, 0U};
    switch (key) {
        case 0x1BU: return {1U, 0U};   // KEY_ESC
        case '\b':
        case 0x7FU: return {14U, 0U};  // KEY_BACKSPACE
        case '\t':  return {15U, 0U};  // KEY_TAB
        case '\r':
        case '\n':  return {28U, 0U};  // KEY_ENTER
        case ' ':   return {57U, 0U};  // KEY_SPACE
        case '-':   return {12U, 0U};  case '_': return {12U, kShift};
        case '=':   return {13U, 0U};  case '+': return {13U, kShift};
        case '[':   return {26U, 0U};  case '{': return {26U, kShift};
        case ']':   return {27U, 0U};  case '}': return {27U, kShift};
        case ';':   return {39U, 0U};  case ':': return {39U, kShift};
        case '\'':  return {40U, 0U};  case '"': return {40U, kShift};
        case '`':   return {41U, 0U};  case '~': return {41U, kShift};
        case '\\':  return {43U, 0U};  case '|': return {43U, kShift};
        case ',':   return {51U, 0U};  case '<': return {51U, kShift};
        case '.':   return {52U, 0U};  case '>': return {52U, kShift};
        case '/':   return {53U, 0U};  case '?': return {53U, kShift};
        case '!':   return {2U, kShift};  case '@': return {3U, kShift};
        case '#':   return {4U, kShift};  case '$': return {5U, kShift};
        case '%':   return {6U, kShift};  case '^': return {7U, kShift};
        case '&':   return {8U, kShift};  case '*': return {9U, kShift};
        case '(':   return {10U, kShift}; case ')': return {11U, kShift};
        case 0x80U: return {103U, 0U}; // KEY_UP
        case 0x81U: return {108U, 0U}; // KEY_DOWN
        case 0x82U: return {106U, 0U}; // KEY_RIGHT
        case 0x83U: return {105U, 0U}; // KEY_LEFT
        default: break;
    }
    if (key >= 1U && key <= 26U) {
        return {kAlphaEvdev[key - 1U], kCtrl};
    }
    return {0U, 0U};
}

inline bool wl_validate_xkb_keymap_text(const char* text, size_t size_with_nul) noexcept {
    if (text == nullptr || size_with_nul < 64U || text[size_with_nul - 1U] != '\0') return false;
    int brace_depth = 0;
    bool in_str = false;
    for (size_t i = 0; i + 1U < size_with_nul; ++i) {
        const char ch = text[i];
        if (ch == '\0') return false;
        if (ch == '"') { in_str = !in_str; continue; }
        if (in_str) continue;
        if (ch == '{') { ++brace_depth; }
        else if (ch == '}') {
            if (brace_depth == 0) return false;
            --brace_depth;
        }
    }
    if (in_str || brace_depth != 0) return false;
    auto contains = [&](const char* needle) -> bool {
        size_t nlen = 0;
        while (needle[nlen] != '\0') ++nlen;
        if (nlen == 0 || nlen >= size_with_nul) return false;
        for (size_t i = 0; i + nlen < size_with_nul; ++i) {
            bool ok = true;
            for (size_t j = 0; j < nlen; ++j) {
                if (text[i + j] != needle[j]) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    };
    return contains("xkb_keymap") && contains("xkb_keycodes") && contains("xkb_types")
        && contains("xkb_compatibility") && contains("xkb_symbols");
}

} // namespace fipsos::wl
