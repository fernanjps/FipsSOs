#!/usr/bin/env python3
"""Generates a real 32 KiB Game Boy DMG-01 playable homebrew ROM (`fips_pong.gb`)."""

import os
import sys

NINTENDO_LOGO = bytes([
    0xCE, 0xED, 0x66, 0x66, 0xCC, 0x0D, 0x00, 0x0B, 0x03, 0x73, 0x00, 0x83, 0x00, 0x0C, 0x00, 0x0D,
    0x00, 0x08, 0x11, 0x1F, 0x88, 0x89, 0x00, 0x0E, 0xDC, 0xCC, 0x6E, 0xE6, 0xDD, 0xDD, 0xD9, 0x99,
    0xBB, 0xBB, 0x67, 0x63, 0x6E, 0x0E, 0xEC, 0xCC, 0xDD, 0xDC, 0x99, 0x9F, 0xBB, 0xB9, 0x33, 0x3E,
])

# 1bpp 8x8 tiles expanded to 2bpp DMG format (16 bytes per tile)
# Tile 0: empty, Tile 1: brick/wall, Tile 2: paddle, Tile 3: ball, Tiles 4..13: digits '0'..'9'
FONT_DIGITS = [
    [0x3C, 0x66, 0x6E, 0x76, 0x66, 0x66, 0x3C, 0x00], # 0
    [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00], # 1
    [0x3C, 0x66, 0x06, 0x1C, 0x30, 0x60, 0x7E, 0x00], # 2
    [0x3C, 0x66, 0x06, 0x1C, 0x06, 0x66, 0x3C, 0x00], # 3
    [0x0C, 0x1C, 0x3C, 0x6C, 0x7E, 0x0C, 0x0C, 0x00], # 4
    [0x7E, 0x60, 0x7C, 0x06, 0x06, 0x66, 0x3C, 0x00], # 5
    [0x3C, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x3C, 0x00], # 6
    [0x7E, 0x06, 0x0C, 0x18, 0x30, 0x30, 0x30, 0x00], # 7
    [0x3C, 0x66, 0x66, 0x3C, 0x66, 0x66, 0x3C, 0x00], # 8
    [0x3C, 0x66, 0x66, 0x3E, 0x06, 0x0C, 0x38, 0x00], # 9
]

def expand_2bpp(rows, c_fg=3, c_bg=0):
    out = bytearray()
    for r in rows:
        b0 = 0
        b1 = 0
        for bit in range(8):
            c = c_fg if (r & (0x80 >> bit)) else c_bg
            if c & 1: b0 |= (0x80 >> bit)
            if c & 2: b1 |= (0x80 >> bit)
        out.append(b0)
        out.append(b1)
    return bytes(out)

def build_tileset():
    t = bytearray()
    t += expand_2bpp([0]*8)                                                  # 0: empty
    t += expand_2bpp([0xFF, 0x81, 0xBD, 0xBD, 0xBD, 0xBD, 0x81, 0xFF], 2, 1) # 1: wall/brick
    t += expand_2bpp([0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00], 3, 0) # 2: paddle
    t += expand_2bpp([0x00, 0x3C, 0x7E, 0x7E, 0x7E, 0x7E, 0x3C, 0x00], 3, 0) # 3: ball
    for d in FONT_DIGITS:
        t += expand_2bpp(d, 3, 0)                                            # 4..13: '0'..'9'
    return bytes(t)

class Asm:
    def __init__(self, org=0):
        self.buf = bytearray()
        self.org = org
        self.labels = {}
        self.fixups = []

    @property
    def pc(self):
        return self.org + len(self.buf)

    def label(self, name):
        if name in self.labels:
            raise ValueError(f"Duplicate label {name}")
        self.labels[name] = self.pc

    def emit(self, *bs):
        self.buf.extend(bs)

    def emit16(self, val):
        if not 0 <= val <= 0xFFFF:
            raise ValueError(f"16-bit value out of range: {val}")
        self.buf.extend((val & 0xFF, (val >> 8) & 0xFF))

    def jp(self, lbl):
        self.emit(0xC3)
        self.fixups.append(("abs16", len(self.buf), lbl))
        self.emit16(0)

    def call(self, lbl):
        self.emit(0xCD)
        self.fixups.append(("abs16", len(self.buf), lbl))
        self.emit16(0)

    def ld_hl_lbl(self, lbl):
        self.emit(0x21)
        self.fixups.append(("abs16", len(self.buf), lbl))
        self.emit16(0)

    def jr(self, cond, lbl):
        op = {None: 0x18, "nz": 0x20, "z": 0x28, "nc": 0x30, "c": 0x38}[cond]
        self.emit(op)
        self.fixups.append(("rel8", len(self.buf), lbl))
        self.emit(0)

    def link(self):
        for kind, off, lbl in self.fixups:
            target = self.labels[lbl]
            if kind == "abs16":
                if not 0 <= target <= 0xFFFF:
                    raise ValueError(f"Address out of range for {lbl}: {target}")
                self.buf[off] = target & 0xFF
                self.buf[off + 1] = (target >> 8) & 0xFF
            elif kind == "rel8":
                rel = target - (self.org + off + 1)
                if not -128 <= rel <= 127:
                    raise ValueError(f"rel8 overflow for {lbl}: {rel}")
                self.buf[off] = rel & 0xFF
        return bytes(self.buf)

def assemble_rom():
    rom = bytearray(32768)

    # WRAM variables at 0xC000..0xC00F
    PAD_X   = 0xC000
    BALL_X  = 0xC001
    BALL_Y  = 0xC002
    BALL_VX = 0xC003
    BALL_VY = 0xC004
    SCORE   = 0xC005
    VBL_FLG = 0xC006

    # Cartridge entry at 0x0100: nop; jp 0x0150
    rom[0x0100:0x0104] = bytes([0x00, 0xC3, 0x50, 0x01])
    rom[0x0104:0x0134] = NINTENDO_LOGO
    title = b"FIPS PONG\x00\x00\x00\x00\x00\x00"
    rom[0x0134:0x0143] = title
    rom[0x0147] = 0x00  # ROM ONLY
    rom[0x0148] = 0x00  # 32 KiB
    rom[0x0149] = 0x00  # No RAM

    # VBlank vector at 0x0040: set flag in C006, reti
    a_vbl = Asm(0x0040)
    a_vbl.emit(0xF5)             # push af
    a_vbl.emit(0x3E, 0x01)       # ld a, 1
    a_vbl.emit(0xEA); a_vbl.emit16(VBL_FLG)
    a_vbl.emit(0xF1)             # pop af
    a_vbl.emit(0xD9)             # reti
    vbl_bytes = a_vbl.link()
    if len(vbl_bytes) > 8:
        raise ValueError("VBlank handler overlaps the next interrupt vector")
    rom[0x0040:0x0040 + len(vbl_bytes)] = vbl_bytes

    # Main code at 0x0150
    a = Asm(0x0150)
    a.emit(0xF3)                 # di
    a.emit(0x31, 0xFE, 0xFF)     # ld sp, 0xFFFE

    # Wait VBlank before turning off LCD
    a.label("wait_vbl_init")
    a.emit(0xF0, 0x44)           # ldh a, [0x44] (LY)
    a.emit(0xFE, 0x90)           # cp 144
    a.jr("c", "wait_vbl_init")

    # LCD off
    a.emit(0xAF)                 # xor a
    a.emit(0xE0, 0x40)           # ldh [0x40], a

    # Copy tileset to 0x8000
    tiles = build_tileset()
    a.ld_hl_lbl("tileset_data")
    a.emit(0x11, 0x00, 0x80)     # ld de, 0x8000
    a.emit(0x01); a.emit16(len(tiles)) # ld bc, len(tiles)
    a.label("copy_tiles")
    a.emit(0x2A)                 # ld a, [hl+]
    a.emit(0x12)                 # ld [de], a
    a.emit(0x13)                 # inc de
    a.emit(0x0B)                 # dec bc
    a.emit(0x78)                 # ld a, b
    a.emit(0xB1)                 # or c
    a.jr("nz", "copy_tiles")

    # Clear BG map 0x9800..0x9BFF (1024 bytes)
    a.emit(0x21, 0x00, 0x98)     # ld hl, 0x9800
    a.emit(0x01, 0x00, 0x04)     # ld bc, 1024
    a.label("clr_bg")
    a.emit(0xAF)                 # xor a
    a.emit(0x22)                 # ld [hl+], a
    a.emit(0x0B)                 # dec bc
    a.emit(0x78); a.emit(0xB1)   # ld a, b; or c
    a.jr("nz", "clr_bg")

    # Draw top wall row at 0x9820..0x9833 (20 tiles)
    a.emit(0x21, 0x20, 0x98)
    a.emit(0x06, 20)             # ld b, 20
    a.emit(0x3E, 1)              # ld a, 1 (wall tile)
    a.label("draw_top")
    a.emit(0x22)
    a.emit(0x05); a.jr("nz", "draw_top")

    # Draw brick row at 0x9862..0x9871 (16 bricks)
    a.emit(0x21, 0x62, 0x98)
    a.emit(0x06, 16)
    a.emit(0x3E, 1)
    a.label("draw_bricks")
    a.emit(0x22)
    a.emit(0x05); a.jr("nz", "draw_bricks")

    # Clear OAM 0xFE00..0xFE9F
    a.emit(0x21, 0x00, 0xFE)
    a.emit(0x06, 160)
    a.emit(0xAF)
    a.label("clr_oam")
    a.emit(0x22)
    a.emit(0x05); a.jr("nz", "clr_oam")

    # Init game state
    a.emit(0x3E, 72); a.emit(0xEA); a.emit16(PAD_X)
    a.emit(0x3E, 80); a.emit(0xEA); a.emit16(BALL_X)
    a.emit(0x3E, 64); a.emit(0xEA); a.emit16(BALL_Y)
    a.emit(0x3E, 1);  a.emit(0xEA); a.emit16(BALL_VX)
    a.emit(0x3E, 1);  a.emit(0xEA); a.emit16(BALL_VY)
    a.emit(0xAF);     a.emit(0xEA); a.emit16(SCORE)
    a.emit(0xEA);     a.emit16(VBL_FLG)

    # Init APU (NR52=0x80, NR50=0x77, NR51=0xF3)
    a.emit(0x3E, 0x80); a.emit(0xE0, 0x26)
    a.emit(0x3E, 0x77); a.emit(0xE0, 0x24)
    a.emit(0x3E, 0xF3); a.emit(0xE0, 0x25)

    # Palettes & LCDC ON (BG + OBJ + 8000 tiles)
    a.emit(0x3E, 0xE4); a.emit(0xE0, 0x47)
    a.emit(0xE0, 0x48); a.emit(0xE0, 0x49)
    a.emit(0x3E, 0x93); a.emit(0xE0, 0x40)

    # Enable VBlank IRQ & EI
    a.emit(0x3E, 0x01); a.emit(0xE0, 0xFF)
    a.emit(0xFB)                 # ei

    # Main loop
    a.label("main_loop")
    a.emit(0xFA); a.emit16(VBL_FLG)
    a.emit(0xB7)                 # or a
    a.jr("nz", "frame_tick")
    a.emit(0x76)                 # halt
    a.jr(None, "main_loop")

    a.label("frame_tick")
    a.emit(0xAF); a.emit(0xEA); a.emit16(VBL_FLG)

    # Read buttons (P14=1, P15=0 -> 0x20 selects dpad, 0x10 selects buttons)
    a.emit(0x3E, 0x10); a.emit(0xE0, 0x00)
    a.emit(0xF0, 0x00)
    a.emit(0x47)                 # ld b, a (buttons in b: bit0=A active low)
    a.emit(0x3E, 0x20); a.emit(0xE0, 0x00)
    a.emit(0xF0, 0x00)
    a.emit(0x4F)                 # ld c, a (dpad in c: bit0=Right, bit1=Left active low)

    # Speed = 2 (or 4 if A pressed)
    a.emit(0x16, 0x02)           # ld d, 2
    a.emit(0xCB, 0x40)           # bit 0, b (A)
    a.jr("nz", "no_boost")
    a.emit(0x16, 0x04)           # ld d, 4
    a.label("no_boost")

    # Check Left (bit 1 of c == 0)
    a.emit(0xCB, 0x49)           # bit 1, c
    a.jr("nz", "chk_right")
    a.emit(0xFA); a.emit16(PAD_X)
    a.emit(0x92)                 # sub d
    a.emit(0xFE, 12); a.jr("nc", "store_pad_l")
    a.emit(0x3E, 12)
    a.label("store_pad_l")
    a.emit(0xEA); a.emit16(PAD_X)

    a.label("chk_right")
    a.emit(0xCB, 0x41)           # bit 0, c
    a.jr("nz", "move_ball")
    a.emit(0xFA); a.emit16(PAD_X)
    a.emit(0x82)                 # add a, d
    a.emit(0xFE, 132); a.jr("c", "store_pad_r")
    a.emit(0x3E, 132)
    a.label("store_pad_r")
    a.emit(0xEA); a.emit16(PAD_X)

    # Move ball X
    a.label("move_ball")
    a.emit(0xFA); a.emit16(BALL_VX)
    a.emit(0x47)
    a.emit(0xFA); a.emit16(BALL_X)
    a.emit(0x80)                 # add a, b
    a.emit(0xFE, 12); a.jr("nc", "bx_ok_l")
    a.emit(0x3E, 12); a.emit(0xEA); a.emit16(BALL_X)
    a.emit(0x3E, 1);  a.emit(0xEA); a.emit16(BALL_VX)
    a.call("beep_hit")
    a.jr(None, "move_ball_y")
    a.label("bx_ok_l")
    a.emit(0xFE, 152); a.jr("c", "bx_store")
    a.emit(0x3E, 152); a.emit(0xEA); a.emit16(BALL_X)
    a.emit(0x3E, 0xFF); a.emit(0xEA); a.emit16(BALL_VX)
    a.call("beep_hit")
    a.jr(None, "move_ball_y")
    a.label("bx_store")
    a.emit(0xEA); a.emit16(BALL_X)

    # Move ball Y
    a.label("move_ball_y")
    a.emit(0xFA); a.emit16(BALL_VY)
    a.emit(0x47)
    a.emit(0xFA); a.emit16(BALL_Y)
    a.emit(0x80)
    a.emit(0xFE, 26); a.jr("nc", "by_ok_top")
    a.emit(0x3E, 26); a.emit(0xEA); a.emit16(BALL_Y)
    a.emit(0x3E, 1);  a.emit(0xEA); a.emit16(BALL_VY)
    a.emit(0xFA); a.emit16(SCORE); a.emit(0x3C); a.emit(0xEA); a.emit16(SCORE)
    a.call("beep_hit")
    a.jr(None, "update_oam")
    a.label("by_ok_top")
    a.emit(0xFE, 132); a.jr("c", "by_store")
    a.emit(0x3E, 132); a.emit(0xEA); a.emit16(BALL_Y)
    a.emit(0x3E, 0xFF); a.emit(0xEA); a.emit16(BALL_VY)
    a.call("beep_hit")
    a.jr(None, "update_oam")
    a.label("by_store")
    a.emit(0xEA); a.emit16(BALL_Y)

    # Update OAM sprites: 3 paddle sprites (OAM 0,1,2) + 1 ball sprite (OAM 3)
    a.label("update_oam")
    a.emit(0xFA); a.emit16(PAD_X); a.emit(0x47) # b = pad_x
    a.emit(0x21, 0x00, 0xFE)
    for idx in range(3):
        a.emit(0x3E, 144); a.emit(0x22)         # Y = 144 (screen Y=128)
        a.emit(0x78); a.emit(0xC6, idx * 8); a.emit(0x22) # X = pad_x + idx*8
        a.emit(0x3E, 2);   a.emit(0x22)         # tile 2 (paddle)
        a.emit(0xAF);      a.emit(0x22)         # attr 0
    # Ball sprite (OAM 3)
    a.emit(0xFA); a.emit16(BALL_Y); a.emit(0x22)
    a.emit(0xFA); a.emit16(BALL_X); a.emit(0x22)
    a.emit(0x3E, 3); a.emit(0x22)
    a.emit(0xAF); a.emit(0x22)

    # Draw 2-digit score at 0x9802..0x9803 (tiles 4..13)
    a.emit(0xFA); a.emit16(SCORE)
    a.emit(0xE6, 0x0F)
    a.emit(0xC6, 0x04)
    a.emit(0xEA, 0x03, 0x98)
    a.emit(0xFA); a.emit16(SCORE)
    a.emit(0xCB, 0x37)           # swap a
    a.emit(0xE6, 0x0F)
    a.emit(0xC6, 0x04)
    a.emit(0xEA, 0x02, 0x98)

    a.jp("main_loop")

    # Sound effect subroutine (CH1 chirp)
    a.label("beep_hit")
    a.emit(0x3E, 0x80); a.emit(0xE0, 0x11)
    a.emit(0x3E, 0xF3); a.emit(0xE0, 0x12)
    a.emit(0x3E, 0x40); a.emit(0xE0, 0x13)
    a.emit(0x3E, 0x86); a.emit(0xE0, 0x14)
    a.emit(0xC9)

    a.label("tileset_data")
    for b in tiles:
        a.emit(b)

    code = a.link()
    if 0x0150 + len(code) > len(rom):
        raise ValueError("Program exceeds the cartridge ROM")
    rom[0x0150:0x0150 + len(code)] = code

    # Header checksum (0x014D)
    hsum = 0
    for addr in range(0x0134, 0x014D):
        hsum = (hsum - rom[addr] - 1) & 0xFF
    rom[0x014D] = hsum

    # Global checksum (0x014E..0x014F big-endian)
    gsum = sum(rom[i] for i in range(len(rom)) if i not in (0x014E, 0x014F)) & 0xFFFF
    rom[0x014E] = (gsum >> 8) & 0xFF
    rom[0x014F] = gsum & 0xFF
    return bytes(rom)

def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join("build", "fips_pong.gb")
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    rom = assemble_rom()
    with open(out_path, "wb") as f:
        f.write(rom)
    print(f"[build_homebrew_gb] Generated {out_path} ({len(rom)} bytes, hdr=0x{rom[0x014D]:02X})")

if __name__ == "__main__":
    main()
