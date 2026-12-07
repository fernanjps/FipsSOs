#include "gb_cpu.h"
#include "gb_apu.h"
#include "gb_mmu.h"
#include "gb_ppu.h"

static uint8_t fetch8(gb_t *gb) {
    uint8_t byte = gb_read8(gb, gb->pc);
    if (gb->halt_bug) gb->halt_bug = 0U;
    else gb->pc++;
    return byte;
}

static uint16_t fetch16(gb_t *gb) {
    uint8_t lo = fetch8(gb);
    uint8_t hi = fetch8(gb);
    return (uint16_t)lo | ((uint16_t)hi << 8);
}

static void push16(gb_t *gb, uint16_t v) {
    gb->sp--; gb_write8(gb, gb->sp, (uint8_t)(v >> 8));
    gb->sp--; gb_write8(gb, gb->sp, (uint8_t)(v & 0xFFU));
}

static uint16_t pop16(gb_t *gb) {
    uint8_t lo = gb_read8(gb, gb->sp++);
    uint8_t hi = gb_read8(gb, gb->sp++);
    return (uint16_t)lo | ((uint16_t)hi << 8);
}

static uint16_t get_rp(const gb_t *gb, uint8_t p) {
    switch (p & 3U) {
    case 0: return ((uint16_t)gb->b << 8) | gb->c;
    case 1: return ((uint16_t)gb->d << 8) | gb->e;
    case 2: return ((uint16_t)gb->h << 8) | gb->l;
    default: return gb->sp;
    }
}

static void set_rp(gb_t *gb, uint8_t p, uint16_t v) {
    switch (p & 3U) {
    case 0: gb->b = (uint8_t)(v >> 8); gb->c = (uint8_t)v; break;
    case 1: gb->d = (uint8_t)(v >> 8); gb->e = (uint8_t)v; break;
    case 2: gb->h = (uint8_t)(v >> 8); gb->l = (uint8_t)v; break;
    default: gb->sp = v; break;
    }
}

static uint8_t read_r(gb_t *gb, uint8_t r) {
    switch (r & 7U) {
    case 0: return gb->b;
    case 1: return gb->c;
    case 2: return gb->d;
    case 3: return gb->e;
    case 4: return gb->h;
    case 5: return gb->l;
    case 6: return gb_read8(gb, get_rp(gb, 2U));
    default: return gb->a;
    }
}

static void write_r(gb_t *gb, uint8_t r, uint8_t v) {
    switch (r & 7U) {
    case 0: gb->b = v; break;
    case 1: gb->c = v; break;
    case 2: gb->d = v; break;
    case 3: gb->e = v; break;
    case 4: gb->h = v; break;
    case 5: gb->l = v; break;
    case 6: gb_write8(gb, get_rp(gb, 2U), v); break;
    default: gb->a = v; break;
    }
}

static int cond_ok(const gb_t *gb, uint8_t cc) {
    switch (cc & 3U) {
    case 0: return (gb->f & GB_FLAG_Z) == 0U;
    case 1: return (gb->f & GB_FLAG_Z) != 0U;
    case 2: return (gb->f & GB_FLAG_C) == 0U;
    default: return (gb->f & GB_FLAG_C) != 0U;
    }
}

static void alu_add(gb_t *gb, uint8_t v, int with_c) {
    uint8_t c = (with_c && (gb->f & GB_FLAG_C)) ? 1U : 0U;
    uint16_t res = (uint16_t)gb->a + v + c;
    uint8_t h = (((gb->a & 0x0FU) + (v & 0x0FU) + c) > 0x0FU) ? GB_FLAG_H : 0U;
    gb->a = (uint8_t)res;
    gb->f = (uint8_t)((gb->a == 0U ? GB_FLAG_Z : 0U) | h | (res > 0xFFU ? GB_FLAG_C : 0U));
}

static void alu_sub(gb_t *gb, uint8_t v, int with_c, int store) {
    uint8_t c = (with_c && (gb->f & GB_FLAG_C)) ? 1U : 0U;
    int16_t res = (int16_t)gb->a - (int16_t)v - (int16_t)c;
    uint8_t h = (((int)(gb->a & 0x0FU) - (int)(v & 0x0FU) - (int)c) < 0) ? GB_FLAG_H : 0U;
    uint8_t r8 = (uint8_t)res;
    if (store) gb->a = r8;
    gb->f = (uint8_t)((r8 == 0U ? GB_FLAG_Z : 0U) | GB_FLAG_N | h | (res < 0 ? GB_FLAG_C : 0U));
}

static void alu_op(gb_t *gb, uint8_t op, uint8_t v) {
    switch (op & 7U) {
    case 0: alu_add(gb, v, 0); break;
    case 1: alu_add(gb, v, 1); break;
    case 2: alu_sub(gb, v, 0, 1); break;
    case 3: alu_sub(gb, v, 1, 1); break;
    case 4: gb->a &= v; gb->f = (uint8_t)((gb->a == 0U ? GB_FLAG_Z : 0U) | GB_FLAG_H); break;
    case 5: gb->a ^= v; gb->f = (gb->a == 0U) ? GB_FLAG_Z : 0U; break;
    case 6: gb->a |= v; gb->f = (gb->a == 0U) ? GB_FLAG_Z : 0U; break;
    default: alu_sub(gb, v, 0, 0); break;
    }
}

static uint8_t inc8(gb_t *gb, uint8_t v) {
    uint8_t r = (uint8_t)(v + 1U);
    uint8_t h = ((v & 0x0FU) == 0x0FU) ? GB_FLAG_H : 0U;
    gb->f = (uint8_t)((r == 0U ? GB_FLAG_Z : 0U) | h | (gb->f & GB_FLAG_C));
    return r;
}

static uint8_t dec8(gb_t *gb, uint8_t v) {
    uint8_t r = (uint8_t)(v - 1U);
    uint8_t h = ((v & 0x0FU) == 0U) ? GB_FLAG_H : 0U;
    gb->f = (uint8_t)((r == 0U ? GB_FLAG_Z : 0U) | GB_FLAG_N | h | (gb->f & GB_FLAG_C));
    return r;
}

static void daa_op(gb_t *gb) {
    uint16_t a = gb->a;
    if (!(gb->f & GB_FLAG_N)) {
        uint8_t carry = (gb->f & GB_FLAG_C) || a > 0x99U;
        if ((gb->f & GB_FLAG_H) || (a & 0x0FU) > 9U) a += 0x06U;
        if (carry) { a += 0x60U; gb->f |= GB_FLAG_C; }
    } else {
        if (gb->f & GB_FLAG_H) a = (a - 0x06U) & 0xFFU;
        if (gb->f & GB_FLAG_C) a -= 0x60U;
    }
    gb->a = (uint8_t)a;
    gb->f = (uint8_t)((gb->a == 0U ? GB_FLAG_Z : 0U) | (gb->f & (GB_FLAG_N | GB_FLAG_C)));
}

static uint32_t service_irqs(gb_t *gb) {
    uint8_t pending = (uint8_t)(gb->ie & gb->io[0x0F] & 0x1FU);
    if (!pending) return 0U;
    gb->halted = 0U;
    if (!gb->ime) return 0U;
    for (uint8_t i = 0; i < 5U; ++i) {
        uint8_t bit = (uint8_t)(1U << i);
        if (pending & bit) {
            gb->ime = 0U;
            gb->ei_delay = 0U;
            gb->halt_bug = 0U;
            gb->io[0x0F] = (uint8_t)(gb->io[0x0F] & ~bit);
            push16(gb, gb->pc);
            gb->pc = (uint16_t)(0x0040U + i * 8U);
            return 20U;
        }
    }
    return 0U;
}

uint32_t gb_cpu_step(gb_t *gb) {
    uint32_t irq_cyc = service_irqs(gb);
    if (irq_cyc) return irq_cyc;
    if (gb->halted) return 4U;

    int enable_ei = (gb->ei_delay != 0U);
    gb->ei_delay = 0U;
    uint8_t op = fetch8(gb);
    uint32_t cyc = 4U;

    if (op == 0x76U) {
        if (!gb->ime && (gb->ie & gb->io[0x0F] & 0x1FU)) gb->halt_bug = 1U;
        else gb->halted = 1U;
    }
    else if ((op & 0xC0U) == 0x40U) {
        uint8_t dst = (uint8_t)((op >> 3) & 7U);
        uint8_t src = op & 7U;
        write_r(gb, dst, read_r(gb, src));
        cyc = (dst == 6U || src == 6U) ? 8U : 4U;
    } else if ((op & 0xC0U) == 0x80U) {
        uint8_t src = op & 7U;
        alu_op(gb, (uint8_t)((op >> 3) & 7U), read_r(gb, src));
        cyc = (src == 6U) ? 8U : 4U;
    } else if (op == 0xCBU) {
        cyc = gb_cpu_exec_cb(gb, fetch8(gb));
    } else {
        switch (op) {
        case 0x00: break;
        case 0x01: case 0x11: case 0x21: case 0x31:
            set_rp(gb, (uint8_t)(op >> 4), fetch16(gb)); cyc = 12U; break;
        case 0x02: gb_write8(gb, get_rp(gb, 0U), gb->a); cyc = 8U; break;
        case 0x12: gb_write8(gb, get_rp(gb, 1U), gb->a); cyc = 8U; break;
        case 0x22: { uint16_t hl = get_rp(gb, 2U); gb_write8(gb, hl, gb->a); set_rp(gb, 2U, (uint16_t)(hl + 1U)); cyc = 8U; break; }
        case 0x32: { uint16_t hl = get_rp(gb, 2U); gb_write8(gb, hl, gb->a); set_rp(gb, 2U, (uint16_t)(hl - 1U)); cyc = 8U; break; }
        case 0x0A: gb->a = gb_read8(gb, get_rp(gb, 0U)); cyc = 8U; break;
        case 0x1A: gb->a = gb_read8(gb, get_rp(gb, 1U)); cyc = 8U; break;
        case 0x2A: { uint16_t hl = get_rp(gb, 2U); gb->a = gb_read8(gb, hl); set_rp(gb, 2U, (uint16_t)(hl + 1U)); cyc = 8U; break; }
        case 0x3A: { uint16_t hl = get_rp(gb, 2U); gb->a = gb_read8(gb, hl); set_rp(gb, 2U, (uint16_t)(hl - 1U)); cyc = 8U; break; }
        case 0x03: case 0x13: case 0x23: case 0x33:
            set_rp(gb, (uint8_t)(op >> 4), (uint16_t)(get_rp(gb, (uint8_t)(op >> 4)) + 1U)); cyc = 8U; break;
        case 0x0B: case 0x1B: case 0x2B: case 0x3B:
            set_rp(gb, (uint8_t)(op >> 4), (uint16_t)(get_rp(gb, (uint8_t)(op >> 4)) - 1U)); cyc = 8U; break;
        case 0x04: case 0x0C: case 0x14: case 0x1C: case 0x24: case 0x2C: case 0x34: case 0x3C: {
            uint8_t r = (uint8_t)((op >> 3) & 7U);
            write_r(gb, r, inc8(gb, read_r(gb, r)));
            cyc = (r == 6U) ? 12U : 4U;
            break;
        }
        case 0x05: case 0x0D: case 0x15: case 0x1D: case 0x25: case 0x2D: case 0x35: case 0x3D: {
            uint8_t r = (uint8_t)((op >> 3) & 7U);
            write_r(gb, r, dec8(gb, read_r(gb, r)));
            cyc = (r == 6U) ? 12U : 4U;
            break;
        }
        case 0x06: case 0x0E: case 0x16: case 0x1E: case 0x26: case 0x2E: case 0x36: case 0x3E: {
            uint8_t r = (uint8_t)((op >> 3) & 7U);
            write_r(gb, r, fetch8(gb));
            cyc = (r == 6U) ? 12U : 8U;
            break;
        }
        case 0x09: case 0x19: case 0x29: case 0x39: {
            uint16_t hl = get_rp(gb, 2U);
            uint16_t rr = get_rp(gb, (uint8_t)(op >> 4));
            uint32_t sum = (uint32_t)hl + rr;
            uint8_t h = (((hl & 0x0FFFU) + (rr & 0x0FFFU)) > 0x0FFFU) ? GB_FLAG_H : 0U;
            set_rp(gb, 2U, (uint16_t)sum);
            gb->f = (uint8_t)((gb->f & GB_FLAG_Z) | h | (sum > 0xFFFFU ? GB_FLAG_C : 0U));
            cyc = 8U;
            break;
        }
        case 0x07: { uint8_t c = (gb->a >> 7) & 1U; gb->a = (uint8_t)((gb->a << 1) | c); gb->f = c ? GB_FLAG_C : 0U; break; }
        case 0x0F: { uint8_t c = gb->a & 1U; gb->a = (uint8_t)((gb->a >> 1) | (c << 7)); gb->f = c ? GB_FLAG_C : 0U; break; }
        case 0x17: { uint8_t c = (gb->a >> 7) & 1U; gb->a = (uint8_t)((gb->a << 1) | ((gb->f & GB_FLAG_C) ? 1U : 0U)); gb->f = c ? GB_FLAG_C : 0U; break; }
        case 0x1F: { uint8_t c = gb->a & 1U; gb->a = (uint8_t)((gb->a >> 1) | ((gb->f & GB_FLAG_C) ? 0x80U : 0U)); gb->f = c ? GB_FLAG_C : 0U; break; }
        case 0x08: { uint16_t a = fetch16(gb); gb_write8(gb, a, (uint8_t)gb->sp); gb_write8(gb, (uint16_t)(a + 1U), (uint8_t)(gb->sp >> 8)); cyc = 20U; break; }
        case 0x10: (void)fetch8(gb); break;
        case 0x18: { int8_t d = (int8_t)fetch8(gb); gb->pc = (uint16_t)(gb->pc + d); cyc = 12U; break; }
        case 0x20: case 0x28: case 0x30: case 0x38: {
            int8_t d = (int8_t)fetch8(gb);
            if (cond_ok(gb, (uint8_t)((op >> 3) & 3U))) { gb->pc = (uint16_t)(gb->pc + d); cyc = 12U; }
            else cyc = 8U;
            break;
        }
        case 0x27: daa_op(gb); break;
        case 0x2F: gb->a = (uint8_t)~gb->a; gb->f |= GB_FLAG_N | GB_FLAG_H; break;
        case 0x37: gb->f = (uint8_t)((gb->f & GB_FLAG_Z) | GB_FLAG_C); break;
        case 0x3F: gb->f = (uint8_t)((gb->f & GB_FLAG_Z) | ((gb->f & GB_FLAG_C) ? 0U : GB_FLAG_C)); break;
        case 0xC6: case 0xCE: case 0xD6: case 0xDE: case 0xE6: case 0xEE: case 0xF6: case 0xFE:
            alu_op(gb, (uint8_t)((op >> 3) & 7U), fetch8(gb)); cyc = 8U; break;
        case 0xC0: case 0xC8: case 0xD0: case 0xD8:
            if (cond_ok(gb, (uint8_t)((op >> 3) & 3U))) { gb->pc = pop16(gb); cyc = 20U; } else cyc = 8U; break;
        case 0xC9: gb->pc = pop16(gb); cyc = 16U; break;
        case 0xD9: gb->pc = pop16(gb); gb->ime = 1U; cyc = 16U; break;
        case 0xC2: case 0xCA: case 0xD2: case 0xDA: {
            uint16_t a = fetch16(gb);
            if (cond_ok(gb, (uint8_t)((op >> 3) & 3U))) { gb->pc = a; cyc = 16U; } else cyc = 12U;
            break;
        }
        case 0xC3: gb->pc = fetch16(gb); cyc = 16U; break;
        case 0xE9: gb->pc = get_rp(gb, 2U); break;
        case 0xC4: case 0xCC: case 0xD4: case 0xDC: {
            uint16_t a = fetch16(gb);
            if (cond_ok(gb, (uint8_t)((op >> 3) & 3U))) { push16(gb, gb->pc); gb->pc = a; cyc = 24U; } else cyc = 12U;
            break;
        }
        case 0xCD: { uint16_t a = fetch16(gb); push16(gb, gb->pc); gb->pc = a; cyc = 24U; break; }
        case 0xC7: case 0xCF: case 0xD7: case 0xDF: case 0xE7: case 0xEF: case 0xF7: case 0xFF:
            push16(gb, gb->pc); gb->pc = (uint16_t)(op & 0x38U); cyc = 16U; break;
        case 0xC1: set_rp(gb, 0U, pop16(gb)); cyc = 12U; break;
        case 0xD1: set_rp(gb, 1U, pop16(gb)); cyc = 12U; break;
        case 0xE1: set_rp(gb, 2U, pop16(gb)); cyc = 12U; break;
        case 0xF1: { uint16_t af = pop16(gb); gb->a = (uint8_t)(af >> 8); gb->f = (uint8_t)(af & 0xF0U); cyc = 12U; break; }
        case 0xC5: push16(gb, get_rp(gb, 0U)); cyc = 16U; break;
        case 0xD5: push16(gb, get_rp(gb, 1U)); cyc = 16U; break;
        case 0xE5: push16(gb, get_rp(gb, 2U)); cyc = 16U; break;
        case 0xF5: push16(gb, (uint16_t)(((uint16_t)gb->a << 8) | (gb->f & 0xF0U))); cyc = 16U; break;
        case 0xE0: gb_write8(gb, (uint16_t)(0xFF00U + fetch8(gb)), gb->a); cyc = 12U; break;
        case 0xF0: gb->a = gb_read8(gb, (uint16_t)(0xFF00U + fetch8(gb))); cyc = 12U; break;
        case 0xE2: gb_write8(gb, (uint16_t)(0xFF00U + gb->c), gb->a); cyc = 8U; break;
        case 0xF2: gb->a = gb_read8(gb, (uint16_t)(0xFF00U + gb->c)); cyc = 8U; break;
        case 0xEA: gb_write8(gb, fetch16(gb), gb->a); cyc = 16U; break;
        case 0xFA: gb->a = gb_read8(gb, fetch16(gb)); cyc = 16U; break;
        case 0xE8: {
            int8_t d = (int8_t)fetch8(gb);
            uint16_t sp = gb->sp;
            uint8_t h = (((sp & 0x0FU) + ((uint8_t)d & 0x0FU)) > 0x0FU) ? GB_FLAG_H : 0U;
            uint8_t c = (((sp & 0xFFU) + (uint8_t)d) > 0xFFU) ? GB_FLAG_C : 0U;
            gb->sp = (uint16_t)(sp + d);
            gb->f = (uint8_t)(h | c);
            cyc = 16U;
            break;
        }
        case 0xF8: {
            int8_t d = (int8_t)fetch8(gb);
            uint16_t sp = gb->sp;
            uint8_t h = (((sp & 0x0FU) + ((uint8_t)d & 0x0FU)) > 0x0FU) ? GB_FLAG_H : 0U;
            uint8_t c = (((sp & 0xFFU) + (uint8_t)d) > 0xFFU) ? GB_FLAG_C : 0U;
            set_rp(gb, 2U, (uint16_t)(sp + d));
            gb->f = (uint8_t)(h | c);
            cyc = 12U;
            break;
        }
        case 0xF9: gb->sp = get_rp(gb, 2U); cyc = 8U; break;
        case 0xF3: gb->ime = 0U; break;
        case 0xFB: gb->ei_delay = 1U; break;
        default: break;
        }
    }
    if (enable_ei && op != 0xF3U) gb->ime = 1U;
    return cyc;
}

void gb_step_frame(gb_t *gb) {
    uint64_t target = (gb->frame_count + 1U) * GB_FRAME_CYCLES;
    while (gb->total_cycles < target) {
        uint32_t c = gb_cpu_step(gb);
        gb_timer_tick(gb, c);
        gb_ppu_tick(gb, c);
        gb_apu_tick(gb, c);
        gb->total_cycles += c;
    }
    gb->frame_count++;
}
