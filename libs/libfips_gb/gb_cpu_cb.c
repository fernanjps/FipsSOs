#include "gb_cpu.h"
#include "gb_mmu.h"

static uint8_t get_r8(const gb_t *gb, uint8_t idx) {
    switch (idx & 7U) {
    case 0: return gb->b;
    case 1: return gb->c;
    case 2: return gb->d;
    case 3: return gb->e;
    case 4: return gb->h;
    case 5: return gb->l;
    case 7: return gb->a;
    default: return 0U;
    }
}

static void set_r8(gb_t *gb, uint8_t idx, uint8_t val) {
    switch (idx & 7U) {
    case 0: gb->b = val; break;
    case 1: gb->c = val; break;
    case 2: gb->d = val; break;
    case 3: gb->e = val; break;
    case 4: gb->h = val; break;
    case 5: gb->l = val; break;
    case 7: gb->a = val; break;
    default: break;
    }
}

static uint8_t read_r8_hl(gb_t *gb, uint8_t idx) {
    if ((idx & 7U) == 6U) {
        return gb_read8(gb, (uint16_t)(((uint16_t)gb->h << 8) | gb->l));
    }
    return get_r8(gb, idx);
}

static void write_r8_hl(gb_t *gb, uint8_t idx, uint8_t val) {
    if ((idx & 7U) == 6U) {
        gb_write8(gb, (uint16_t)(((uint16_t)gb->h << 8) | gb->l), val);
    } else {
        set_r8(gb, idx, val);
    }
}

uint32_t gb_cpu_exec_cb(gb_t *gb, uint8_t op) {
    uint8_t r = op & 7U;
    uint8_t v = read_r8_hl(gb, r);
    uint32_t cyc = (r == 6U) ? 16U : 8U;
    uint8_t group = (uint8_t)(op >> 6);

    if (group == 0U) {
        uint8_t sub = (uint8_t)((op >> 3) & 7U);
        uint8_t c_in = (gb->f & GB_FLAG_C) ? 1U : 0U;
        uint8_t c_out = 0U;
        switch (sub) {
        case 0: c_out = (v >> 7) & 1U; v = (uint8_t)((v << 1) | c_out); break;                 /* RLC */
        case 1: c_out = v & 1U; v = (uint8_t)((v >> 1) | (c_out << 7)); break;                /* RRC */
        case 2: c_out = (v >> 7) & 1U; v = (uint8_t)((v << 1) | c_in); break;                  /* RL */
        case 3: c_out = v & 1U; v = (uint8_t)((v >> 1) | (c_in << 7)); break;                 /* RR */
        case 4: c_out = (v >> 7) & 1U; v = (uint8_t)(v << 1); break;                           /* SLA */
        case 5: c_out = v & 1U; v = (uint8_t)((v >> 1) | (v & 0x80U)); break;                  /* SRA */
        case 6: v = (uint8_t)((v << 4) | (v >> 4)); c_out = 0U; break;                         /* SWAP */
        default: c_out = v & 1U; v = (uint8_t)(v >> 1); break;                                 /* SRL */
        }
        gb->f = (uint8_t)((v == 0U ? GB_FLAG_Z : 0U) | (c_out ? GB_FLAG_C : 0U));
        write_r8_hl(gb, r, v);
        return cyc;
    }

    uint8_t bit = (uint8_t)((op >> 3) & 7U);
    if (group == 1U) { /* BIT b, r */
        uint8_t z = ((v & (1U << bit)) == 0U) ? GB_FLAG_Z : 0U;
        gb->f = (uint8_t)(z | GB_FLAG_H | (gb->f & GB_FLAG_C));
        return (r == 6U) ? 12U : 8U;
    }
    if (group == 2U) { /* RES b, r */
        write_r8_hl(gb, r, (uint8_t)(v & ~(1U << bit)));
        return cyc;
    }
    /* SET b, r */
    write_r8_hl(gb, r, (uint8_t)(v | (1U << bit)));
    return cyc;
}
