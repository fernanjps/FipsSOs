#ifndef GB_CPU_H
#define GB_CPU_H

#include "gb_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Executes one Sharp SM83 instruction (or services pending IRQ / HALT) and returns T-cycles. */
uint32_t gb_cpu_step(gb_t *gb);

/* Runs CPU, Timer, PPU, and APU for one DMG video frame (~70224 T-cycles). */
void gb_step_frame(gb_t *gb);

/* Internal CB-prefix dispatcher implemented in gb_cpu_cb.c. */
uint32_t gb_cpu_exec_cb(gb_t *gb, uint8_t op);

#ifdef __cplusplus
}
#endif

#endif /* GB_CPU_H */
