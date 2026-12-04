#pragma once
#include "lua.h"
#include <math.h>

static int cf_math_abs(LuaVM* vm, int nargs, LVal* args, LVal* out, int max_out) {
    (void)vm; (void)max_out;
    if (nargs < 1 || args[0].type != LVAL_NUM) return 0;
    out[0] = args[0].is_int ? lval_int(args[0].u.i < 0 ? -args[0].u.i : args[0].u.i) : lval_num(fabs(args[0].u.n));
    return 1;
}
static int cf_math_floor(LuaVM* vm, int nargs, LVal* args, LVal* out, int max_out) {
    (void)vm; (void)max_out; int ok = 0; double d = nargs >= 1 ? lval_as_num(args[0], &ok) : 0.0;
    out[0] = lval_int((int64_t)floor(d)); return 1;
}
static int cf_math_ceil(LuaVM* vm, int nargs, LVal* args, LVal* out, int max_out) {
    (void)vm; (void)max_out; int ok = 0; double d = nargs >= 1 ? lval_as_num(args[0], &ok) : 0.0;
    out[0] = lval_int((int64_t)ceil(d)); return 1;
}
static int cf_math_sqrt(LuaVM* vm, int nargs, LVal* args, LVal* out, int max_out) {
    (void)vm; (void)max_out; int ok = 0; double d = nargs >= 1 ? lval_as_num(args[0], &ok) : 0.0;
    out[0] = lval_num(sqrt(d)); return 1;
}
static int cf_math_min(LuaVM* vm, int nargs, LVal* args, LVal* out, int max_out) {
    (void)vm; (void)max_out; if (nargs < 1) return 0;
    LVal best = args[0]; int ok = 0; double bv = lval_as_num(best, &ok);
    for (int i = 1; i < nargs; i++) { double v = lval_as_num(args[i], &ok); if (v < bv) { bv = v; best = args[i]; } }
    out[0] = best; return 1;
}
static int cf_math_max(LuaVM* vm, int nargs, LVal* args, LVal* out, int max_out) {
    (void)vm; (void)max_out; if (nargs < 1) return 0;
    LVal best = args[0]; int ok = 0; double bv = lval_as_num(best, &ok);
    for (int i = 1; i < nargs; i++) { double v = lval_as_num(args[i], &ok); if (v > bv) { bv = v; best = args[i]; } }
    out[0] = best; return 1;
}
