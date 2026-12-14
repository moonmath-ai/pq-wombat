/* lot_h_check.c -- compile-time check of lot.h against lotlib.c (built by `make test-api`; never linked).
 * The prototypes of lot.h must be compatible with the definitions of lotlib.c (the compiler rejects a conflicting
 * redeclaration), and the public structs must have the layout of the library's. SPDX-License-Identifier: MIT */
#include <stddef.h>
#define lot_info_t lot_h_info_t
#define lot_ctx_t lot_h_ctx_t
#define LOT_H_TYPES_ONLY
#include "lot.h" /* the public struct definitions, under other names */
#undef LOT_H_TYPES_ONLY
#undef lot_info_t
#undef lot_ctx_t
#include "lotlib.c"
#define LOT_H_NO_TYPES
#include "lot.h" /* the prototypes, redeclared after the definitions */

#define SAME(T, U, f) _Static_assert(offsetof(T, f) == offsetof(U, f) && sizeof(((T *)0)->f) == sizeof(((U *)0)->f), #f)
_Static_assert(sizeof(lot_h_info_t) == sizeof(lot_info_t), "lot_info_t size");
SAME(lot_h_info_t, lot_info_t, k); SAME(lot_h_info_t, lot_info_t, depth); SAME(lot_h_info_t, lot_info_t, r);
SAME(lot_h_info_t, lot_info_t, logq); SAME(lot_h_info_t, lot_info_t, logb); SAME(lot_h_info_t, lot_info_t, pc);
SAME(lot_h_info_t, lot_info_t, pstar); SAME(lot_h_info_t, lot_info_t, mode); SAME(lot_h_info_t, lot_info_t, q);
SAME(lot_h_info_t, lot_info_t, flags); SAME(lot_h_info_t, lot_info_t, leaves); SAME(lot_h_info_t, lot_info_t, wire_bytes);
SAME(lot_h_info_t, lot_info_t, root_bytes); SAME(lot_h_info_t, lot_info_t, opening_bytes);
SAME(lot_h_info_t, lot_info_t, wit_bytes); SAME(lot_h_info_t, lot_info_t, sigma_s);
SAME(lot_h_info_t, lot_info_t, par_id); SAME(lot_h_info_t, lot_info_t, seed_crs);
_Static_assert(sizeof(lot_h_ctx_t) == sizeof(lot_ctx_t), "lot_ctx_t size");
SAME(lot_h_ctx_t, lot_ctx_t, sid); SAME(lot_h_ctx_t, lot_ctx_t, sid_len); SAME(lot_h_ctx_t, lot_ctx_t, snd);
SAME(lot_h_ctx_t, lot_ctx_t, snd_len); SAME(lot_h_ctx_t, lot_ctx_t, ssid);
_Static_assert(LOT_ABI_VERSION == 2, "ABI version");
