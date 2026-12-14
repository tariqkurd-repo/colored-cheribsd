/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Codasip
 *
 * Derived in part from the PICASSO ("colored capabilities") CheriBSD
 * prototype for CHERI v9:
 *      Colored-Cap modifications:
 *      Author: Ruben Sturm, Merve Gulmez
 *      Copyright (c) 2025 Ericsson AB
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Codasip Xypicasso (PICASSO colour-based use-after-free protection) and
 * Zyfencervk (YFENCE.RVK) for RV64Y.
 *
 * The RVY LLVM does not know these instructions, so they are emitted with
 * .insn.  All of them are illegal on a CPU without Xypicasso (or with
 * mcfgctrl.EN_REVOKE=0), so callers must check that the extension is
 * enabled first: the kernel probes it (hw.xypicasso), and userland asks the
 * kernel for the colour table with
 * cheri_revoke_get_shadow(CHERI_REVOKE_SHADOW_COLOUR_TABLE).
 *
 * Encodings (RVY-A major opcode 0b1111011 = 0x7b, funct3 = 000):
 *   ycolr      rd, rs1       funct7 = 1111010 (0x7a), rs2 field = 01000 (x8)
 *   ycolw      rd, rs1, rs2  funct7 = 0111011 (0x3b)
 *   yfence.rvk rs1           funct7 = 0000000, rs2 = 0, rd = 0
 */

#ifndef _MACHINE_XYPICASSO_H_
#define	_MACHINE_XYPICASSO_H_

#include <sys/types.h>
#ifndef _KERNEL
#include <stdbool.h>
#endif

/* Width of the COL capability field (bits {[59:53],[42:28]} of the metadata). */
#define	XYPICASSO_COLBITS	22
#define	XYPICASSO_NCOLOURS	(1UL << XYPICASSO_COLBITS)
#define	XYPICASSO_COL_MAX	(XYPICASSO_NCOLOURS - 1)

/*
 * The colour table holds one enable bit per colour: 2^22 bits = 512 KB.
 * Xctbc.address[COLBITS-4:0] is read-only zero, so the table base is
 * aligned to its size.  Bit (col % 8) of byte (col / 8) is the enable for
 * col, and 1 means enabled.
 */
#define	XYPICASSO_CTABLE_SIZE	(XYPICASSO_NCOLOURS / 8)
#define	XYPICASSO_CTABLE_ALIGN	XYPICASSO_CTABLE_SIZE

/* CSR numbers. */
#define	XYPICASSO_CSR_MCTBC	0x7ea
#define	XYPICASSO_CSR_SCTBC	0x5ea
#define	XYPICASSO_CSR_VSCTBC	0x6ea

/* Exception causes. */
#define	XYPICASSO_CAUSE_LOAD_COLOUR_FAULT	26
#define	XYPICASSO_CAUSE_STORE_AMO_COLOUR_FAULT	27

#if __has_feature(capabilities)

/* Read the COL field of a capability. */
static __always_inline unsigned long
xyp_ycolr(const void * __capability c)
{
	unsigned long col;

	__asm __volatile(".insn r 0x7b, 0, 0x7a, %0, %1, x8"
	    : "=r" (col) : "C" (c));
	return (col);
}

/*
 * Colour an uncoloured, valid, unsealed capability.  The result is untagged
 * (no exception) if the input is coloured, sealed, malformed or if col does
 * not fit in COLBITS.
 */
static __always_inline void * __capability
xyp_ycolw(const void * __capability c, unsigned long col)
{
	void * __capability r;

	__asm __volatile(".insn r 0x7b, 0, 0x3b, %0, %1, %2"
	    : "=C" (r) : "C" (c), "r" (col));
	return (r);
}

/*
 * YFENCE.RVK rs1: order earlier explicit stores to the colour table before
 * the colour checks of younger accesses, synchronising the XLEN-bit word of
 * colour enables that contains the address in rs1.
 */
static __always_inline void
xyp_yfence_rvk(const volatile void * __capability addr)
{

	__asm __volatile(".insn r 0x7b, 0, 0, x0, %0, x0"
	    :: "C" (addr) : "memory");
}

/* YFENCE.RVK x0: synchronise all colour enables within Xctbc. */
static __always_inline void
xyp_yfence_rvk_all(void)
{

	__asm __volatile(".insn r 0x7b, 0, 0, x0, x0, x0" ::: "memory");
}

/* The 64-bit word of the colour table that holds the enable for col. */
#define	XYP_ENABLE_WORD(table, col)					\
	((volatile uint64_t * __capability)(table) + ((col) / 64))
#define	XYP_ENABLE_MASK(col)	(1UL << ((col) % 64))

/*
 * Enable a colour: set its bit, then YFENCE.RVK on the word, so that the
 * colour checks of younger accesses on this hart see it enabled.  Returns
 * true if the colour was disabled before, false if it was already enabled
 * (in use by another live allocation).
 */
static __inline bool
xyp_colour_enable(void * __capability table, unsigned long col)
{
	volatile uint64_t * __capability w = XYP_ENABLE_WORD(table, col);
	uint64_t old;

	__asm __volatile("amoor.d %0, %2, (%1)"
	    : "=r" (old) : "C" (w), "r" (XYP_ENABLE_MASK(col)) : "memory");
	xyp_yfence_rvk(w);
	return ((old & XYP_ENABLE_MASK(col)) == 0);
}

/*
 * Disable a colour with the recommended sequence (amoand.d.rl to clear the
 * enable with release ordering, then YFENCE.RVK on the word).  Returns true
 * if the colour was enabled before, false if it was already disabled (a
 * double free, or a free of a capability whose colour was already freed).
 */
static __inline bool
xyp_colour_disable(void * __capability table, unsigned long col)
{
	volatile uint64_t * __capability w = XYP_ENABLE_WORD(table, col);
	uint64_t mask = XYP_ENABLE_MASK(col);
	uint64_t old;

	__asm __volatile("amoand.d.rl %0, %2, (%1)"
	    : "=r" (old) : "C" (w), "r" (~mask) : "memory");
	xyp_yfence_rvk(w);
	return ((old & mask) != 0);
}

#endif /* __has_feature(capabilities) */

#ifdef _KERNEL
extern bool xypicasso_enabled;
extern vm_offset_t xypicasso_ctable_va;
extern void * __capability xypicasso_ctable_ucap;

void	xypicasso_init_hart(void);
void	xypicasso_pmap_switch(void);
struct trapframe;
bool	xypicasso_probe_trap(struct trapframe *frame);
struct vm_map;
bool	xypicasso_cap_colour_disabled(struct vm_map *map,
	    const void * __capability c);
#endif

#endif /* !_MACHINE_XYPICASSO_H_ */
