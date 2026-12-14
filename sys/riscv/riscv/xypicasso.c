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
 * Xypicasso detection and per-hart colour table (sctbc) setup.
 *
 * Every CHERI process gets its own 512 KB colour table, mapped at the same
 * user virtual address (sv_xypicasso_ctable) in each address space, see
 * vm_map_install_xypicasso_ctable().  sctbc holds a virtual address, so a
 * single constant sctbc value selects the table of whichever address space
 * is active.  sctbc is therefore written once per hart, and context
 * switches only need a YFENCE.RVK x0 after the satp change (colour caches
 * may be indexed by virtual address).
 *
 * The extension is detected at boot by executing csrr sctbc, ycolw and
 * ycolr with a trap hook that skips illegal instructions.  The tunable
 * hw.xypicasso=0 disables it even if present.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>

#include <cheri/cheri.h>
#include <cheri/cheric.h>

#include <machine/frame.h>
#include <machine/riscvreg.h>
#include <machine/xypicasso.h>

bool xypicasso_enabled = false;

static int xypicasso_tunable = 1;
SYSCTL_INT(_hw, OID_AUTO, xypicasso_allow, CTLFLAG_RDTUN,
    &xypicasso_tunable, 0,
    "Use Xypicasso colour checks if the CPU implements them (tunable)");
SYSCTL_BOOL(_hw, OID_AUTO, xypicasso, CTLFLAG_RD, &xypicasso_enabled, 0,
    "Xypicasso colour-based use-after-free protection is enabled");

/* User virtual address of the colour table, set by elf64_register_sysvec. */
vm_offset_t xypicasso_ctable_va;
SYSCTL_ULONG(_hw, OID_AUTO, xypicasso_ctable, CTLFLAG_RD,
    &xypicasso_ctable_va, 0, "User virtual address of the colour table");

/* sctbc value: user capability to the table, LOAD permission only. */
void * __capability xypicasso_ctable_ucap;

static volatile bool xypicasso_probing;
static volatile bool xypicasso_probe_faulted;

/*
 * Called by do_trap_supervisor() for an illegal instruction.  While probing,
 * skip the (32-bit) instruction and record the fault.
 */
bool
xypicasso_probe_trap(struct trapframe *frame)
{

	if (!xypicasso_probing)
		return (false);
	xypicasso_probe_faulted = true;
	frame->tf_sepc += 4;
	return (true);
}

static bool
xypicasso_probe(void)
{
	void * __capability ctb;
	void * __capability c;
	unsigned long col;
	int local;

	xypicasso_probe_faulted = false;
	xypicasso_probing = true;
	__compiler_membar();

	/* The CSR must exist. */
	__asm __volatile("csrr %0, 0x5ea" : "=C" (ctb));
	if (xypicasso_probe_faulted)
		goto out;

	/*
	 * YCOLW and YCOLR must decode, and COL must have XYPICASSO_COLBITS
	 * bits: colour a valid uncoloured capability with the largest colour
	 * and read it back.
	 */
	c = xyp_ycolw((void * __capability)&local, XYPICASSO_COL_MAX);
	if (xypicasso_probe_faulted)
		goto out;
	col = xyp_ycolr(c);
	if (xypicasso_probe_faulted)
		goto out;
	if (!cheri_tag_get(c) || col != XYPICASSO_COL_MAX) {
		printf("xypicasso: YCOLW/YCOLR self-test failed (tag %d col "
		    "%#lx)\n", (int)cheri_tag_get(c), col);
		xypicasso_probe_faulted = true;
		goto out;
	}

	/* YFENCE.RVK must decode too. */
	xyp_yfence_rvk_all();

out:
	__compiler_membar();
	xypicasso_probing = false;
	(void)ctb;
	return (!xypicasso_probe_faulted);
}

void
xypicasso_init_hart(void)
{

	if (!xypicasso_enabled)
		return;
	__asm __volatile("csrw 0x5ea, %0" :: "C" (xypicasso_ctable_ucap));
	/* Required after a write to Xctbc, before the next coloured access. */
	xyp_yfence_rvk_all();
}

void
xypicasso_pmap_switch(void)
{

	if (!xypicasso_enabled)
		return;
	/*
	 * The colour table is addressed by virtual address and a new satp
	 * selects a different table: synchronise all colour enables.
	 */
	xyp_yfence_rvk_all();
}

/*
 * Return true if c is a coloured capability whose colour is disabled in the
 * colour table of map.  Kernel paths that hold user pages and then access
 * them through the direct map (vm_fault_quick_hold_pages() callers such as
 * vn_io_fault, physio, pipe direct writes, aio) bypass the hardware colour
 * check, so they must call this first.  The table is only readable for the
 * current address space; for another map no check is made.  If the enable
 * word cannot be read (e.g. a non-resident page with page faults disabled)
 * the colour is treated as disabled, which is also its value if the page
 * was never written.
 */
bool
xypicasso_cap_colour_disabled(vm_map_t map, const void * __capability c)
{
	const void * __capability w;
	unsigned long col;
	int64_t word;

	if (!xypicasso_enabled || !cheri_tag_get(c))
		return (false);
	col = xyp_ycolr(c);
	if (col == 0)
		return (false);
	if (curproc == NULL || map != &curproc->p_vmspace->vm_map)
		return (false);
	w = cheri_address_set(xypicasso_ctable_ucap,
	    xypicasso_ctable_va + (col / 64) * sizeof(uint64_t));
	if (fueword64(w, &word) != 0)
		return (true);
	return ((word & XYP_ENABLE_MASK(col)) == 0);
}

static void
xypicasso_init(void *arg __unused)
{

	TUNABLE_INT_FETCH("hw.xypicasso_allow", &xypicasso_tunable);
	if (xypicasso_tunable == 0) {
		printf("xypicasso: disabled by hw.xypicasso_allow=0\n");
		return;
	}
	if (xypicasso_ctable_va == 0) {
		printf("xypicasso: no colour table address, disabled\n");
		return;
	}
	if (!xypicasso_probe()) {
		if (bootverbose)
			printf("xypicasso: not implemented by this CPU\n");
		return;
	}

	/*
	 * sctbc: a read-only user capability bounded to the table.  The
	 * colour table read uses the privilege of the access, so the table
	 * is an ordinary user mapping.
	 */
	xypicasso_ctable_ucap = cheri_capability_build_user_data(CHERI_PERM_LOAD,
	    xypicasso_ctable_va, XYPICASSO_CTABLE_SIZE, xypicasso_ctable_va);
	xypicasso_enabled = true;
	xypicasso_init_hart();
	printf("xypicasso: colour-based use-after-free protection enabled, "
	    "%d-bit colours, colour table at %#lx\n", XYPICASSO_COLBITS,
	    (u_long)xypicasso_ctable_va);
}
SYSINIT(xypicasso, SI_SUB_EXEC, SI_ORDER_ANY, xypicasso_init, NULL);
