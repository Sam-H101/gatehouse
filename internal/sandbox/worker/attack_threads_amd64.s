//go:build attacktest

#include "textflag.h"

// func thread(flags, stack uintptr) (id uintptr)
TEXT ·thread(SB),NOSPLIT,$0-24
	MOVQ flags+0(FP), DI
	MOVQ stack+8(FP), SI
	XORQ DX, DX
	XORQ R10, R10
	XORQ R8, R8
	MOVQ $56, AX // clone
	SYSCALL
	CMPQ AX, $0
	JEQ  sleep
	MOVQ AX, id+16(FP)
	RET
sleep:
	MOVQ SP, DI
	XORQ SI, SI
	MOVQ $35, AX // nanosleep
	SYSCALL
	JMP sleep
