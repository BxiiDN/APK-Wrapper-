#!/usr/bin/env python3
"""Generate tests/unit/diff_cases.inc for the CPU differential test.

Each case is a short x86-64 snippet assembled with nasm. The test runs the
snippet natively on an x86-64 host and in the interpreter with the same random
inputs and compares registers, flags, XMM registers, MXCSR and scratch memory.

Register conventions inside snippets: RDI points at the state block and RSP is
the real stack; neither may be modified. Scratch memory is [rdi+288 .. rdi+415].

Usage: python3 tools/gen_diff_cases.py > tests/unit/diff_cases.inc
"""
import os
import subprocess
import sys
import tempfile

CF, PF, AF, ZF, SF, OF = 1, 4, 16, 64, 128, 2048
ALL = CF | PF | AF | ZF | SF | OF

PROLOGUE = """
bits 64
push rbx
push rbp
push r12
push r13
push r14
push r15
push rdi
ldmxcsr [rdi+272]
movdqu xmm0, [rdi+144]
movdqu xmm1, [rdi+160]
movdqu xmm2, [rdi+176]
movdqu xmm3, [rdi+192]
movdqu xmm4, [rdi+208]
movdqu xmm5, [rdi+224]
movdqu xmm6, [rdi+240]
movdqu xmm7, [rdi+256]
mov rax, [rdi+128]
push rax
popfq
mov rax, [rdi+0]
mov rcx, [rdi+8]
mov rdx, [rdi+16]
mov rbx, [rdi+24]
mov rbp, [rdi+40]
mov rsi, [rdi+48]
mov r8, [rdi+64]
mov r9, [rdi+72]
mov r10, [rdi+80]
mov r11, [rdi+88]
mov r12, [rdi+96]
mov r13, [rdi+104]
mov r14, [rdi+112]
mov r15, [rdi+120]
"""

EPILOGUE = """
bits 64
pushfq
mov rdi, [rsp+8]
mov [rdi+0], rax
mov [rdi+8], rcx
mov [rdi+16], rdx
mov [rdi+24], rbx
mov [rdi+40], rbp
mov [rdi+48], rsi
mov [rdi+64], r8
mov [rdi+72], r9
mov [rdi+80], r10
mov [rdi+88], r11
mov [rdi+96], r12
mov [rdi+104], r13
mov [rdi+112], r14
mov [rdi+120], r15
pop rax
mov [rdi+128], rax
movdqu [rdi+144], xmm0
movdqu [rdi+160], xmm1
movdqu [rdi+176], xmm2
movdqu [rdi+192], xmm3
movdqu [rdi+208], xmm4
movdqu [rdi+224], xmm5
movdqu [rdi+240], xmm6
movdqu [rdi+256], xmm7
stmxcsr [rdi+272]
pop rdi
pop r15
pop r14
pop r13
pop r12
pop rbp
pop rbx
ret
"""

# (asm, undefined-flag mask, mxcsr mode) ; mxcsr mode: 0 default, 1 vary rounding, 2 vary FTZ/DAZ
CASES = []


def add(asm, undef=0, mx=0):
    CASES.append((asm, undef, mx))


R = {8: ("al", "bl", "ah", "r9b"), 16: ("ax", "bx", "cx", "r9w"), 32: ("eax", "ebx", "ecx", "r9d"), 64: ("rax", "rbx", "rcx", "r9")}
MEM = {8: "byte", 16: "word", 32: "dword", 64: "qword"}

for bits, (a, b, c, d) in R.items():
    m = f"{MEM[bits]} [rdi+296]"
    for op in ["add", "adc", "sub", "sbb", "and", "or", "xor", "cmp", "test"]:
        u = AF if op in ("and", "or", "xor", "test") else 0
        add(f"{op} {a}, {b}", u)
        add(f"{op} {m}, {b}", u)
        if op != "test":
            add(f"{op} {b}, {m}", u)
        add(f"{op} {a}, 0x5a", u)
        add(f"{op} {d}, 0x7f", u)
        if bits > 8:
            add(f"{op} {b}, -3", u)
        if op not in ("cmp", "test"):
            add(f"lock {op} {m}, {b}", u)
    for op in ["inc", "dec", "neg", "not"]:
        add(f"{op} {a}")
        add(f"{op} {m}")
    for op in ["shl", "shr", "sar"]:
        add(f"{op} {a}, 1", AF)
        add(f"{op} {b}, 5", AF | OF)
        add(f"{op} {m}, 3", AF | OF)
        add(f"{op} {a}, cl", AF | OF | (CF if bits < 32 else 0))
    for op in ["rol", "ror"]:
        add(f"{op} {a}, 1")
        add(f"{op} {b}, 7", OF)
        add(f"{op} {a}, cl", OF)
    for op in ["rcl", "rcr"]:
        add(f"{op} {a}, 1")
        add(f"{op} {b}, 3", OF)
        add(f"{op} {a}, cl", OF)
    add(f"mul {b}", SF | ZF | AF | PF)
    add(f"imul {b}", SF | ZF | AF | PF)
    add(f"mul {m}", SF | ZF | AF | PF)
    if bits > 8:
        add(f"imul {a}, {b}", SF | ZF | AF | PF)
        add(f"imul {a}, {b}, 1234", SF | ZF | AF | PF)
        add(f"imul {a}, {m}, -7", SF | ZF | AF | PF)
        add(f"xadd {m}, {b}")
        add(f"lock xadd {m}, {b}")
        add(f"cmpxchg {m}, {b}")
        add(f"lock cmpxchg {m}, {b}")
        add(f"cmpxchg {c}, {b}")
        add(f"bt {a}, {b}", OF | SF | AF | PF)
        add(f"bts {a}, 5", OF | SF | AF | PF)
        add(f"btr {b}, {c}", OF | SF | AF | PF)
        add(f"btc {m}, 9", OF | SF | AF | PF)
        add(f"and {c}, 63\nbts {m}, {c}", OF | SF | AF | PF) if bits > 16 else None
        add(f"and {c}, 63\nneg {c}\nadd {c}, 31\nbtr {m}, {c}", OF | SF | AF | PF) if bits > 16 else None
        add(f"popcnt {a}, {b}")
        add(f"lzcnt {a}, {b}", OF | SF | AF | PF)
        add(f"tzcnt {a}, {m}", OF | SF | AF | PF)
        add(f"bts {b}, 3\nbsf {a}, {b}", OF | SF | AF | PF | CF)
        add(f"bts {b}, 1\nbsr {a}, {b}", OF | SF | AF | PF | CF)
        add(f"xchg {a}, {b}")
        add(f"xchg {m}, {b}")
    if bits >= 32:
        add(f"shld {a}, {b}, 7", AF | OF)
        add(f"shrd {a}, {b}, 13", AF | OF)
        add(f"shld {m}, {b}, 1", AF)
        add(f"shrd {a}, {b}, cl", AF | OF)
        add(f"bswap {a}")
    if bits == 8:
        add("add ah, bh")
        add("sub ch, dh")
        add("xchg ah, al")
        add("mov bh, al")

# division: keep inputs legal so the native run cannot trap
add("xor edx, edx\nor ebx, 1\ndiv ebx", ALL)
add("xor edx, edx\nor rbx, 1\ndiv rbx", ALL)
add("cdq\nand ebx, 0x7fffffff\nor ebx, 1\nidiv ebx", ALL)
add("cqo\nshr rbx, 1\nor rbx, 1\nidiv rbx", ALL)
add("and eax, 0x7fff\nor bl, 0x80\ndiv bl", ALL)
add("and eax, 0x3f\nor bl, 0x80\nidiv bl", ALL)
add("xor edx, edx\nor bx, 0x8000\ndiv bx", ALL)

for cc in ["o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"]:
    add(f"set{cc} al")
    add(f"cmov{cc} eax, ebx")
    add(f"cmov{cc} rcx, [rdi+296]")
    add(f"cmov{cc} r9w, bx")

add("movzx eax, bl")
add("movzx rax, word [rdi+296]")
add("movsx eax, bl")
add("movsx rcx, word [rdi+300]")
add("movsxd rax, ebx")
add("movsxd rdx, dword [rdi+296]")
add("lea rax, [rbx+rcx*4+0x1234]")
add("lea eax, [rbx+rcx*8-5]")
add("lea r10, [rbx+r9*2]")
add("cbw")
add("cwde")
add("cdqe")
add("cwd")
add("cdq")
add("cqo")
add("lahf")
add("sahf")
add("cmc")
add("clc")
add("stc")
add("mov eax, ebx")
add("mov ax, bx")
add("mov al, 0x80")
add("mov rax, 0x123456789abcdef0")
add("mov rax, -5")
add("mov qword [rdi+296], -2")
add("mov dword [rdi+300], -3")
add("mov word [rdi+302], -4")
add("mov r9, 0x7fffffff")
add("push -7\npop rcx")
add("push 0x12345678\npop rcx")
add("mov qword [rdi+296], rax\nmov ebx, [rdi+298]")
add("push rax\npush rbx\npop rcx\npop rdx")
add("pushfq\npop rax", 0)
add("and eax, 0x8d5\npush rax\npopfq\npushfq\npop rbx")
add("xlatb")  # rbx random; replaced below by a safe version
CASES.pop()
add("and eax, 0x7f\nlea rbx, [rdi+288]\nxlatb")
add("mov ecx, 8\nlea rsi, [rdi+288]\nlea r8, [rdi+352]\nxchg rdi, r8\nrep movsb\nxchg rdi, r8")
add("cld\nmov ecx, 5\nlea r8, [rdi+300]\nxchg rdi, r8\nrep stosd\nxchg rdi, r8")
add("cld\nlea rsi, [rdi+288]\nlodsq")

# SSE / SSE2 (float lanes get special values from the test driver)
for op in ["addps", "subps", "mulps", "divps", "minps", "maxps", "sqrtps",
           "addpd", "subpd", "mulpd", "divpd", "minpd", "maxpd", "sqrtpd",
           "andps", "andnps", "orps", "xorps", "unpcklps", "unpckhps", "unpcklpd", "unpckhpd",
           "paddb", "paddw", "paddd", "paddq", "psubb", "psubw", "psubd", "psubq",
           "paddsb", "paddsw", "paddusb", "paddusw", "psubsb", "psubsw", "psubusb", "psubusw",
           "pmullw", "pmulhw", "pmulhuw", "pmuludq", "pmaddwd", "psadbw", "pavgb", "pavgw",
           "pminub", "pmaxub", "pminsw", "pmaxsw", "pcmpeqb", "pcmpeqw", "pcmpeqd",
           "pcmpgtb", "pcmpgtw", "pcmpgtd", "pand", "pandn", "por", "pxor",
           "punpcklbw", "punpckhbw", "punpcklwd", "punpckhwd", "punpckldq", "punpckhdq",
           "punpcklqdq", "punpckhqdq", "packsswb", "packuswb", "packssdw",
           "psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad"]:
    mx = 2 if op[-2:] in ("ps", "pd") and op[:3] in ("add", "sub", "mul", "div", "min", "max", "sqr") else 0
    add(f"{op} xmm0, xmm1", 0, mx)
for op in ["addss", "subss", "mulss", "divss", "minss", "maxss", "sqrtss",
           "addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd", "sqrtsd"]:
    add(f"{op} xmm0, xmm1", 0, 2)
    add(f"{op} xmm2, [rdi+296]", 0, 0)
for k in range(8):
    add(f"cmpps xmm0, xmm1, {k}")
    add(f"cmppd xmm2, xmm3, {k}")
    add(f"cmpss xmm0, xmm1, {k}")
    add(f"cmpsd xmm0, xmm1, {k}")
for op in ["comiss", "ucomiss", "comisd", "ucomisd"]:
    add(f"{op} xmm0, xmm1")
add("cvtsi2ss xmm0, eax")
add("cvtsi2ss xmm0, rax", 0, 1)
add("cvtsi2sd xmm0, rax", 0, 1)
add("cvtsi2sd xmm1, dword [rdi+296]")
add("cvtss2sd xmm0, xmm1")
add("cvtsd2ss xmm0, xmm1", 0, 1)
add("cvttss2si eax, xmm1")
add("cvttss2si rax, xmm1")
add("cvttsd2si eax, xmm1")
add("cvttsd2si rax, xmm1")
add("cvtss2si eax, xmm1", 0, 1)
add("cvtsd2si rax, xmm1", 0, 1)
add("cvtdq2ps xmm0, xmm1", 0, 1)
add("cvtdq2pd xmm0, xmm1")
add("cvtps2dq xmm0, xmm1", 0, 1)
add("cvttps2dq xmm0, xmm1")
add("cvtpd2dq xmm0, xmm1", 0, 1)
add("cvttpd2dq xmm0, xmm1")
add("cvtps2pd xmm0, xmm1")
add("cvtpd2ps xmm0, xmm1", 0, 1)
add("shufps xmm0, xmm1, 0x4e")
add("shufps xmm0, xmm1, 0xb1")
add("shufpd xmm0, xmm1, 2")
add("pshufd xmm0, xmm1, 0x1b")
add("pshuflw xmm0, xmm1, 0x93")
add("pshufhw xmm0, xmm1, 0x39")
add("psllw xmm0, 3")
add("pslld xmm0, 31")
add("psllq xmm0, 40")
add("psrlw xmm0, 15")
add("psrad xmm0, 7")
add("psraw xmm0, 20")
add("pslldq xmm0, 5")
add("psrldq xmm0, 11")
add("pmovmskb eax, xmm1")
add("movmskps eax, xmm1")
add("movmskpd ecx, xmm1")
add("pextrw eax, xmm1, 3")
add("pinsrw xmm0, eax, 5")
add("movd xmm0, eax")
add("movd ebx, xmm1")
add("movq xmm0, rax")
add("movq rax, xmm1")
add("movq xmm0, xmm1")
add("movq xmm0, [rdi+296]")
add("movss xmm0, xmm1")
add("movss xmm0, [rdi+296]")
add("movss [rdi+300], xmm1")
add("movsd xmm0, xmm1")
add("movsd xmm0, [rdi+296]")
add("movlps xmm0, [rdi+296]")
add("movhps xmm0, [rdi+296]")
add("movhpd [rdi+296], xmm1")
add("movlhps xmm0, xmm1")
add("movhlps xmm0, xmm1")
add("movaps xmm0, [rdi+288]")
add("movups xmm0, [rdi+291]")
add("movdqu [rdi+293], xmm2")
add("movapd [rdi+304], xmm3")
add("stmxcsr [rdi+296]")

# x87 at 53-bit precision (the Windows default control word)
X87_PRE = "mov word [rdi+400], 0x27f\nfninit\nfldcw [rdi+400]\n"
for op in ["fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr"]:
    add(X87_PRE + f"fld qword [rdi+288]\n{op} qword [rdi+296]\nfstp qword [rdi+304]")
    add(X87_PRE + f"fld qword [rdi+288]\nfld qword [rdi+296]\n{op}p st1, st0\nfstp qword [rdi+304]")
    add(X87_PRE + f"fld dword [rdi+288]\n{op} dword [rdi+296]\nfstp dword [rdi+304]")
add(X87_PRE + "fild dword [rdi+288]\nfistp qword [rdi+296]")
add(X87_PRE + "fld qword [rdi+288]\nfistp dword [rdi+296]")
add(X87_PRE + "fld qword [rdi+288]\nfisttp qword [rdi+296]")
add(X87_PRE + "fld qword [rdi+288]\nfsqrt\nfstp qword [rdi+304]")
add(X87_PRE + "fld qword [rdi+288]\nfabs\nfchs\nfstp qword [rdi+304]")
add(X87_PRE + "fld qword [rdi+288]\nfrndint\nfstp qword [rdi+304]")
add(X87_PRE + "fld qword [rdi+288]\nfld qword [rdi+296]\nfcomip st0, st1\nfstp st0", OF | SF | AF)
add(X87_PRE + "fld qword [rdi+288]\nfld qword [rdi+296]\nfucomip st0, st1\nfstp st0", OF | SF | AF)
add(X87_PRE + "fld qword [rdi+288]\nfcomp qword [rdi+296]\nfnstsw ax\nand ax, 0x4500")
add(X87_PRE + "fld qword [rdi+288]\nfstp tword [rdi+320]\nfld tword [rdi+320]\nfstp qword [rdi+304]")
add(X87_PRE + "fld1\nfldz\nfaddp\nfldpi\nfmulp\nfstp qword [rdi+304]")
add(X87_PRE + "fld qword [rdi+288]\nfxch st1\nfld qword [rdi+296]\nfxch\nfstp qword [rdi+304]\nfstp st0\nfstp st0")


def nasm(src):
    with tempfile.TemporaryDirectory() as td:
        s = os.path.join(td, "a.asm")
        o = os.path.join(td, "a.bin")
        with open(s, "w") as f:
            f.write(src)
        r = subprocess.run(["nasm", "-f", "bin", "-o", o, s], capture_output=True, text=True)
        if r.returncode:
            raise SystemExit(f"nasm failed for:\n{src}\n{r.stderr}")
        return open(o, "rb").read()


def cbytes(b):
    return "".join(f"\\x{x:02x}" for x in b)


def main():
    out = []
    out.append("// Generated by tools/gen_diff_cases.py. Do not edit by hand.")
    pro = nasm(PROLOGUE)
    epi = nasm(EPILOGUE)
    out.append(f'static const char kPrologue[] = "{cbytes(pro)}";')
    out.append(f"static const unsigned kPrologueLen = {len(pro)};")
    out.append(f'static const char kEpilogue[] = "{cbytes(epi)}";')
    out.append(f"static const unsigned kEpilogueLen = {len(epi)};")
    out.append("static const DiffCase kCases[] = {")
    for asm, undef, mx in CASES:
        b = nasm("bits 64\n" + asm + "\n")
        name = asm.replace("\n", "; ").replace('"', "'")
        out.append(f'  {{"{name}", "{cbytes(b)}", {len(b)}, 0x{undef:x}, {mx}}},')
    out.append("};")
    print("\n".join(out))
    print(f"// {len(CASES)} cases", file=sys.stderr)


if __name__ == "__main__":
    main()
