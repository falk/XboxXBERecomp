.intel_syntax noprefix
.section .text
.global caller, callsite, expected, alternate, kernel_caller, kernel_callsite
caller:
    push ebx
    mov ebx, ecx
    push esi
    mov esi, edx
    push edi
    mov edi, eax
    push ebp
    mov ebp, esp
    movdqu xmm0, xmmword ptr [0x14000]
 .ifdef AUTO
    call twice
    mov edx, 7
counted:
    add eax, esi
    dec edx
    jnz counted
    mov edx, 3
poll:
    add eax, dword ptr [0x14000]
    dec edx
    jnz poll
    mov edx, 3
with_call:
    call preserved
    add eax, esi
    dec edx
    jnz with_call
 .endif
    push 0x11223344
    mov eax, dword ptr [0x13000]
callsite:
 .ifdef AUTO
    call dword ptr [0x13000]
 .else
    call eax
 .endif
    add eax, ebx
    xor eax, esi
    add eax, edi
    movdqu xmmword ptr [0x14100], xmm0
    mov esp, ebp
    pop ebp
    pop edi
    pop esi
    pop ebx
    ret
.org 0x100
expected:
    mov eax, dword ptr [esp+4]
    add eax, ecx
    mov edx, 0xaabbccdd
    ret 4
.org 0x180
alternate:
    mov eax, dword ptr [esp+4]
    sub eax, ecx
    mov edx, 0x9876
    add ebx, 7
    xorps xmm0, xmm0
    ret 8
.org 0x200
kernel_caller:
kernel_callsite:
    call dword ptr [0x15000]
    ret

.ifdef AUTO
.org 0x300
preserved:
    add eax, esi
    ret
.org 0x320
twice:
    call preserved
    add esi, eax
    call preserved
    add eax, esi
    ret
.org 0x2000
    .long expected
.endif
