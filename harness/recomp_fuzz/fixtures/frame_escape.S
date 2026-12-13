.intel_syntax noprefix
.code32
.section .text
.macro export name
.global \name
\name:
.endm
.macro outer name, callee, result
export \name
 call \callee
 mov eax, \result
 ret
.endm
outer outer_stack, out_stack, ecx
export out_stack
 push ecx
 lea eax, [esp]
 push eax
 call write_arg
 add esp, 4
 pop ecx
 ret
export write_arg
 mov eax, [esp+4]
 mov dword ptr [eax], 4
 ret
outer outer_eax, out_eax, ecx
export out_eax
 push ecx
 mov eax, esp
 call write_eax
 pop ecx
 ret
export write_eax
 mov dword ptr [eax], 4
 ret
outer outer_ecx, out_ecx, edx
export out_ecx
 push edx
 mov ecx, esp
 call write_ecx
 pop edx
 ret
export write_ecx
 mov dword ptr [ecx], 4
 ret
outer outer_edx, out_edx, eax
export out_edx
 push eax
 lea edx, [esp]
 call write_edx
 pop eax
 ret
export write_edx
 mov dword ptr [edx], 4
 ret
outer outer_indexed, out_indexed, ecx
export out_indexed
 push ecx
 xor edx, edx
 lea eax, [esp+edx*4]
 push eax
 call write_arg
 add esp, 4
 pop ecx
 ret
outer outer_partial, out_partial, ecx
export out_partial
 push ecx
 xor eax, eax
 mov ax, sp
 push eax
 call write_arg
 add esp, 4
 pop ecx
 ret
outer outer_simd, out_simd, ecx
export out_simd
 push ecx
 movd xmm0, esp
 movd eax, xmm0
 push eax
 call write_arg
 add esp, 4
 pop ecx
 ret
outer outer_join, out_join, ecx
export out_join
 push ecx
 test ebx, 1
 jz .Ldirect
 mov eax, esp
 xor edx, edx
 add eax, edx
 jmp .Ljoined
.Ldirect:
 lea eax, [esp]
.Ljoined:
 push eax
 call write_arg
 add esp, 4
 pop ecx
 ret
outer outer_retained, out_retained, ecx
export out_retained
 push ecx
 lea eax, [esp]
 mov dword ptr [0x18000], eax
 xor eax, eax
 call pure_ret
 mov dword ptr [esp], ecx
 call write_saved
 pop ecx
 ret
export write_saved
 mov eax, dword ptr [0x18000]
 mov dword ptr [eax], 4
 ret
outer outer_unknown_store, out_unknown_store, ecx
export out_unknown_store
 push ecx
 mov eax, esp
 mov dword ptr [0x18000], eax
 mov dword ptr [esp], ecx
 mov eax, dword ptr [0x18000]
 mov dword ptr [eax], 4
 pop ecx
 ret
outer outer_implicit, out_implicit, edx
export out_implicit
 push edx
 lea eax, [esp]
 mov dword ptr [0x18000], eax
 mov dword ptr [esp], edx
 mov edi, dword ptr [0x18000]
 mov eax, 4
 mov ecx, 1
 rep stosd
 pop edx
 ret
outer outer_branch, out_branch, ecx
export out_branch
 push ecx
 test ebx, 1
 jz .Lskip
 lea eax, [esp]
 push eax
 call write_arg
 add esp, 4
.Lskip:
 pop ecx
 ret
outer outer_preserve, preserve, ecx
export preserve
 push ecx
 call pure_ret
 pop ecx
 ret
export pure_ret
 ret
outer outer_leaf_frame, leaf_frame, ecx
export leaf_frame
 push ebp
 mov ebp, esp
 push ecx
 mov eax, dword ptr [esp]
 pop ecx
 leave
 ret
