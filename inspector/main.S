// Linux x86-64, System V ABI. Only the fixed ELF header is read.
.equ EI_CLASS,4
.equ EI_DATA,5
.equ EI_VERSION,6
.equ ELFCLASS64,2
.equ ELFDATA2LSB,1
.equ EV_CURRENT,1
.equ EM_X86_64,62
.equ PN_XNUM,65535
.intel_syntax noprefix
.section .rodata
usage: .asciz "Usage: elf-inspect FILE"
io_error: .asciz "Cannot read a regular file (symlinks are not followed)."
invalid: .asciz "Invalid or unsupported header: expected little-endian x86-64 ELF64."
report: .asciz "ELF64 | little-endian | x86-64\nType: %u\nProgram headers: %u\nFile bytes: %ld\n"
.text
.global main
.type main, @function
main:
    push rbp
    mov rbp, rsp
    push rbx
    sub rsp, 216                  // stat at rbp-224; header at rbp-80
    cmp edi, 2
    jne .usage
    mov rdi, [rsi+8]
    mov esi, 0xa0800              // O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK
    xor eax, eax
    call open@PLT
    test eax, eax
    js .io
    mov ebx, eax
    mov edi, ebx
    lea rsi, [rbp-224]
    call fstat@PLT
    test eax, eax
    jne .close_error
    mov eax, [rbp-224+24]         // Linux x86-64 st_mode
    and eax, 0xf000
    cmp eax, 0x8000
    jne .close_error
    mov edi, ebx
    lea rsi, [rbp-80]
    mov edx, 64
    call read@PLT
    mov [rbp-16], rax
    mov edi, ebx
    call close@PLT
    cmp qword ptr [rbp-16], 0
    jl .io
    cmp qword ptr [rbp-16], 64
    jne .bad
    lea rax, [rbp-80]
    cmp dword ptr [rax], 0x464c457f
    jne .bad
    cmp byte ptr [rax+EI_CLASS], ELFCLASS64
    jne .bad
    cmp byte ptr [rax+EI_DATA], ELFDATA2LSB
    jne .bad
    cmp byte ptr [rax+EI_VERSION], EV_CURRENT
    jne .bad
    cmp word ptr [rax+18], EM_X86_64
    jne .bad
    cmp dword ptr [rax+20], EV_CURRENT
    jne .bad
    cmp word ptr [rax+52], 64
    jne .bad
    movzx edx, word ptr [rax+56]
    cmp edx, PN_XNUM             // extended counts need additional parsing
    je .bad
    mov rcx, [rbp-224+48]        // st_size
    cmp rcx, 64
    jl .bad
    test edx, edx
    jz .show
    cmp word ptr [rax+54], 56
    jne .bad
    mov r8, [rax+32]
    cmp r8, 64
    jb .bad
    imul r9, rdx, 56
    add r8, r9
    jc .bad
    cmp r8, rcx
    ja .bad
.show:
    movzx esi, word ptr [rax+16]
    lea rdi, [rip+report]
    xor eax, eax
    call printf@PLT
    xor eax, eax
    jmp .done
.close_error:
    mov edi, ebx
    call close@PLT
.io:
    lea rdx, [rip+io_error]
    jmp .fail
.usage:
    lea rdx, [rip+usage]
    jmp .fail
.bad:
    lea rdx, [rip+invalid]
.fail:
    mov edi, 2
    lea rsi, [rip+line]
    xor eax, eax
    call dprintf@PLT
    mov eax, 1
.done:
    add rsp, 216
    pop rbx
    pop rbp
    ret
.size main, .-main
.section .rodata
line: .asciz "%s\n"
.section .note.GNU-stack,"",@progbits
