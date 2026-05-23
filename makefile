# Makefile pour nmake, utilisant les outils Intel

all:
	cl.exe hello.c
	cl.exe injector.c /c
	cl.exe /TP inj_c_code.c /Ob3 /Os /O1 /c
	ml64.exe inj_asm_code_begin.asm /c
	ml64.exe inj_asm_code_end.asm /c
	link.exe injector.obj \
	inj_asm_code_begin.obj \
	inj_c_code.obj \
	inj_asm_code_end.obj \
	/out:injector.exe

# 	cl.exe inj_c_code.c /c
#	inj_c_code.obj \

inj:
	injector.exe hello.exe

clean:
	del hello.exe
	del *.obj
	del injector.exe

inj: all
	injector.exe hello.exe

distclean: clean
	del injector.exe