set pagination off
set architecture i386:x86-64
target remote 127.0.0.1:1234
break *0x100022
continue
info registers
x/8i $rip
x/16bx $rbp+0x11f0c90
x/16gx $rbp+0x11f0c90
bt
