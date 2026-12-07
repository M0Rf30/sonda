set pagination off
set disable-randomization on
starti
break *0x555555555380
continue
info registers
x/16gx $rsp
bt
info proc mappings
x/20i $pc
kill
echo CAPTURE-DONE\n
quit
