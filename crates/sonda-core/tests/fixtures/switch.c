/* Test fixture for sonda-core's jump-table resolution: a dense switch that GCC compiles to
 * `cmp; ja default; lea table; movsxd; add; jmp`.
 *
 * Build (committed result: switch.bin):
 *   gcc -O2 -fPIE -pie -fcf-protection=none -fno-reorder-blocks-and-partition -s -o switch.bin switch.c
 */
#include <stdio.h>
#include <stdlib.h>

__attribute__((noinline)) int dispatch(int op, int a, int b)
{
    switch (op) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return a / (b | 1);
    case 4: return a % (b | 1);
    case 5: return a & b;
    case 6: return a | b;
    case 7: return a ^ b;
    case 8: return a << (b & 31);
    case 9: return a >> (b & 31);
    case 10: puts("ten"); return a;
    case 11: puts("eleven"); return b;
    default: return -1;
    }
}

int main(int argc, char **argv)
{
    int op = argc > 1 ? atoi(argv[1]) : 0;
    printf("%d\n", dispatch(op, argc * 7, argc + 3));
    return 0;
}
