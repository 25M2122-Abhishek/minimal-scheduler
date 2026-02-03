#include <unistd.h>
#include <stdio.h>
int main() {
    while (1)
    {
        printf("Hello, sched_ext!\n");
        sleep(1);
    }
    return 0;
}