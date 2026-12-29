#include <stdlib.h>
#include <stdio.h>

int backup(void)
{
    system("tar czf /tmp/backup.tgz /var/data");
    return 0;
}

int add(int a, int b)
{
    return a + b;
}
