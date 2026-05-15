#define STB_XOBFS_IMPL
#include "../stb_xobfs.h"

void disp_hex(uint8_t *data, size_t len){
    for (size_t i = 0; i < len; i++)
        printf("%02x", data[i]);
    printf("\n");
}

int main(){
    char msg[512] = {0};
    for (int i = 0; i < 512; i++){
        msg[i] = 'A' + rand() % 52;
    }

    // printf("msg: %s\n", msg);
    const char *psk = "dpadsswordMegaPWD!&#@*$";

    for (int i = 0; i < 30; i++){
        uint8_t *obfuscated = NULL;
        ssize_t len = xobfs_obfs(
            (uint8_t *)msg, sizeof(msg),
            (uint8_t *)psk, strlen(psk),
            &obfuscated
        );

        if (len < 0) {
            fprintf(stderr, "[main] failed to call xobfs_obfs\n");
            return -1;
        }

        disp_hex(obfuscated, len);
        free(obfuscated);
    }

    // uint8_t *deobfuscated = NULL;
    // ssize_t delen = xobfs_deobfs(
    //     (uint8_t *)obfuscated, len,
    //     (uint8_t *)psk,        strlen(psk),
    //     &deobfuscated
    // );

    // if (delen < 0){
    //     fprintf(stderr, "[main] failed to call xobfs_deobfs\n");
    //     free(obfuscated);
    //     return -1;
    // }

    // printf("Got: %.*s\n", (int)delen, deobfuscated);

    // free(deobfuscated);
}
