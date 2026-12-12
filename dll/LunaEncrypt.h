#pragma once
#ifndef LUNA_ENCRYPT_H
#define LUNA_ENCRYPT_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifdef LUNA_EXPORTS
#define LUNA_API __declspec(dllexport)
#else
#define LUNA_API __declspec(dllimport)
#endif
#else
#define LUNA_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define LUNA_SALT_LEN  16
#define LUNA_TAG_LEN   12
#define LUNA_BLOCK_PAD 32
#define LUNA_OVERHEAD  (LUNA_SALT_LEN + LUNA_TAG_LEN + LUNA_BLOCK_PAD) /* 60 bytes max */

    LUNA_API int LUNA_process_text(
        const char* input,
        const char* key,
        char* output,
        size_t out_size,
        int decrypt
    );

    LUNA_API int LUNA_audit_modes(
        const char* key,
        uint32_t* modes_out,
        size_t steps
    );

    LUNA_API int LUNA_process_bytes(
        const uint8_t* input,
        size_t in_len,
        const char* key,
        uint8_t* output,
        size_t out_capacity,
        size_t* out_len,
        int decrypt
    );


#ifdef __cplusplus
}
#endif

#endif // LUNA_ENCRYPT_H
