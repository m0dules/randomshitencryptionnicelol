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

    LUNA_API int LUNA_derive_key(
        const char* password,
        const uint8_t* salt,
        size_t salt_len,
        uint32_t iterations,
        char* out_key,
        size_t out_key_len
    );

    /**
     * 2. Authenticated Encryption with Associated Data (AEAD):
     * Encrypts `input` while authenticating both `input` and unencrypted `ad`
     * (e.g. filename, timestamp, packet header) inside the 12-byte MAC tag.
     */
    LUNA_API int LUNA_process_aead(
        const uint8_t* input,
        size_t in_len,
        const uint8_t* ad,
        size_t ad_len,
        const char* key,
        uint8_t* output,
        size_t out_capacity,
        size_t* out_len,
        int decrypt
    );

    /**
     * 3. Chunked Streaming API (for large files without loading all into RAM):
     * Allocate a context with LUNA_stream_create(), feed arbitrary chunks with
     * LUNA_stream_update(), finalize padding & MAC tag with LUNA_stream_final(),
     * and free with LUNA_stream_destroy().
     */
    typedef struct LunaStreamCtx LunaStreamCtx;

    LUNA_API LunaStreamCtx* LUNA_stream_create(void);
    LUNA_API void LUNA_stream_destroy(LunaStreamCtx* ctx);

    /* On encrypt: writes 16-byte salt header to `header_out` (must be >= 16 bytes).
     * On decrypt: reads 16-byte salt header from `header_in` (must be >= 16 bytes). */
    LUNA_API int LUNA_stream_init(
        LunaStreamCtx* ctx,
        const char* key,
        const uint8_t* ad,
        size_t ad_len,
        uint8_t* salt_io,
        int decrypt
    );

    /* Feed any number of bytes. `out_buf` must be at least `in_len + 32` bytes. */
    LUNA_API int LUNA_stream_update(
        LunaStreamCtx* ctx,
        const uint8_t* in_buf,
        size_t in_len,
        uint8_t* out_buf,
        size_t out_capacity,
        size_t* out_written
    );

    /* On encrypt: writes final padded block + 12-byte MAC tag (`out_buf` >= 44 bytes).
     * On decrypt: `tag_in` must point to the trailing 12-byte MAC tag from the file;
     * writes final unpadded bytes (`out_buf` >= 32 bytes) and returns -4 if tampered. */
    LUNA_API int LUNA_stream_final(
        LunaStreamCtx* ctx,
        const uint8_t* tag_in,
        uint8_t* out_buf,
        size_t out_capacity,
        size_t* out_written
    );


#ifdef __cplusplus
}
#endif

#endif // LUNA_ENCRYPT_H

