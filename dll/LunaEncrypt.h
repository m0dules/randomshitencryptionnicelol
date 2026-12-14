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
#define LUNA_TAG_LEN   20
#define LUNA_BLOCK_PAD 32
#define LUNA_OVERHEAD  (LUNA_SALT_LEN + LUNA_TAG_LEN + LUNA_BLOCK_PAD) /* 68 bytes max */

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

    typedef struct LunaStreamCtx LunaStreamCtx;

    LUNA_API LunaStreamCtx* LUNA_stream_create(void);
    LUNA_API void LUNA_stream_destroy(LunaStreamCtx* ctx);

    LUNA_API int LUNA_stream_init(
        LunaStreamCtx* ctx,
        const char* key,
        const uint8_t* ad,
        size_t ad_len,
        uint8_t* salt_io,
        int decrypt
    );

    LUNA_API int LUNA_stream_update(
        LunaStreamCtx* ctx,
        const uint8_t* in_buf,
        size_t in_len,
        uint8_t* out_buf,
        size_t out_capacity,
        size_t* out_written
    );

    LUNA_API int LUNA_stream_final(
        LunaStreamCtx* ctx,
        const uint8_t* tag_in,
        uint8_t* out_buf,
        size_t out_capacity,
        size_t* out_written
    );

    LUNA_API void LUNA_secure_zero(void* ptr, size_t len);

    LUNA_API int LUNA_hash(
        const uint8_t* input,
        size_t in_len,
        uint8_t* digest_out,
        size_t out_len,
        char* hex_out
    );

    LUNA_API int LUNA_ratchet_key(
        const char* current_key,
        char* next_key_out,
        char* message_key_out,
        size_t key_len
    );

    LUNA_API int LUNA_encrypt_multi(
        const uint8_t* input,
        size_t in_len,
        const char* const* recipient_keys,
        size_t num_recipients,
        uint8_t* output,
        size_t out_capacity,
        size_t* out_len
    );

    LUNA_API int LUNA_decrypt_multi(
        const uint8_t* input,
        size_t in_len,
        const char* recipient_key,
        uint8_t* output,
        size_t out_capacity,
        size_t* out_len
    );

    LUNA_API int LUNA_split_key(
        const uint8_t* secret,
        size_t secret_len,
        uint8_t threshold,
        uint8_t total_shares,
        uint8_t** shares_out,
        size_t share_capacity
    );

    LUNA_API int LUNA_combine_key(
        const uint8_t* const* shares_in,
        size_t num_shares,
        size_t secret_len,
        uint8_t* secret_out
    );

    LUNA_API int LUNA_derive_key_memhard(
        const char* password,
        const uint8_t* salt,
        size_t salt_len,
        uint32_t memory_kb,
        uint32_t passes,
        char* out_key,
        size_t out_key_len
    );

    LUNA_API int32_t LUNA_totp_generate(
        const char* secret_key,
        uint64_t unix_timestamp,
        int digits
    );

    LUNA_API int LUNA_totp_verify(
        const char* secret_key,
        uint64_t unix_timestamp,
        int32_t code,
        int digits,
        int window_steps
    );

    LUNA_API int LUNA_fpe_process(
        const char* input,
        const char* key,
        char* output,
        size_t out_size,
        int alnum_mode,
        int decrypt
    );

    LUNA_API int LUNA_prove_key(
        const char* secret_key,
        const uint8_t* challenge,
        size_t challenge_len,
        const char* context,
        uint8_t proof_out[32]
    );

    LUNA_API int LUNA_verify_key_proof(
        const char* secret_key,
        const uint8_t* challenge,
        size_t challenge_len,
        const char* context,
        const uint8_t proof_in[32]
    );

    LUNA_API int LUNA_entropy_to_mnemonic(
        const uint8_t* entropy,
        size_t entropy_len,
        char* mnemonic_out,
        size_t out_size
    );

    LUNA_API int LUNA_mnemonic_to_entropy(
        const char* mnemonic,
        uint8_t* entropy_out,
        size_t out_capacity,
        size_t* entropy_len_out
    );

#define LUNA_SIG_PUBKEY_LEN  32
#define LUNA_SIG_PRIVKEY_LEN 2048
#define LUNA_SIG_RAND_LEN    16
#define LUNA_SIGNATURE_LEN   (2048 + LUNA_SIG_RAND_LEN)

    LUNA_API int LUNA_sign_keygen(
        const char* seed_key,
        uint8_t public_key_out[LUNA_SIG_PUBKEY_LEN],
        uint8_t private_key_out[LUNA_SIG_PRIVKEY_LEN]
    );

    LUNA_API int LUNA_sign_message(
        const uint8_t* message,
        size_t msg_len,
        const uint8_t private_key[LUNA_SIG_PRIVKEY_LEN],
        uint8_t signature_out[LUNA_SIGNATURE_LEN]
    );

    LUNA_API int LUNA_verify_signature(
        const uint8_t* message,
        size_t msg_len,
        const uint8_t signature[LUNA_SIGNATURE_LEN],
        const uint8_t public_key[LUNA_SIG_PUBKEY_LEN]
    );

#ifdef __cplusplus
}
#endif

#endif // LUNA_ENCRYPT_H

