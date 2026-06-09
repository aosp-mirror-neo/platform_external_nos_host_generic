/*
 * Copyright (C) 2022 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Disable clang-format for imported file.
// clang-format off
#include <stdint.h>

/* Local definition of htobe64 for portability - not available on baremetal
 * V32 toolchain apparently. */
#if (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
static inline uint64_t htobe64(uint64_t a) {
    return __builtin_bswap64(a);

}
#else
static inline uint64_t htobe64(uint64_t a) {
    return a;
}
#endif

#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <string.h>

#include "noise_crypto_hal.h"

#ifdef USE_PLATFORM_SPECIFIC_NOISE_DEBUG_MACRO
/* Include platform specific MACRO for noise debug log */
#include "noise_debug.h"
#else

#define noise_error(x...) \
    do {                  \
    } while (0)

#define noise_warning(x...) \
    do {                    \
    } while (0)

#endif

/* noise_check() -
 * The first occurrence of EXPR is not evaluated due to the sizeof,
 * but will trigger any pedantic warnings masked by the __extension__
 * for the second occurrence.  The ternary operator is required to
 * support function pointers and bit fields in this context, and to
 * suppress the evaluation of variable length arrays.
 * Note: We don't want to trigger data abort exception when expr is
 * not true. So we return noise specific error code. Reference from
 * https://github.com/lattera/glibc/blob/master/assert/assert.h
 */
#define noise_check(expr) noise_error("check");                          \
    ((void)sizeof((expr) ? 1 : 0), __extension__({ \
         if (expr)                                 \
             ; /* empty */                         \
         else                                      \
             return NOISE_ERR_INVALID_ARGUMENTS;   \
     }))

/*
 * Noise protocol helper functions
 *
 * Reference:
 *
 * [NOISE] The Noise Protocol Framework.
 * Revision: 34
 * Date: 2018-07-11
 * Section 4 and 5 from
 * http://www.noiseprotocol.org/noise.html
 */

static const uint8_t protocol_name_str[] = "Noise_NNpsk0_P256_AESGCM_SHA256";

/* protocol_name_str size should not **be** larger than NOISE_SHA256_DIGEST_SIZE
 */
static_assert(sizeof(protocol_name_str) <= NOISE_SHA256_DIGEST_SIZE,
              "Use SHA256(protocol_name_str) hard code if"
              "sizeof(protocol_name_str) > NOISE_SHA256_DIGEST_SIZE");

/**
 * [NOISE] Section 5.2 InitializeSymmetric(protocol_name)
 * noise_initialize_symmetric()- If protocol_name is less than or equal
 * to HASHLEN bytes in length, sets h equal to protocol_name with zero
 * bytes appended to make HASHLEN bytes. Otherwise sets h =
 * HASH(protocol_name) by hardcode. Sets ck = h.
 * Calls InitializeKey(empty).
 *
 * @ctx:         pointer to struct noise_ctx
 *
 * Return: 0 on success, negative error otherwise
 */
int noise_initialize_symmetric(struct noise_ctx* ctx) {
    int rc = 0;

    noise_check(ctx);

    static_assert(sizeof(ctx->ns.hs.ss.h) >= sizeof(protocol_name_str),
                  "ctx->ns.hs.ss.h or protocol_name_str size incorrect");
    static_assert(sizeof(ctx->ns.hs.ss.ck) == sizeof(ctx->ns.hs.ss.h),
                  "ctx->ns.hs.ss.ck or ctx->ns.hs.ss.h size incorrect");

    /* Clean up all noise session data structure */
    memset(&ctx->ns, 0, sizeof(struct noise_session));

    /* Copy protocol_name_str to ss->h */
    memcpy(ctx->ns.hs.ss.h, protocol_name_str, sizeof(protocol_name_str));

    /* Copy ss->h to ss->ck */
    memcpy(ctx->ns.hs.ss.ck, ctx->ns.hs.ss.h, sizeof(ctx->ns.hs.ss.h));

    return rc;
}

/**
 * [NOISE] Section 5.2 mixHash(data): Sets h = HASH(h || data)
 * noise_mix_hash()- ss.h = SHA256(ss.h || data)
 *
 * @ctx:         pointer to struct noise_ctx
 * @data:        pointer to input data buffer
 * @data_size:   number of bytes of data buffer
 *
 * Return: 0 on success, negative error otherwise
 */
int noise_mix_hash(struct noise_ctx* ctx,
                   const uint8_t* data,
                   size_t data_size) {
    int rc = 0;

    /* check input argument */
    noise_check(ctx);
    noise_check(data);
    noise_check(data_size <= NOISE_MAX_MIX_HASH_DATA_SIZE);

    /* Calculate ss.h = SHA256(ss.h || data) */
    rc = ctx->ops.noise_mix_hash_sha256(data, data_size, ctx->ns.hs.ss.h,
                                         sizeof(ctx->ns.hs.ss.h));
    if (rc < 0) {
        noise_error("noise_mix_hash_sha256() fail rc = %d \n", rc);
        return NOISE_ERR_PLAT_CRYPTO_FAIL;
    }

    return NOISE_ERR_NONE;
}

/**
 * noise_always_clear() - Using volatile should keep the compiler
 * from thinking it doesn't have to do the writes.
 *
 * @data:        pointer to input data buffer
 * @data_size:   number of bytes of data buffer
 */
static void noise_always_clear(volatile char *data, size_t data_size)
{
	/* check input argument */
	noise_platform_assert(data && data_size);

    while (data_size) {
        *data++ = 0;
        data_size--;
    }
}

/**
 * [NOISE] Section 5.2 MixKey(input_key_material)
 * noise_mix_key() - Executes the following steps:
 * Sets ck, temp_k = HKDF(ck, input_key_material, 2).
 * If HASHLEN is 64, then truncates temp_k to 32 bytes.
 * Calls InitializeKey(temp_k).
 * Where InitializeKey(key): Sets k = key. Sets n = 0.
 *
 * @ctx:         pointer to struct noise_ctx
 * @ikm:         pointer to input key material
 * @ikm_size:    number of bytes of ikm buffer (only support 32 and 64 bytes)
 *
 * Return: 0 on success, negative error otherwise
 */
int noise_mix_key(struct noise_ctx* ctx, const uint8_t* ikm, size_t ikm_size) {
    int rc = 0;

    /* Generate 64 bytes derived key through HKDF-SHA256 */
    uint8_t derived_key[sizeof(ctx->ns.hs.ss.ck) + sizeof(ctx->ns.hs.ss.cs.k)];

    /* check input argument */
    noise_check(ctx);
    noise_check(ikm);
    noise_check(ikm_size == NOISE_CIPHER_KEY_SIZE ||
                ikm_size == NOISE_EC_P256_PUBLIC_KEY_SIZE);

    /*
     * [NOISE] Sets ck, temp_k = HKDF(ck, input_key_material, 2).
     * Noise HKDF: Get 64 bytes derived_key from HKDF-SHA256(ikm, salt =
     * ss.ck, info = zero length info)
     * Note: Since HASHLEN is not 64, no need to truncates temp_k to 32
     * bytes. Where derived_key[0..63] = HKDF-SHA256(ikm, salt =
     * ss.ck, info = zero length info)
     */
    rc = ctx->ops.noise_hkdf_sha256(ikm, ikm_size, ctx->ns.hs.ss.ck,
                                     sizeof(ctx->ns.hs.ss.ck), NULL, 0,
                                     derived_key, sizeof(derived_key));
    if (rc < 0) {
        noise_error("noise_hkdf_sha256() fail! (%d)\n", rc);
        rc = NOISE_ERR_PLAT_CRYPTO_FAIL;
        goto cleanup;
    }

    /* Update ss.ck = derived_key[0..31] */
    memcpy(ctx->ns.hs.ss.ck, derived_key, sizeof(ctx->ns.hs.ss.ck));

    /* InitializeKey(temp_k): Sets ss.cs.k = derived_key[32..63]. Sets
     * ss.cs.n = 0
     */
    memcpy(ctx->ns.hs.ss.cs.k, derived_key + sizeof(ctx->ns.hs.ss.ck),
           sizeof(ctx->ns.hs.ss.cs.k));
    ctx->ns.hs.ss.cs.n = 0;

cleanup:
    /* Clean up stack memory */
    noise_always_clear((volatile char*)derived_key, sizeof(derived_key));

    return rc;
}

/**
 * [NOISE] Section 5.2 MixKeyAndHash(input_key_material)
 * noise_mix_key_and_hash() - This function is used for
 * handling pre-shared symmetric keys. It executes the following steps:
 * Sets ck, temp_h, temp_k = HKDF(ck, input_key_material, 3).
 * Which means ck = derived_key[0..31], temp_h = derived_key[32..63] and
 * temp_k = derived_key[64..95].
 * Calls MixHash(temp_h).
 * If HASHLEN is 64, then truncates temp_k to 32 bytes.
 * Calls InitializeKey(temp_k).
 * Where InitializeKey(key): Sets k = key. Sets n = 0.
 *
 * @ctx:         pointer to struct noise_ctx
 * @ikm:         pointer to input key material
 * @ikm_size:    number of bytes of ikm buffer
 *
 * Note: The ikm size will be 32 bytes.
 *
 * Return: 0 on success, negative error otherwise
 */
int noise_mix_key_and_hash(struct noise_ctx* ctx,
                           const uint8_t* ikm,
                           size_t ikm_size) {
    int rc = 0;

    /* Generate 96 bytes derived key through HKDF-SHA256 */
    uint8_t derived_key[sizeof(ctx->ns.hs.ss.ck) + NOISE_CIPHER_KEY_SIZE +
                        sizeof(ctx->ns.hs.ss.cs.k)];

    /* check input argument */
    noise_check(ctx);
    noise_check(ikm);
    noise_check(ikm_size == NOISE_CIPHER_KEY_SIZE);

    /*
     * [NOISE] Sets ck, temp_h, temp_k = HKDF(ck, input_key_material, 3).
     * Noise HKDF: Get 96 bytes derived_key from HKDF-SHA256(ikm, salt =
     * ss.ck, info = zero length info)
     * Note: see detail explaination from the function
     * noise_mix_key_and_hash() description.
     */
    rc = ctx->ops.noise_hkdf_sha256(ikm, ikm_size, ctx->ns.hs.ss.ck,
                                     sizeof(ctx->ns.hs.ss.ck), NULL, 0,
                                     derived_key, sizeof(derived_key));
    if (rc < 0) {
        noise_error("noise_hkdf_sha256() fail! (%d)\n", rc);
        rc = NOISE_ERR_PLAT_CRYPTO_FAIL;
        goto cleanup;
    }

    /* Update ss.ck = derived_key[0..31] */
    memcpy(ctx->ns.hs.ss.ck, derived_key, sizeof(ctx->ns.hs.ss.ck));

    /* MixHash(temp_h): ss.h = SHA256(ss.h || derived_key[32..63])
     */
    rc = noise_mix_hash(ctx, derived_key + sizeof(ctx->ns.hs.ss.ck),
                        NOISE_CIPHER_KEY_SIZE);
    if (rc < 0) {
        noise_error("noise_mix_hash() failed (%d)\n", rc);
        goto cleanup;
    }

    /* InitializeKey(temp_k): Sets ss.cs.k = derived_key[64..95]. Sets
     * ss.cs.n = 0
     */
    memcpy(ctx->ns.hs.ss.cs.k,
           derived_key + sizeof(ctx->ns.hs.ss.ck) + NOISE_CIPHER_KEY_SIZE,
           sizeof(ctx->ns.hs.ss.cs.k));
    ctx->ns.hs.ss.cs.n = 0;

cleanup:
    /* Clean up stack memory */
    noise_always_clear((volatile char*)derived_key, sizeof(derived_key));

    return rc;
}

/**
 * [NOISE] Section 5.1 EncryptWithAd(ad, plaintext)
 * noise_encrypt_with_ad() - If k is non-empty returns ENCRYPT(k,
 * n++, ad, plaintext).
 *
 * @ctx:            pointer to struct noise_ctx
 * @key:            pointer to input key material
 * @key_size:       number of bytes of key buffer
 * @n:              noise enctryption counter used as AES_GCM nonce
 * @ad:             pointer to input ad buffer used as AES_GCM aad
 * @ad_size:        number of bytes of ad buffer
 * @in_buf:         pointer to input plaintext buffer
 * @in_buf_size:    number of bytes of in_buf buffer
 * @out_buf:        pointer to output ciphertext buffer
 * @out_buf_size:   number of bytes of out_buf buffer
 *
 * Note: We don't return plaintext if key is empty and we are using AES-GCM 256
 * with 12 byte nonce and 32 bytes aad. Where out_buf_size = in_buf_size +
 * NOISE_AES_TAG_LEN.
 *
 * Return 0 on success
 * Return NOISE_ERR_AES_GCM_COUNTER_INVALID if n == ULLONG_MAX
 * Return platform specific error code (<0) if noise_encrypt_aes_gcm() has
 * failure
 */
int noise_encrypt_with_ad(struct noise_ctx* ctx,
                          const uint8_t* key,
                          size_t key_size,
                          uint64_t* n,
                          const uint8_t* ad,
                          size_t ad_size,
                          const uint8_t* in_buf,
                          size_t in_buf_size,
                          uint8_t* out_buf,
                          size_t out_buf_size) {
    int rc = 0;
    uint8_t nonce[NOISE_AES_GCM_NONCE_LEN];

    /* big-endian encoding n */
    uint64_t big_endian_n;

    /* check input argument */
    noise_check(ctx);
    noise_check(key);
    noise_check(key_size);
    noise_check(n);
    noise_check(ad);
    noise_check(ad_size == NOISE_AES_GCM_AD_LEN);
    noise_check(in_buf);
    noise_check(in_buf_size);
    noise_check(out_buf);
    noise_check(out_buf_size >= in_buf_size + NOISE_AES_TAG_LEN);

    if (*n == UINT64_MAX) {
        noise_error("Invalid n (%" PRId64 ")\n", *n);
        return NOISE_ERR_AES_GCM_COUNTER_INVALID;
    }

    /* Make sure the nonce buffer size is NOISE_AES_GCM_NONCE_LEN */
    static_assert(sizeof(nonce) == NOISE_AES_GCM_NONCE_LEN, "");

    /* convert to BE64 */
    big_endian_n = htobe64(*n);

    /* set nonce = n with big-endian encoding of n */
    memset(nonce, 0, 4);
    memcpy(&nonce[4], &big_endian_n, sizeof(big_endian_n));

    /* [NOISE] section 12.4 The AESGCM cipher functions
    ENCRYPT(k, n, ad, plaintext): AES256 with GCM with a 128-bit
    tag appended to the ciphertext. The 96-bit nonce is formed by encoding
    32 bits of zeros followed by big-endian encoding of n. Note: we put
    AES_GCM tag data behind the encrypted data (out_buf buffer) */
    rc = ctx->ops.noise_encrypt_aes_gcm(key, key_size, nonce, sizeof(nonce),
                                         ad, ad_size, in_buf, in_buf_size,
                                         out_buf, out_buf_size);
    if (rc < 0) {
        noise_error("noise_encrypt_aes_gcm() fail! (%d)\n", rc);
        return NOISE_ERR_PLAT_CRYPTO_FAIL;
    }

    /* Increase the n by 1 */
    if (rc == 0) {
        *n = *n + 1;
    }

    return NOISE_ERR_NONE;
}

/**
 * [NOISE] Section 5.1 DecryptWithAd(ad, ciphertext)
 * noise_decrypt_with_ad() - If k is non-empty returns DECRYPT(k,
 * n++, ad, ciphertext). If an authentication failure occurs in DECRYPT() then
 * n is not incremented and an error is signaled to the caller.
 *
 * @ctx:            pointer to struct noise_ctx
 * @key:            pointer to input key material
 * @key_size:       number of bytes of key buffer
 * @n:              noise enctryption counter used as AES_GCM nonce
 * @ad:             pointer to input ad buffer used as AES_GCM aad
 * @ad_size:        number of bytes of ad buffer
 * @in_buf:         pointer to input ciphertext buffer
 * @in_buf_size:    number of bytes of in_buf buffer
 * @out_buf:        pointer to output plaintext buffer
 * @out_buf_size:   number of bytes of out_buf buffer
 *
 * Note: We don't return plaintext if key is empty and we are using 12 bytes
 * once and 32 bytes aad for AES-GCM 256 decryption.
 * Where in_buf_size = out_buf_size + NOISE_AES_TAG_LEN.
 *
 * Return 0 on success
 * Return NOISE_ERR_AES_GCM_COUNTER_INVALID if n == ULLONG_MAX
 * Return NOISE_ERR_AES_GCM_DECRYPT_FAIL if noise_decrypt_aes_gcm() has failure
 */
int noise_decrypt_with_ad(struct noise_ctx* ctx,
                          const uint8_t* key,
                          size_t key_size,
                          uint64_t* n,
                          const uint8_t* ad,
                          size_t ad_size,
                          const uint8_t* in_buf,
                          size_t in_buf_size,
                          uint8_t* out_buf,
                          size_t out_buf_size) {
    int rc = 0;
    uint8_t nonce[NOISE_AES_GCM_NONCE_LEN];

    /* big-endian encoding n */
    uint64_t big_endian_n;

    /* check input argument */
    noise_check(ctx);
    noise_check(key);
    noise_check(key_size);
    noise_check(n);
    noise_check(ad);
    noise_check(ad_size == NOISE_AES_GCM_AD_LEN);
    noise_check(in_buf);
    noise_check(in_buf_size >= out_buf_size + NOISE_AES_TAG_LEN);
    noise_check(out_buf_size >= in_buf_size - NOISE_AES_TAG_LEN);
    noise_check(out_buf);
    noise_check(out_buf_size);

    if (*n == UINT64_MAX) {
        noise_error("Invalid n (%" PRId64 ")\n", *n);
        return NOISE_ERR_AES_GCM_COUNTER_INVALID;
    }

    /* Make sure the nonce buffer size is NOISE_AES_GCM_NONCE_LEN */
    static_assert(sizeof(nonce) == NOISE_AES_GCM_NONCE_LEN, "");

    /* convert to BE64 */
    big_endian_n = htobe64(*n);

    /* set nonce = n with big-endian encoding of n */
    memset(nonce, 0, 4);
    memcpy(&nonce[4], &big_endian_n, sizeof(big_endian_n));

    /* [NOISE] section 12.4 The AESGCM cipher functions
    DECRYPT(k, n, ad, plaintext): AES256 with GCM with a 128-bit
    tag appended to the ciphertext. The 96-bit nonce is formed by encoding
    32 bits of zeros followed by big-endian encoding of n. Note: we put
    AES_GCM tag data behind the encrypted data (in_buf buffer) */
    rc = ctx->ops.noise_decrypt_aes_gcm(key, key_size, nonce, sizeof(nonce),
                                         ad, ad_size, in_buf, in_buf_size,
                                         out_buf, out_buf_size);
    if (rc < 0) {
        /* Clean up plaintext buffer if decryption fail */
        memset(out_buf, 0, out_buf_size);
        noise_error("noise_decrypt_aes_gcm() fail! (%d)\n", rc);
        return NOISE_ERR_AES_GCM_DECRYPT_FAIL;
    }

    /* Increase the n by 1 */
    if (rc == 0) {
        *n = *n + 1;
    }

    return NOISE_ERR_NONE;
}

/**
 * [NOISE] Section 5.2 EncryptAndHash(plaintext)
 * noise_encrypt_and_hash() - Sets ciphertext =
 * noise_encrypt_with_ad(h, plaintext), calls MixHash(ciphertext), and returns
 * ciphertext.
 *
 * @ctx:                  pointer to struct noise_ctx
 * @plaintext:            pointer to input plaintext buffer
 * @plaintext_size:       number of bytes of plaintext buffer
 * @ciphertext:           pointer to output ciphertext buffer
 * @ciphertext_size:      number of bytes of ciphertext buffer
 *
 * Note that if k is empty, the noise_encrypt_with_ad() call will
 * set ciphertext equal to plaintext. ciphertext_size = plaintext_size +
 * AES_GCM_TAG_SIZE.
 *
 * Return: 0 on success, negative error otherwise
 */
int noise_encrypt_and_hash(struct noise_ctx* ctx,
                           const uint8_t* plaintext,
                           size_t plaintext_size,
                           uint8_t* ciphertext,
                           size_t ciphertext_size) {
    int rc = 0;

    /* check input argument */
    noise_check(ctx);
    noise_check(plaintext);
    noise_check(plaintext_size);
    noise_check(ciphertext);
    noise_check(ciphertext_size >= plaintext_size + NOISE_AES_TAG_LEN);

    rc = noise_encrypt_with_ad(
            ctx, ctx->ns.hs.ss.cs.k, sizeof(ctx->ns.hs.ss.cs.k),
            &ctx->ns.hs.ss.cs.n, ctx->ns.hs.ss.h, sizeof(ctx->ns.hs.ss.h),
            (uint8_t*)plaintext, plaintext_size, ciphertext, ciphertext_size);
    if (rc < 0) {
        noise_error("noise_encrypt_with_ad() failed (%d)\n", rc);
        return NOISE_ERR_PLAT_CRYPTO_FAIL;
    }

    /* MixHash(ciphertext): h = SHA256(h || ciphertext) */
    rc = noise_mix_hash(ctx, ciphertext, ciphertext_size);
    if (rc < 0) {
        noise_error("noise_mix_hash() failed (%d)\n", rc);
    }

    return rc;
}

/**
 * [NOISE] Section 5.2 DecryptAndHash(plaintext)
 * noise_decrypt_and_hash() - Sets plaintext =
 * noise_decrypt_with_ad(h, ciphertext), calls MixHash(ciphertext), and returns
 * plaintext.
 *
 * @ctx:                  pointer to struct noise_ctx
 * @ciphertext:           pointer to input ciphertext buffer
 * @ciphertext_size:      number of bytes of ciphertext buffer
 * @plaintext:            pointer to output plaintext buffer
 * @plaintext_size:       number of bytes of plaintext buffer
 *
 * Note that if k is empty, the noise_decrypt_with_ad() call will
 * set plaintext equal to ciphertext. ciphertext_size = plaintext_size
 * + AES_GCM_TAG_SIZE.
 *
 * Return: 0 on success, negative error otherwise
 */
int noise_decrypt_and_hash(struct noise_ctx* ctx,
                           const uint8_t* ciphertext,
                           size_t ciphertext_size,
                           uint8_t* plaintext,
                           size_t plaintext_size) {
    int rc = 0;

    /* check input argument */
    noise_check(ctx);
    noise_check(ciphertext);
    noise_check(ciphertext_size >= plaintext_size + NOISE_AES_TAG_LEN);
    noise_check(plaintext);
    noise_check(plaintext_size);

    rc = noise_decrypt_with_ad(
            ctx, ctx->ns.hs.ss.cs.k, sizeof(ctx->ns.hs.ss.cs.k),
            &ctx->ns.hs.ss.cs.n, ctx->ns.hs.ss.h, sizeof(ctx->ns.hs.ss.h),
            (uint8_t*)ciphertext, ciphertext_size, plaintext, plaintext_size);
    if (rc < 0) {
        noise_error("noise_decrypt_with_ad() failed (%d)\n", rc);
        return rc;
    }

    /* MixHash(ciphertext): h = SHA256(h || ciphertext) */
    rc = noise_mix_hash(ctx, (uint8_t*)ciphertext, ciphertext_size);
    if (rc < 0) {
        noise_error("noise_mix_hash() failed (%d)\n", rc);
    }

    return rc;
}

#define NOISE_HS_MESSAGE_PAYLOAD_SIZE 4

/**
 * [NOISE] Section 5.3 WriteMessage() for part A
 * noise_write_message_a() - Takes a payload byte sequence which may be
 * zero-length, and a message_buffer to write the output into. Performs the
 * following steps, aborting if any EncryptAndHash() call returns an error.
 *
 * In a PSK handshake, a "psk" token is allowed to appear one or more times in a
 * handshake pattern. This token can only appear in message patterns (not
 * pre-message patterns). This token is processed by calling MixKeyAndHash(psk),
 * where psk is a 32-byte secret value provided by the application.
 *
 * Fetches and deletes the next message pattern from message_patterns ("psk",
 * "e"), then sequentially processes each token from the message pattern.
 * In NNpsk0 case:
 *  -> psk, e
 *  <- psk, e, ee
 * The initiator message pattern is ("psk", "e")
 * For "e": Sets e (which must be empty) to GENERATE_KEYPAIR().
 * Appends e.public_key to the buffer. Calls MixHash(e.public_key).
 * Appends EncryptAndHash(payload) to the buffer.
 *
 * @ctx:                           pointer to struct noise_ctx
 * @noise_message_a_payload:       pointer to input noise_message_a_payload
 * buffer
 * @noise_message_a_payload_size:  number of bytes of noise_message_a_payload
 * buffer
 * @data_to_send:                  pointer to input data_to_send buffer
 * @data_to_send_size:             number of bytes of data_to_send buffer
 *
 * Return: 0 on success, negative error otherwise
 */
int noise_write_message_a(struct noise_ctx* ctx,
                          const uint8_t* noise_message_a_payload,
                          size_t noise_message_a_payload_size,
                          uint8_t* data_to_send,
                          size_t data_to_send_size) {
    int rc = 0;

    noise_check(ctx);
    noise_check(noise_message_a_payload);
    noise_check(noise_message_a_payload_size == NOISE_HS_MESSAGE_PAYLOAD_SIZE);
    noise_check(data_to_send);
    noise_check(data_to_send_size == NOISE_EC_P256_PUBLIC_KEY_SIZE +
                                             noise_message_a_payload_size +
                                             NOISE_AES_TAG_LEN);

    /* mixKeyAndHash(hs.psk) */
    rc = noise_mix_key_and_hash(ctx, ctx->ns.hs.psk, sizeof(ctx->ns.hs.psk));
    if (rc < 0) {
        noise_error("noise_mix_key_and_hash() failed (%d)\n", rc);
        return rc;
    }

    /* Generate ephemeral EC P256 key pair */
    rc = ctx->ops.noise_gen_ec_p256_key_pair(
            ctx->ns.hs.e.private_key, sizeof(ctx->ns.hs.e.private_key),
            ctx->ns.hs.e.public_key, sizeof(ctx->ns.hs.e.public_key));
    if (rc < 0) {
        noise_error("noise_gen_ec_p256_key_pair() fail! (%d)\n", rc);
        return NOISE_ERR_PLAT_CRYPTO_FAIL;
    }

    /* Copy ephemeral EC pubic key to data_to_send buffer */
    memcpy(data_to_send, ctx->ns.hs.e.public_key,
           NOISE_EC_P256_PUBLIC_KEY_SIZE);

    /* mixHash(hs.e.public_key) */
    rc = noise_mix_hash(ctx, ctx->ns.hs.e.public_key,
                        sizeof(ctx->ns.hs.e.public_key));
    if (rc < 0) {
        noise_error("noise_mix_hash() failed (%d)\n", rc);
        return rc;
    }

    /* encryptAndHash(payload, AAD=h), payload = "MSGA" */
    rc = noise_encrypt_and_hash(
            ctx, noise_message_a_payload, noise_message_a_payload_size,
            data_to_send + NOISE_EC_P256_PUBLIC_KEY_SIZE,
            data_to_send_size - NOISE_EC_P256_PUBLIC_KEY_SIZE);
    if (rc < 0) {
        noise_error("noise_encrypt_and_hash() failed (%d)\n", rc);
        return rc;
    }

    return NOISE_ERR_NONE;
}

/**
 * [NOISE] Section 5.3 ReadMessage() for part A
 * noise_read_message_a() - Takes a byte sequence
 * containing a Noise handshake message, and a payload_buffer to write the
 * message's plaintext payload into. Performs the
 * following steps, aborting if any EncryptAndHash() call returns an error.
 *
 * In a PSK handshake, a "psk" token is allowed to appear one or more times in a
 * handshake pattern. This token can only appear in message patterns (not
 * pre-message patterns). This token is processed by calling MixKeyAndHash(psk),
 * where psk is a 32-byte secret value provided by the application.
 *
 * Fetches and deletes the next message pattern from message_patterns ("psk",
 * "e"), then sequentially processes each token from the message pattern.
 * In NNpsk0 case:
 *  -> psk, e
 *  <- psk, e, ee
 * The responder message pattern is ("psk", "e")
 * For "e": Sets re (which must be empty) to the next DHLEN bytes from the
 * message. Calls MixHash(re.public_key).
 *
 * Calls DecryptAndHash() on the remaining bytes of the message and stores the
 * output into payload_buffer.
 *
 * @ctx:                           pointer to struct noise_ctx
 * @noise_message_a_payload:       pointer to input noise_message_a_payload
 * buffer
 * @noise_message_a_payload_size:  number of bytes of noise_message_a_payload
 * buffer
 * @received_data:                 pointer to input received_data buffer
 * @received_data_size:            number of bytes of received_data buffer
 *
 * Return: 0 on success, negative error otherwise
 */
int noise_read_message_a(struct noise_ctx* ctx,
                         const uint8_t* noise_message_a_payload,
                         size_t noise_message_a_payload_size,
                         const uint8_t* received_data,
                         size_t received_data_size) {
    int rc = 0;
    uint8_t plaintext[NOISE_HS_MESSAGE_PAYLOAD_SIZE];

    /* Validate input parameters */
    noise_check(ctx);
    noise_check(noise_message_a_payload);
    noise_check(noise_message_a_payload_size == NOISE_HS_MESSAGE_PAYLOAD_SIZE);
    noise_check(received_data);
    noise_check(received_data_size == NOISE_EC_P256_PUBLIC_KEY_SIZE +
                                              noise_message_a_payload_size +
                                              NOISE_AES_TAG_LEN);

    /* hs.re = initiator EC public key */
    memcpy(ctx->ns.hs.re, received_data, sizeof(ctx->ns.hs.re));

    /* mixKeyAndHash(hs.psk) */
    rc = noise_mix_key_and_hash(ctx, ctx->ns.hs.psk, sizeof(ctx->ns.hs.psk));
    if (rc < 0) {
        noise_error("noise_mix_key_and_hash() failed (%d)\n", rc);
        return rc;
    }

    /* mixHash(hs.re) */
    rc = noise_mix_hash(ctx, ctx->ns.hs.re, sizeof(ctx->ns.hs.re));
    if (rc < 0) {
        noise_error("noise_mix_hash() failed (%d)\n", rc);
        return rc;
    }

    /* decryptAndHash(ciphertext) */
    rc = noise_decrypt_and_hash(
            ctx, (const uint8_t*)received_data + NOISE_EC_P256_PUBLIC_KEY_SIZE,
            received_data_size - NOISE_EC_P256_PUBLIC_KEY_SIZE, plaintext,
            sizeof(plaintext));
    if (rc < 0) {
        noise_error("noise_decrypt_and_hash() failed (%d)\n", rc);
        return rc;
    }

    if (0 != memcmp(plaintext, noise_message_a_payload,
                    noise_message_a_payload_size)) {
        noise_error("noise_message_a_payload mismatch (%s)\n", plaintext);
        return NOISE_ERR_HANDSHAKE_MSG_MISMATCH;
    }

    return rc;
}

/**
 * [NOISE] Section 5.3 WriteMessage() for part B
 * noise_write_message_b() - Takes a payload byte sequence which may be
 * zero-length, and a message_buffer to write the output into. Performs the
 * following steps, aborting if any EncryptAndHash() call returns an error.
 *
 * Fetches and deletes the next message pattern from message_patterns ("ee"),
 * then sequentially processes each token from the message pattern:
 * In NNpsk0 case:
 *  -> psk, e
 *  <- psk, e, ee
 * The responder message pattern is ("ee")
 * For "ee": Calls MixKey(DH(e, re)).
 *
 * Appends EncryptAndHash(payload) to the buffer.
 * If there are no more message patterns returns two new CipherState objects by
 * calling Split().
 *
 * @ctx:                           pointer to struct noise_ctx
 * @noise_message_b_payload:       pointer to input noise_message_a_payload
 * buffer
 * @noise_message_b_payload_size:  number of bytes of noise_message_a_payload
 * buffer
 * @data_to_send:                  pointer to input data_to_send buffer
 * @data_to_send_size:             number of bytes of data_to_send buffer
 *
 * Note: we update two CipherState objects to ctx object in this function.
 *
 * Return: 0 on success, negative error otherwise
 */
int noise_write_message_b(struct noise_ctx* ctx,
                          const uint8_t* noise_message_b_payload,
                          size_t noise_message_b_payload_size,
                          uint8_t* data_to_send,
                          size_t data_to_send_size) {
    int rc = 0;

    /* Shared secret dhk = ECDH(hs.e.private_key, hs.re) */
    uint8_t dhk[NOISE_DHK_KEY_SIZE];

    /* HKDF-SHA256(hs.ss.ck) output 64 bytes derived key */
    uint8_t derived_key[sizeof(ctx->ns.ts.cs1.k) + sizeof(ctx->ns.ts.cs2.k)];

    /* Validate input parameters */
    noise_check(ctx);
    noise_check(noise_message_b_payload);
    noise_check(noise_message_b_payload_size == NOISE_HS_MESSAGE_PAYLOAD_SIZE);
    noise_check(data_to_send);
    noise_check(data_to_send_size == NOISE_EC_P256_PUBLIC_KEY_SIZE +
                                             noise_message_b_payload_size +
                                             NOISE_AES_TAG_LEN);

    /* hs.e = ephemeral EC key pair */
    rc = ctx->ops.noise_gen_ec_p256_key_pair(
            ctx->ns.hs.e.private_key, sizeof(ctx->ns.hs.e.private_key),
            ctx->ns.hs.e.public_key, sizeof(ctx->ns.hs.e.public_key));
    if (rc < 0) {
        noise_error("noise_gen_ec_p256_key_pair() fail! (%d)\n", rc);
        return NOISE_ERR_PLAT_CRYPTO_FAIL;
    }

    /* Copy ephemeral EC pubic key to data_to_send buffer */
    memcpy(data_to_send, ctx->ns.hs.e.public_key,
           NOISE_EC_P256_PUBLIC_KEY_SIZE);

    /* ecdh(hs.e.private_key, hs.re) */
    rc = ctx->ops.noise_ecdh_p256(
            ctx->ns.hs.e.private_key, sizeof(ctx->ns.hs.e.private_key),
            ctx->ns.hs.re, sizeof(ctx->ns.hs.re), dhk, sizeof(dhk));
    if (rc < 0) {
        noise_error("noise_ecdh_p256() fail! (%d)\n", rc);
        return NOISE_ERR_PLAT_CRYPTO_FAIL;
    }

    /* mixKey(dhk) */
    rc = noise_mix_key(ctx, dhk, sizeof(dhk));
    if (rc < 0) {
        noise_error("noise_mix_key() failed (%d)\n", rc);
        return rc;
    }

    /* encryptAndHash(payload, AAD=h), payload = "MSGB" */
    rc = noise_encrypt_and_hash(
            ctx, noise_message_b_payload, noise_message_b_payload_size,
            data_to_send + NOISE_EC_P256_PUBLIC_KEY_SIZE,
            data_to_send_size - NOISE_EC_P256_PUBLIC_KEY_SIZE);
    if (rc < 0) {
        noise_error("noise_encrypt_and_hash() failed (%d)\n", rc);
        return rc;
    }

    /*
     * [NOISE] inline implementation of split() function from section 5.2
     *
     * Sets temp_k1, temp_k2 = HKDF(ck, zerolen, 2).
     * If HASHLEN is 64, then truncates temp_k1 and temp_k2 to 32 bytes.
     * Creates two new CipherState objects cs1 and cs2.
     * Calls ts.cs1.InitializeKey(temp_k1) and
     * ts.cs2.InitializeKey(temp_k2). Note: Since HASHLEN is 32, no need to
     * truncates temp_k1 and temp_k2 to 32 bytes.
     *
     * Where derived_key[0..63] = HKDF-SHA256(ikm = zero length ikm,
     * salt = ss.ck, info = zero length info)
     */
    rc = ctx->ops.noise_hkdf_sha256(NULL, 0, ctx->ns.hs.ss.ck,
                                     sizeof(ctx->ns.hs.ss.ck), NULL, 0,
                                     derived_key, sizeof(derived_key));
    if (rc < 0) {
        noise_error("noise_hkdf_sha256() fail! (%d)\n", rc);
        return NOISE_ERR_PLAT_CRYPTO_FAIL;
    }

    /* ts.cs1.InitializeKey(temp_k1): Set ts.cs1.k = derived_key[0..31] and
     * ts.cs1.n = 0
     */
    memcpy(ctx->ns.ts.cs1.k, derived_key, sizeof(ctx->ns.ts.cs1.k));
    ctx->ns.ts.cs1.n = 0;

    /* ts.cs2.InitializeKey(temp_k2): Set ts.cs2.k = derived_key[32..63] and
     * ts.cs2.n = 0
     */
    memcpy(ctx->ns.ts.cs2.k, derived_key + sizeof(ctx->ns.ts.cs1.k),
           sizeof(ctx->ns.ts.cs2.k));
    ctx->ns.ts.cs2.n = 0;

    /* Clean up stack memory */
    noise_always_clear((volatile char*)derived_key, sizeof(derived_key));

    return rc;
}

/**
 * [NOISE] Section 5.3 ReadMessage() for part B
 * noise_read_message_b() - Takes a byte sequence
 * containing a Noise handshake message, and a payload_buffer to write the
 * message's plaintext payload into. Performs the following steps, aborting if
 * any DecryptAndHash() call returns an error.
 *
 * Fetches and deletes the next message pattern from message_patterns ("ee"),
 * then sequentially processes each token from the message pattern:
 * In NNpsk0 case:
 *  -> psk, e
 *  <- psk, e, ee
 * The initiatro message pattern is ("ee")
 * For "ee": Calls MixKey(DH(e, re)).
 *
 * Calls DecryptAndHash() on the remaining bytes of the message and stores the
 * output into payload_buffer. If there are no more message patterns returns two
 * new CipherState objects by calling Split().
 *
 * @ctx:                           pointer to struct noise_ctx
 * @noise_message_b_payload:       pointer to input noise_message_a_payload
 * buffer
 * @noise_message_b_payload_size:  number of bytes of noise_message_a_payload
 * buffer
 * @received_data:                 pointer to input received_data buffer
 * @received_data_size:            number of bytes of received_data buffer
 *
 * Note: we update two CipherState objects to ctx object in this function.
 *
 * Return: 0 on success, negative error otherwise
 */
int noise_read_message_b(struct noise_ctx* ctx,
                         const uint8_t* noise_message_b_payload,
                         size_t noise_message_b_payload_size,
                         const uint8_t* received_data,
                         size_t received_data_size) {
    int rc = 0;

    /* Shared secret dhk = ECDH(hs.e.private_key, hs.re) */
    uint8_t dhk[NOISE_DHK_KEY_SIZE];

    /* AES-GCM256 output plaintext data */
    uint8_t plaintext[NOISE_HS_MESSAGE_PAYLOAD_SIZE];

    /* HKDF-SHA256(hs.ss.ck) output 64 bytes derived key */
    uint8_t derived_key[sizeof(ctx->ns.ts.cs1.k) + sizeof(ctx->ns.ts.cs2.k)];

    noise_check(ctx);
    noise_check(noise_message_b_payload);
    noise_check(noise_message_b_payload_size == NOISE_HS_MESSAGE_PAYLOAD_SIZE);
    noise_check(received_data);
    noise_check(received_data_size == NOISE_EC_P256_PUBLIC_KEY_SIZE +
                                              noise_message_b_payload_size +
                                              NOISE_AES_TAG_LEN);

    /* store responder EC public key to ns.hs.re */
    memcpy(ctx->ns.hs.re, received_data, sizeof(ctx->ns.hs.re));

    /* ecdh(hs.e.private_key, hs.re) */
    rc = ctx->ops.noise_ecdh_p256(
            ctx->ns.hs.e.private_key, sizeof(ctx->ns.hs.e.private_key),
            ctx->ns.hs.re, sizeof(ctx->ns.hs.re), dhk, sizeof(dhk));
    if (rc < 0) {
        noise_error("noise_ecdh_p256() fail! (%d)\n", rc);
        return NOISE_ERR_PLAT_CRYPTO_FAIL;
    }

    /* mixKey(dhk) */
    rc = noise_mix_key(ctx, dhk, sizeof(dhk));
    if (rc < 0) {
        noise_error("noise_mix_key() failed (%d)\n", rc);
        return rc;
    }

    /* Decrypt the encrypted data from responder */
    rc = noise_decrypt_and_hash(
            ctx, (const uint8_t*)received_data + NOISE_EC_P256_PUBLIC_KEY_SIZE,
            received_data_size - NOISE_EC_P256_PUBLIC_KEY_SIZE, plaintext,
            sizeof(plaintext));
    if (rc < 0) {
        noise_error("noise_decrypt_and_hash() failed (%d)\n", rc);
        return rc;
    }

    if (0 != memcmp(plaintext, noise_message_b_payload,
                    noise_message_b_payload_size)) {
        noise_error("noise_message_b_payload mismatch (%s)\n", plaintext);
        return NOISE_ERR_HANDSHAKE_MSG_MISMATCH;
    }

    /*
     * [NOISE] inline implementation of split() function from section 5.2
     *
     * Sets temp_k1, temp_k2 = HKDF(ck, zerolen, 2).
     * If HASHLEN is 64, then truncates temp_k1 and temp_k2 to 32 bytes.
     * Creates two new CipherState objects ts.cs1 and ts.cs2.
     * Calls ts.cs1.InitializeKey(temp_k1) and
     * ts.cs2.InitializeKey(temp_k2). Note: Since HASHLEN is 32, no need to
     * truncates temp_k1 and temp_k2 to 32 bytes.
     *
     * Where derived_key[0..63] = HKDF-SHA256(ikm = zero length ikm,
     * salt = ss.ck, info = zero length info)
     */
    rc = ctx->ops.noise_hkdf_sha256(NULL, 0, ctx->ns.hs.ss.ck,
                                     sizeof(ctx->ns.hs.ss.ck), NULL, 0,
                                     derived_key, sizeof(derived_key));
    if (rc < 0) {
        noise_error("noise_hkdf_sha256() fail! (%d)\n", rc);
        return NOISE_ERR_PLAT_CRYPTO_FAIL;
    }

    /* ts.cs1.InitializeKey(temp_k1): Set ts.cs1.k = derived_key[0..31] and
     * ts.cs1.n = 0
     */
    memcpy(ctx->ns.ts.cs1.k, derived_key, sizeof(ctx->ns.ts.cs1.k));
    ctx->ns.ts.cs1.n = 0;

    /* ts.cs2.InitializeKey(temp_k2): Set ts.cs2.k = derived_key[32..63] and
     * ts.cs2.n = 0
     */
    memcpy(ctx->ns.ts.cs2.k, derived_key + sizeof(ctx->ns.ts.cs1.k),
           sizeof(ctx->ns.ts.cs2.k));
    ctx->ns.ts.cs2.n = 0;

    /* Clean up stack memory */
    noise_always_clear((volatile char*)derived_key, sizeof(derived_key));

    return rc;
}
