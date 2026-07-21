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

#pragma once

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Noise protocol data structure definition
 *
 * Reference:
 *
 * [NOISE] The Noise Protocol Framework.
 * Revision: 34
 * Date: 2018-07-11
 * Section 2.2 and 5 from
 * http://www.noiseprotocol.org/noise.html
 */

#define NOISE_AES_TAG_LEN 16
#define NOISE_AES_GCM_NONCE_LEN 12
#define NOISE_AES_GCM_AD_LEN 32
#define NOISE_SHA256_DIGEST_SIZE 32
#define NOISE_EC_P256_PUBLIC_KEY_SIZE 64
#define NOISE_EC_P256_PRIVATE_KEY_SIZE 32
#define NOISE_CIPHER_KEY_SIZE 32
#define NOISE_PRE_SHARED_KEY_SIZE 32
#define NOISE_DHK_KEY_SIZE 32
#define NOISE_MAX_MIX_HASH_DATA_SIZE 64

/* Define noise specific error code */
#define NOISE_ERR_NONE 0
#define NOISE_ERR_INVALID_ARGUMENTS -1
#define NOISE_ERR_HANDSHAKE_MSG_MISMATCH -2
#define NOISE_ERR_AES_GCM_COUNTER_INVALID -3
#define NOISE_ERR_AES_GCM_DECRYPT_FAIL -4
#define NOISE_ERR_PLAT_CRYPTO_FAIL -5

/**
 * struct ec_keypair - EC P-256 key pair
 * @public_key: ECDSA P-256 public key (64 bytes)
 * @private_key: ECDSA P-256 private key (32 bytes)
 */
struct ec_keypair {
    uint8_t public_key[NOISE_EC_P256_PUBLIC_KEY_SIZE];
    uint8_t private_key[NOISE_EC_P256_PRIVATE_KEY_SIZE];
};

/**
 * struct cipher_state - cipher state
 * @k: A cipher key of 32 bytes
 * @n: An 8-bytes (64-bit) unsigned integer used for AES GCM nonce
 *     which is 4-bytes zero followed by 8-bytes big-endian format n
 */
struct cipher_state {
    uint8_t k[NOISE_CIPHER_KEY_SIZE];
    uint64_t n;
};

/**
 * struct symmetric_state - symmetric state
 * @cs: struct cipher_state
 * @ck: A chaining key of HASHLEN (32-bytes) bytes used to derive key for
 * regular message
 * @h: A hash output of HASHLEN (32-bytes) bytes used for AES GCM AAD
 */
struct symmetric_state {
    struct cipher_state cs;
    uint8_t ck[NOISE_CIPHER_KEY_SIZE];
    uint8_t h[NOISE_SHA256_DIGEST_SIZE];
};

/**
 * struct handshake_state - handshake state
 * @ss: struct symmetric_state
 * @e: The local ephemeral key pair (EC P-256 key pair)
 * @re: The remote party's static public key
 * @psk: The pre-shared symmetric key
 */
struct handshake_state {
    struct symmetric_state ss;
    struct ec_keypair e;
    uint8_t re[NOISE_EC_P256_PUBLIC_KEY_SIZE];
    uint8_t psk[NOISE_PRE_SHARED_KEY_SIZE];
};

/**
 * struct transport_state - transport state
 * @cs1: struct cipher_state 1 used for initiator data payload transmit
 * @cs2: struct cipher_state 2 used for initiator data payload receive
 */
struct transport_state {
    struct cipher_state cs1;
    struct cipher_state cs2;
};

/**
 * struct noise_session - noise session
 * @hs: struct handshake_state used for noise handshaking stage
 * @ts: struct transport_state used for data payload transmission stage
 * @is_initiator: set true if we are noise handshake initiator, set false
 * otherwise
 * @_pad: padding data to make sure struct noise_session is 8-bytes alignment
 */
struct noise_session {
    struct handshake_state hs;
    struct transport_state ts;
    bool is_initiator;
    uint8_t _pad[7];
};

/* struct noise_crypto_plat_ops: Platform specific crypto APIs for noise
 * protocol. noise_crypto_hal lib will use platform specific crypto APIs for
 * cryptographic operations.
 */
struct noise_crypto_plat_ops {
    /**
     * noise_mix_hash_sha256() - h = SHA256(h || data_in)
     * @data_in:        pointer to input data buffer
     * @data_in_size:   number of bytes of data_in buffer
     * @h:              pointer to h data buffer
     * @h_size:         number of bytes of h buffer
     *
     * Return: 0 on success, negative error otherwise
     */
    int (* noise_mix_hash_sha256)(const uint8_t* data_in,
                                  size_t data_in_size,
                                  uint8_t* h,
                                  size_t h_size);

    /**
     * noise_hkdf_sha256() - derived_key = HKDF-SHA256(ikm, salt, info)
     * @ikm:                pointer to input key material
     * @ikm_size:           number of bytes of ikm buffer
     * @salt:               pointer to input salt buffer
     * @salt_size:          number of bytes of salt buffer
     * @info:               pointer to input info buffer
     * @info_size:          number of bytes of info buffer
     * @derived_key:        pointer to output derived_key buffer
     * @derived_key_size:   number of bytes of derived_key buffer
     *
     * Return: 0 on success, negative error otherwise
     */
    int (* noise_hkdf_sha256)(const uint8_t* ikm,
                              size_t ikm_size,
                              const uint8_t* salt,
                              size_t salt_size,
                              const uint8_t* info,
                              size_t info_size,
                              uint8_t* derived_key,
                              size_t derived_key_size);

    /**
     * noise_encrypt_aes_gcm() - AES_GCM256_ENCRYPT(key, nonce, ad, in_buf,
     * out_buf)
     * @key:            pointer to input key material
     * @key_size:       number of bytes of key buffer
     * @nonce:          pointer to AES_GCM nonce buffer
     * @nonce_size:     number of bytes of nonce_size buffer
     * @ad:             pointer to AES_GCM aad buffer
     * @ad_size:        number of bytes of aad buffer
     * @in_buf:         pointer to input plaintext buffer
     * @in_buf_size:    number of bytes of in_buf buffer
     * @out_buf:        pointer to output ciphertext buffer
     * @out_buf_size:   number of bytes of out_buf buffer
     *
     * Note: Using AES-GCM 256 with 12 byte nonce and 32 bytes ad.
     * Where out_buf_size = in_buf_size + NOISE_AES_TAG_LEN.
     *
     * Return: 0 on success, negative error otherwise
     */
    int (* noise_encrypt_aes_gcm)(const uint8_t* key,
                                  size_t key_size,
                                  const uint8_t* nonce,
                                  size_t nonce_size,
                                  const uint8_t* ad,
                                  size_t ad_size,
                                  const uint8_t* in_buf,
                                  size_t in_buf_size,
                                  uint8_t* out_buf,
                                  size_t out_buf_size);

    /**
     * noise_decrypt_aes_gcm() - AES_GCM256_DECRYPT(key, nonce, ad, in_buf,
     * out_buf)
     * @key:            pointer to input key material
     * @key_size:       number of bytes of key buffer
     * @nonce:          pointer to AES_GCM nonce buffer
     * @nonce_size:     number of bytes of nonce buffer
     * @ad:             pointer to AES_GCM aad buffer
     * @ad_size:        number of bytes of aad buffer
     * @in_buf:         pointer to input ciphertext buffer
     * @in_buf_size:    number of bytes of in_buf buffer
     * @out_buf:        pointer to output plaintext buffer
     * @out_buf_size:   number of bytes of out_buf buffer
     *
     * Note: Using AES-GCM 256 with 12 byte nonce and 32 bytes ad.
     * Where in_buf_size = out_buf_size + NOISE_AES_TAG_LEN.
     *
     * Return: 0 on success, negative error otherwise
     */
    int (* noise_decrypt_aes_gcm)(const uint8_t* key,
                                  size_t key_size,
                                  const uint8_t* nonce,
                                  size_t nonce_size,
                                  const uint8_t* ad,
                                  size_t ad_size,
                                  const uint8_t* in_buf,
                                  size_t in_buf_size,
                                  uint8_t* out_buf,
                                  size_t out_buf_size);

    /**
     * noise_gen_ec_p256_key_pair() - generate ECDSA P256 key pair
     * @private_key:           pointer to private_key buffer
     * @private_key_size:      number of bytes of private_key buffer
     * @public_key:            pointer to public_key buffer
     * @public_key_size:       number of bytes of public_key buffer
     *
     * Return: 0 on success, negative error otherwise
     */
    int (* noise_gen_ec_p256_key_pair)(uint8_t* private_key,
                                       size_t private_key_size,
                                       uint8_t* public_key,
                                       size_t public_key_size);

    /**
     * noise_ecdh_p256() - shared_secret = ECDH(public_key, private_key)
     * @public_key:            pointer to public_key buffer
     * @public_key_size:       number of bytes of public_key buffer
     * @private_key:           pointer to private_key buffer
     * @private_key_size:      number of bytes of private_key buffer
     * @shared_secret:         pointer to shared_secret buffer
     * @shared_secret_size:    number of bytes of shared_secret buffer
     *
     * Note: we are using P256 ECDH for noise ECDH crypto API.
     *
     * Return: 0 on success, negative error otherwise
     */
    int (* noise_ecdh_p256)(const uint8_t* private_key,
                            size_t private_key_size,
                            const uint8_t* public_key,
                            size_t public_key_size,
                            uint8_t* shared_secret,
                            size_t shared_secret_size);
};

/**
 * Additional platform dependent function for runtime assert checking.
 *
 * @condition Assertion condition to check against.
 */
void noise_platform_assert(bool condition);

/**
 * struct noise_ctx - noise context
 * @ns: struct noise_session used for noise session data strucutre
 * @ops: pointer to struct noise_crypto_plat_ops which includes paltform
 * specific crypto functions for noise
 * @_pad: padding data to make sure struct noise_ctx is 8-bytes alignment
 */
struct noise_ctx {
    struct noise_session ns;
    struct noise_crypto_plat_ops ops;
};

int noise_initialize_symmetric(struct noise_ctx* ctx);

int noise_mix_hash(struct noise_ctx* ctx,
                   const uint8_t* data,
                   size_t data_size);

int noise_mix_key(struct noise_ctx* ctx, const uint8_t* ikm, size_t ikm_size);

int noise_mix_key_and_hash(struct noise_ctx* ctx,
                           const uint8_t* ikm,
                           size_t ikm_size);

int noise_encrypt_with_ad(struct noise_ctx* ctx,
                          const uint8_t* key,
                          size_t key_size,
                          uint64_t* n,
                          const uint8_t* ad,
                          size_t ad_size,
                          const uint8_t* in_buf,
                          size_t in_buf_size,
                          uint8_t* out_buf,
                          size_t out_buf_size);

int noise_decrypt_with_ad(struct noise_ctx* ctx,
                          const uint8_t* key,
                          size_t key_size,
                          uint64_t* n,
                          const uint8_t* ad,
                          size_t ad_size,
                          const uint8_t* in_buf,
                          size_t in_buf_size,
                          uint8_t* out_buf,
                          size_t out_buf_size);

int noise_encrypt_and_hash(struct noise_ctx* ctx,
                           const uint8_t* plaintext,
                           size_t plaintext_size,
                           uint8_t* ciphertext,
                           size_t ciphertext_size);

int noise_decrypt_and_hash(struct noise_ctx* ctx,
                           const uint8_t* encrypted_data,
                           size_t encrypted_data_size,
                           uint8_t* plaintext,
                           size_t plaintext_size);

int noise_write_message_a(struct noise_ctx* ctx,
                          const uint8_t* noise_message_a_payload,
                          size_t noise_message_a_payload_size,
                          uint8_t* data_to_send,
                          size_t data_to_send_size);

int noise_read_message_a(struct noise_ctx* ctx,
                         const uint8_t* noise_message_a_payload,
                         size_t noise_message_a_payload_size,
                         const uint8_t* received_data,
                         size_t received_data_size);

int noise_read_message_b(struct noise_ctx* ctx,
                         const uint8_t* noise_message_b_payload,
                         size_t noise_message_b_payload_size,
                         const uint8_t* received_data,
                         size_t received_data_size);

int noise_write_message_b(struct noise_ctx* ctx,
                          const uint8_t* noise_message_b_payload,
                          size_t noise_message_b_payload_size,
                          uint8_t* data_to_send,
                          size_t data_to_send_size);

#ifdef __cplusplus
}
#endif

