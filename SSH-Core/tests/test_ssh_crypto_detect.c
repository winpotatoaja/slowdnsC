#include "ssh_crypto_detect.h"

#include <string.h>

int
main(void)
{
    const unsigned int aes_ni = SSH_CRYPTO_X86_AES_NI_ECX;
    const unsigned int pclmul = SSH_CRYPTO_X86_PCLMULQDQ_ECX;
    const unsigned long arm64_aes = SSH_CRYPTO_AARCH64_HWCAP_AES;
    const unsigned long arm64_pmull = SSH_CRYPTO_AARCH64_HWCAP_PMULL;
    const unsigned long arm32_aes = SSH_CRYPTO_ARM_HWCAP2_AES;
    const unsigned long arm32_pmull = SSH_CRYPTO_ARM_HWCAP2_PMULL;
    const char *runtime_preferences;
    int runtime_aes_gcm;

    /* x86 CPUID: both features are required. */
    if (!ssh_crypto_x86_aes_gcm_from_ecx(aes_ni | pclmul)) return 1;
    if (ssh_crypto_x86_aes_gcm_from_ecx(aes_ni)) return 2;
    if (ssh_crypto_x86_aes_gcm_from_ecx(pclmul)) return 3;
    if (ssh_crypto_x86_aes_gcm_from_ecx(0U)) return 4;

    /* AArch64 AT_HWCAP: AES and PMULL must both be present. */
    if (!ssh_crypto_aarch64_aes_gcm_from_hwcap(arm64_aes | arm64_pmull)) return 5;
    if (ssh_crypto_aarch64_aes_gcm_from_hwcap(arm64_aes)) return 6;
    if (ssh_crypto_aarch64_aes_gcm_from_hwcap(arm64_pmull)) return 7;
    if (ssh_crypto_aarch64_aes_gcm_from_hwcap(0UL)) return 8;

    /* ARM32 AT_HWCAP2: AES and PMULL must both be present. */
    if (!ssh_crypto_arm_aes_gcm_from_hwcap2(arm32_aes | arm32_pmull)) return 9;
    if (ssh_crypto_arm_aes_gcm_from_hwcap2(arm32_aes)) return 10;
    if (ssh_crypto_arm_aes_gcm_from_hwcap2(arm32_pmull)) return 11;
    if (ssh_crypto_arm_aes_gcm_from_hwcap2(0UL)) return 12;

    /* Verify the exact preference lists chosen for each capability state. */
    if (strcmp(ssh_crypto_cipher_preferences_for(1),
               SSH_CRYPTO_AES_GCM_PREFERENCE) != 0) return 13;
    if (strcmp(ssh_crypto_cipher_preferences_for(0),
               SSH_CRYPTO_CHACHA_PREFERENCE) != 0) return 14;

    /* Execute the real platform-specific detector on the current CPU/emulator. */
    runtime_aes_gcm = ssh_crypto_aes_gcm_accelerated();
    if (runtime_aes_gcm != 0 && runtime_aes_gcm != 1) return 15;

    runtime_preferences = ssh_crypto_cipher_preferences();
    if (strcmp(runtime_preferences, SSH_CRYPTO_AES_GCM_PREFERENCE) != 0 &&
        strcmp(runtime_preferences, SSH_CRYPTO_CHACHA_PREFERENCE) != 0) return 16;

    if (strcmp(SSH_CRYPTO_TLS13_SOFTWARE_PREFERENCE,
               "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384") != 0) return 17;
    if (strcmp(SSH_CRYPTO_TLS12_SOFTWARE_PREFERENCE,
               "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DEFAULT") != 0) return 18;

    return 0;
}
