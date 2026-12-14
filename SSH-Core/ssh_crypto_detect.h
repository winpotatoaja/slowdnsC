#ifndef PASSWALL_SSH_CRYPTO_DETECT_H
#define PASSWALL_SSH_CRYPTO_DETECT_H

#include <stdint.h>

/*
 * Detect AES-GCM acceleration only when both AES rounds and the GHASH
 * multiplication are accelerated by the CPU. All other cases use ChaCha20.
 * This header deliberately does not emit runtime log messages.
 */

#define SSH_CRYPTO_X86_AES_NI_ECX       (1U << 25)
#define SSH_CRYPTO_X86_PCLMULQDQ_ECX    (1U << 1)
#define SSH_CRYPTO_AARCH64_HWCAP_AES    (1UL << 3)
#define SSH_CRYPTO_AARCH64_HWCAP_PMULL  (1UL << 4)
#define SSH_CRYPTO_ARM_HWCAP2_AES       (1UL << 0)
#define SSH_CRYPTO_ARM_HWCAP2_PMULL     (1UL << 1)

#define SSH_CRYPTO_AES_GCM_PREFERENCE \
    "aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes256-ctr"
#define SSH_CRYPTO_CHACHA_PREFERENCE \
    "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes256-ctr"

/*
 * TLS software-crypto preferences are applied only when the runtime CPU
 * detector reports no accelerated AES-GCM support. DEFAULT is retained at
 * the end of the TLS 1.2 list to preserve the rest of OpenSSL's defaults.
 */
#define SSH_CRYPTO_TLS13_SOFTWARE_PREFERENCE \
    "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"
#define SSH_CRYPTO_TLS12_SOFTWARE_PREFERENCE \
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DEFAULT"

/* Pure feature-mask helpers are shared by runtime detection and unit tests. */
static inline int
ssh_crypto_x86_aes_gcm_from_ecx(unsigned int ecx)
{
    const unsigned int required = SSH_CRYPTO_X86_AES_NI_ECX |
                                  SSH_CRYPTO_X86_PCLMULQDQ_ECX;
    return (ecx & required) == required;
}

static inline int
ssh_crypto_aarch64_aes_gcm_from_hwcap(unsigned long hwcap)
{
    const unsigned long required = SSH_CRYPTO_AARCH64_HWCAP_AES |
                                   SSH_CRYPTO_AARCH64_HWCAP_PMULL;
    return (hwcap & required) == required;
}

static inline int
ssh_crypto_arm_aes_gcm_from_hwcap2(unsigned long hwcap2)
{
    const unsigned long required = SSH_CRYPTO_ARM_HWCAP2_AES |
                                   SSH_CRYPTO_ARM_HWCAP2_PMULL;
    return (hwcap2 & required) == required;
}

static inline const char *
ssh_crypto_cipher_preferences_for(int aes_gcm_accelerated)
{
    return aes_gcm_accelerated ? SSH_CRYPTO_AES_GCM_PREFERENCE
                               : SSH_CRYPTO_CHACHA_PREFERENCE;
}

#if defined(__x86_64__) || defined(__i386__)

#include <cpuid.h>

static inline int
ssh_crypto_aes_gcm_accelerated(void)
{
    unsigned int eax, ebx, ecx, edx;

    if (!__get_cpuid(1U, &eax, &ebx, &ecx, &edx))
        return 0;

    return ssh_crypto_x86_aes_gcm_from_ecx(ecx);
}

#elif defined(__aarch64__)

#include <asm/hwcap.h>
#include <sys/auxv.h>

#if defined(HWCAP_AES) && defined(HWCAP_PMULL)
_Static_assert((unsigned long)HWCAP_AES == SSH_CRYPTO_AARCH64_HWCAP_AES,
               "Unexpected AArch64 HWCAP_AES bit");
_Static_assert((unsigned long)HWCAP_PMULL == SSH_CRYPTO_AARCH64_HWCAP_PMULL,
               "Unexpected AArch64 HWCAP_PMULL bit");
#endif

static inline int
ssh_crypto_aes_gcm_accelerated(void)
{
#if defined(AT_HWCAP) && defined(HWCAP_AES) && defined(HWCAP_PMULL)
    return ssh_crypto_aarch64_aes_gcm_from_hwcap(getauxval(AT_HWCAP));
#else
    return 0;
#endif
}

#elif defined(__arm__)

#include <asm/hwcap.h>
#include <sys/auxv.h>

#if defined(HWCAP2_AES) && defined(HWCAP2_PMULL)
_Static_assert((unsigned long)HWCAP2_AES == SSH_CRYPTO_ARM_HWCAP2_AES,
               "Unexpected ARM HWCAP2_AES bit");
_Static_assert((unsigned long)HWCAP2_PMULL == SSH_CRYPTO_ARM_HWCAP2_PMULL,
               "Unexpected ARM HWCAP2_PMULL bit");
#endif

static inline int
ssh_crypto_aes_gcm_accelerated(void)
{
#if defined(AT_HWCAP2) && defined(HWCAP2_AES) && defined(HWCAP2_PMULL)
    return ssh_crypto_arm_aes_gcm_from_hwcap2(getauxval(AT_HWCAP2));
#else
    return 0;
#endif
}

#else

static inline int
ssh_crypto_aes_gcm_accelerated(void)
{
    return 0;
}

#endif

static inline const char *
ssh_crypto_cipher_preferences(void)
{
    return ssh_crypto_cipher_preferences_for(ssh_crypto_aes_gcm_accelerated());
}

#endif /* PASSWALL_SSH_CRYPTO_DETECT_H */
