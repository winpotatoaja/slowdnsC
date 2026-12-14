#ifndef PASSWALL_SSH_CRYPTO_DETECT_H
#define PASSWALL_SSH_CRYPTO_DETECT_H

/*
 * Report whether the running CPU accelerates both AES and the GHASH
 * multiplication used by AES-GCM. Unknown platforms conservatively use
 * ChaCha20-Poly1305; this helper intentionally emits no log messages.
 */

#if defined(__x86_64__) || defined(__i386__)

#include <cpuid.h>

static inline int
ssh_crypto_aes_gcm_accelerated(void)
{
    unsigned int eax, ebx, ecx, edx;
    const unsigned int aes_ni = 1U << 25;
    const unsigned int pclmulqdq = 1U << 1;

    if (!__get_cpuid(1U, &eax, &ebx, &ecx, &edx))
        return 0;

    return (ecx & (aes_ni | pclmulqdq)) == (aes_ni | pclmulqdq);
}

#elif defined(__aarch64__)

#include <asm/hwcap.h>
#include <sys/auxv.h>

static inline int
ssh_crypto_aes_gcm_accelerated(void)
{
#if defined(AT_HWCAP) && defined(HWCAP_AES) && defined(HWCAP_PMULL)
    const unsigned long hwcap = getauxval(AT_HWCAP);
    return (hwcap & (HWCAP_AES | HWCAP_PMULL)) ==
           (HWCAP_AES | HWCAP_PMULL);
#else
    return 0;
#endif
}

#elif defined(__arm__)

#include <asm/hwcap.h>
#include <sys/auxv.h>

static inline int
ssh_crypto_aes_gcm_accelerated(void)
{
#if defined(AT_HWCAP2) && defined(HWCAP2_AES) && defined(HWCAP2_PMULL)
    const unsigned long hwcap2 = getauxval(AT_HWCAP2);
    return (hwcap2 & (HWCAP2_AES | HWCAP2_PMULL)) ==
           (HWCAP2_AES | HWCAP2_PMULL);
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

#endif /* PASSWALL_SSH_CRYPTO_DETECT_H */
