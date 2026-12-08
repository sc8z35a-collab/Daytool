package io.github.sc8z35a.daytool.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression tests for the false-positive immediate lockdown bug on launch / login:
 * 1. Warning severity MUST resolve to Tier-C (never Tier-D, which Dart escalates to critical lockdown).
 * 2. Only confirmed hostile memory anomalies trigger critical lockdown; uncorroborated anon_rwxp
 *    or generic memfd anomalies degrade to warning.
 * 3. Layer 8 degrades offline RKP expiry / OEM revoked keyboxes / OEM Keymaster quirks to warning
 *    in DAYTOOL while keeping active challenge replay / cross-app Tag 709 spoofing critical.
 */
class LockdownFalsePositiveRegressionTest {

    @Test
    fun warningSeverityResolvesToTierCAndOnlyCriticalResolvesToTierD() {
        assertEquals(
            "tier_c",
            SecurityEngine.resolveTrustTierForSeverity(
                distributionChannel = "owner_direct",
                signingMatchesExpectedPin = true,
                playConfigured = false,
                hwTrusted = true,
                overallSeverity = "warning",
                isDebugBuild = false,
            ),
        )
        assertEquals(
            "tier_d",
            SecurityEngine.resolveTrustTierForSeverity(
                distributionChannel = "google_play",
                signingMatchesExpectedPin = true,
                playConfigured = true,
                hwTrusted = true,
                overallSeverity = "critical",
                isDebugBuild = false,
            ),
        )
        assertEquals(
            "tier_b",
            SecurityEngine.resolveTrustTierForSeverity(
                distributionChannel = "owner_direct",
                signingMatchesExpectedPin = true,
                playConfigured = false,
                hwTrusted = true,
                overallSeverity = "safe",
                isDebugBuild = false,
            ),
        )
    }

    @Test
    fun memoryAnomalyClassificationSeparatesHostileInjectionsFromGenericRwx() {
        assertTrue(SecurityEngine.isConfirmedHostileMemoryAnomaly("exec_tmp:r-xp:/data/local/tmp/payload.so"))
        assertTrue(SecurityEngine.isConfirmedHostileMemoryAnomaly("rwxp:/data/local/tmp/libfrida-agent.so"))
        assertTrue(SecurityEngine.isConfirmedHostileMemoryAnomaly("rwxp:[anon:gum-js-loop]"))
        assertFalse(SecurityEngine.isConfirmedHostileMemoryAnomaly("anon_rwxp"))
        assertFalse(SecurityEngine.isConfirmedHostileMemoryAnomaly("exec_memfd:r-xp"))
    }

    @Test
    fun layer8DegradesRkpExpiryAndRevokedOemKeyboxToWarningButKeepsReplayAndSpoofCritical() {
        val invalidChain = TeppekiCrypto.evaluateAttestationTrust(
            record = null,
            chain = TeppekiCrypto.ChainStatus.INVALID,
            challengeMatched = false,
            appIdMatched = false,
            revoked = false,
        )
        assertEquals(
            "warning",
            SecurityEngine.effectiveLayer8Severity(
                verdict = invalidChain,
                challengeMatched = false,
                appIdMatched = false,
                hasRecord = false,
                chain = TeppekiCrypto.ChainStatus.INVALID,
            ),
        )

        val revokedFactory = TeppekiCrypto.evaluateAttestationTrust(
            record = null,
            chain = TeppekiCrypto.ChainStatus.GOOGLE_ROOT,
            challengeMatched = true,
            appIdMatched = true,
            revoked = true,
        )
        assertEquals(
            "warning",
            SecurityEngine.effectiveLayer8Severity(
                verdict = revokedFactory,
                challengeMatched = true,
                appIdMatched = true,
                hasRecord = true,
                chain = TeppekiCrypto.ChainStatus.GOOGLE_ROOT,
            ),
        )

        val dummyRecord = TeppekiCrypto.AttestationRecord(
            attestationVersion = 4,
            securityLevel = TeppekiCrypto.SecurityLevel.TRUSTED_ENVIRONMENT,
            deviceLocked = true,
            bootState = TeppekiCrypto.BootState.VERIFIED,
        )
        val challengeReplay = TeppekiCrypto.evaluateAttestationTrust(
            record = dummyRecord,
            chain = TeppekiCrypto.ChainStatus.GOOGLE_ROOT,
            challengeMatched = false,
            appIdMatched = true,
            revoked = false,
        )
        assertEquals(
            "critical",
            SecurityEngine.effectiveLayer8Severity(
                verdict = challengeReplay,
                challengeMatched = false,
                appIdMatched = true,
                hasRecord = true,
                chain = TeppekiCrypto.ChainStatus.GOOGLE_ROOT,
            ),
        )

        val foreignAppSpoof = TeppekiCrypto.evaluateAttestationTrust(
            record = dummyRecord,
            chain = TeppekiCrypto.ChainStatus.GOOGLE_ROOT,
            challengeMatched = true,
            appIdMatched = false,
            revoked = false,
        )
        assertEquals(
            "critical",
            SecurityEngine.effectiveLayer8Severity(
                verdict = foreignAppSpoof,
                challengeMatched = true,
                appIdMatched = false,
                hasRecord = true,
                chain = TeppekiCrypto.ChainStatus.GOOGLE_ROOT,
            ),
        )
    }
}
