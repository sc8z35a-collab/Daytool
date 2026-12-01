package io.github.sc8z35a.daytool.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** TEPPEKI L14: the attestation chain must end in one of Google's root keys. */
class AttestationChainTest {

    private fun cert(pem: String): X509Certificate =
        CertificateFactory.getInstance("X.509")
            .generateCertificate(pem.trimIndent().byteInputStream()) as X509Certificate

    // Google's published roots (https://android.googleapis.com/attestation/root)
    private val googleRsaRoot = cert(
        """
-----BEGIN CERTIFICATE-----
MIIFHDCCAwSgAwIBAgIJAPHBcqaZ6vUdMA0GCSqGSIb3DQEBCwUAMBsxGTAXBgNV
BAUTEGY5MjAwOWU4NTNiNmIwNDUwHhcNMjIwMzIwMTgwNzQ4WhcNNDIwMzE1MTgw
NzQ4WjAbMRkwFwYDVQQFExBmOTIwMDllODUzYjZiMDQ1MIICIjANBgkqhkiG9w0B
AQEFAAOCAg8AMIICCgKCAgEAr7bHgiuxpwHsK7Qui8xUFmOr75gvMsd/dTEDDJdS
Sxtf6An7xyqpRR90PL2abxM1dEqlXnf2tqw1Ne4Xwl5jlRfdnJLmN0pTy/4lj4/7
tv0Sk3iiKkypnEUtR6WfMgH0QZfKHM1+di+y9TFRtv6y//0rb+T+W8a9nsNL/ggj
nar86461qO0rOs2cXjp3kOG1FEJ5MVmFmBGtnrKpa73XpXyTqRxB/M0n1n/W9nGq
C4FSYa04T6N5RIZGBN2z2MT5IKGbFlbC8UrW0DxW7AYImQQcHtGl/m00QLVWutHQ
oVJYnFPlXTcHYvASLu+RhhsbDmxMgJJ0mcDpvsC4PjvB+TxywElgS70vE0XmLD+O
JtvsBslHZvPBKCOdT0MS+tgSOIfga+z1Z1g7+DVagf7quvmag8jfPioyKvxnK/Eg
sTUVi2ghzq8wm27ud/mIM7AY2qEORR8Go3TVB4HzWQgpZrt3i5MIlCaY504LzSRi
igHCzAPlHws+W0rB5N+er5/2pJKnfBSDiCiFAVtCLOZ7gLiMm0jhO2B6tUXHI/+M
RPjy02i59lINMRRev56GKtcd9qO/0kUJWdZTdA2XoS82ixPvZtXQpUpuL12ab+9E
aDK8Z4RHJYYfCT3Q5vNAXaiWQ+8PTWm2QgBR/bkwSWc+NpUFgNPN9PvQi8WEg5Um
AGMCAwEAAaNjMGEwHQYDVR0OBBYEFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMB8GA1Ud
IwQYMBaAFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMA8GA1UdEwEB/wQFMAMBAf8wDgYD
VR0PAQH/BAQDAgIEMA0GCSqGSIb3DQEBCwUAA4ICAQB8cMqTllHc8U+qCrOlg3H7
174lmaCsbo/bJ0C17JEgMLb4kvrqsXZs01U3mB/qABg/1t5Pd5AORHARs1hhqGIC
W/nKMav574f9rZN4PC2ZlufGXb7sIdJpGiO9ctRhiLuYuly10JccUZGEHpHSYM2G
tkgYbZba6lsCPYAAP83cyDV+1aOkTf1RCp/lM0PKvmxYN10RYsK631jrleGdcdkx
oSK//mSQbgcWnmAEZrzHoF1/0gso1HZgIn0YLzVhLSA/iXCX4QT2h3J5z3znluKG
1nv8NQdxei2DIIhASWfu804CA96cQKTTlaae2fweqXjdN1/v2nqOhngNyz1361mF
mr4XmaKH/ItTwOe72NI9ZcwS1lVaCvsIkTDCEXdm9rCNPAY10iTunIHFXRh+7KPz
lHGewCq/8TOohBRn0/NNfh7uRslOSZ/xKbN9tMBtw37Z8d2vvnXq/YWdsm1+JLVw
n6yYD/yacNJBlwpddla8eaVMjsF6nBnIgQOf9zKSe06nSTqvgwUHosgOECZJZ1Eu
zbH4yswbt02tKtKEFhx+v+OTge/06V+jGsqTWLsfrOCNLuA8H++z+pUENmpqnnHo
vaI47gC+TNpkgYGkkBT6B/m/U01BuOBBTzhIlMEZq9qkDWuM2cA5kW5V3FJUcfHn
w1IdYIg2Wxg7yHcQZemFQg==
-----END CERTIFICATE-----
""",
    )
    private val googleEcRoot = cert(
        """
-----BEGIN CERTIFICATE-----
MIICIjCCAaigAwIBAgIRAISp0Cl7DrWK5/8OgN52BgUwCgYIKoZIzj0EAwMwUjEc
MBoGA1UEAwwTS2V5IEF0dGVzdGF0aW9uIENBMTEQMA4GA1UECwwHQW5kcm9pZDET
MBEGA1UECgwKR29vZ2xlIExMQzELMAkGA1UEBhMCVVMwHhcNMjUwNzE3MjIzMjE4
WhcNMzUwNzE1MjIzMjE4WjBSMRwwGgYDVQQDDBNLZXkgQXR0ZXN0YXRpb24gQ0Ex
MRAwDgYDVQQLDAdBbmRyb2lkMRMwEQYDVQQKDApHb29nbGUgTExDMQswCQYDVQQG
EwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABCPaI3FO3z5bBQo8cuiEas4HjqCt
G/mLFfRT0MsIssPBEEU5Cfbt6sH5yOAxqEi5QagpU1yX4HwnGb7OtBYpDTB57uH5
Eczm34A5FNijV3s0/f0UPl7zbJcTx6xwqMIRq6NCMEAwDwYDVR0TAQH/BAUwAwEB
/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFFIyuyz7RkOb3NaBqQ5lZuA0QepA
MAoGCCqGSM49BAMDA2gAMGUCMETfjPO/HwqReR2CS7p0ZWoD/LHs6hDi422opifH
EUaYLxwGlT9SLdjkVpz0UUOR5wIxAIoGyxGKRHVTpqpGRFiJtQEOOTp/+s1GcxeY
uR2zh/80lQyu9vAFCj6E4AXc+osmRg==
-----END CERTIFICATE-----
""",
    )

    // A two-level test chain made with openssl (P-256), and an unrelated root
    private val testRoot = cert(
        """
-----BEGIN CERTIFICATE-----
MIIBmDCCAT2gAwIBAgIURjjjhkBleSeqKKe5a4k3TmiBwtQwCgYIKoZIzj0EAwIw
IDEeMBwGA1UEAwwVVGVzdCBBdHRlc3RhdGlvbiBSb290MCAXDTI2MTEzMDEyMjEy
MVoYDzIxMjYxMTA2MTIyMTIxWjAgMR4wHAYDVQQDDBVUZXN0IEF0dGVzdGF0aW9u
IFJvb3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASzG9L4K/FnUZptxkBELwq4
NUK3Iv3jjZ3yIE46C/ZHyoMHie2ji4COr0Av/ZGIkkTyWBk0e39uz78SN93Nl4yZ
o1MwUTAdBgNVHQ4EFgQUizuMuvnrSlHil/Nrh7+LaSIcaJ8wHwYDVR0jBBgwFoAU
izuMuvnrSlHil/Nrh7+LaSIcaJ8wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQD
AgNJADBGAiEA3deLBjkxIsUDdSXuPMmhOiIFn0njzNArxpXfY2TY+HICIQCX86uj
q8FRIZe1qj17tefT5b5iVnTloA6tv2vnU9N9bg==
-----END CERTIFICATE-----
""",
    )
    private val testLeaf = cert(
        """
-----BEGIN CERTIFICATE-----
MIIBPDCB4gIUCbduogu0953/JcU60FJlBLMdszwwCgYIKoZIzj0EAwIwIDEeMBwG
A1UEAwwVVGVzdCBBdHRlc3RhdGlvbiBSb290MCAXDTI2MTEzMDEyMjEyMVoYDzIx
MjYxMTA2MTIyMTIxWjAfMR0wGwYDVQQDDBRBbmRyb2lkIEtleXN0b3JlIEtleTBZ
MBMGByqGSM49AgEGCCqGSM49AwEHA0IABFAJ3A+RlueVD98EM2dyr5XId7NRhXPV
H0ljISz4K7F+BRMaOfJN5BKfSnROE3XU0avMDg3hoIAiSUJAxsCb0HYwCgYIKoZI
zj0EAwIDSQAwRgIhAO5kodLlRDhoNfXN8YAbzaSKHU7SDbkBgrLXQQoMRenQAiEA
5SNH2p+ofRm7xvCr/i+JA/diZLZyYSbZ1O3hnkZ1JRU=
-----END CERTIFICATE-----
""",
    )
    private val otherRoot = cert(
        """
-----BEGIN CERTIFICATE-----
MIIBgDCCASegAwIBAgIUbxjfwPmLX7cfbC9zU8nIXMPT/JUwCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKT3RoZXIgUm9vdDAgFw0yNjExMzAxMjIxMjFaGA8yMTI2MTEw
NjEyMjEyMVowFTETMBEGA1UEAwwKT3RoZXIgUm9vdDBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABO1DsD48zLtmWg51dW07blO8Kv0n/nRk5QXOgp31QZHeNicPlbDn
eYyHgq5ces1vGFpj6iNXQFY2EHvxNhDNmB6jUzBRMB0GA1UdDgQWBBQHltD+VczM
Qk91zC+FJJJStx6hETAfBgNVHSMEGDAWgBQHltD+VczMQk91zC+FJJJStx6hETAP
BgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIGmR7IAunREZeogv3L4O
QMke7udc2yDhdZKjrQq3i4LUAiBIE3HIpdChs51ypDHKoXDgtbOUSFrDHv5ctOFi
Lx+wRQ==
-----END CERTIFICATE-----
""",
    )

    @Test
    fun pinsAreTheKeysOfGooglesPublishedRoots() {
        val published = setOf(googleRsaRoot, googleEcRoot).map { TeppekiCrypto.sha256Hex(it.publicKey.encoded) }.toSet()
        assertEquals(TeppekiCrypto.GOOGLE_ATTESTATION_ROOTS, published)
        // Each root is self-signed, so a chain ending in it verifies
        assertEquals(TeppekiCrypto.ChainStatus.GOOGLE_ROOT, TeppekiCrypto.verifyAttestationChain(listOf(googleRsaRoot)))
        assertEquals(TeppekiCrypto.ChainStatus.GOOGLE_ROOT, TeppekiCrypto.verifyAttestationChain(listOf(googleEcRoot)))
    }

    @Test
    fun aChainIsTrustedOnlyWhenItsRootKeyIsPinned() {
        val chain = listOf(testLeaf, testRoot)
        val testPin = setOf(TeppekiCrypto.sha256Hex(testRoot.publicKey.encoded))
        assertEquals(TeppekiCrypto.ChainStatus.GOOGLE_ROOT, TeppekiCrypto.verifyAttestationChain(chain, testPin))
        // Valid signatures, but not a Google root (e.g. a chain a hook made up)
        assertEquals(TeppekiCrypto.ChainStatus.OTHER_ROOT, TeppekiCrypto.verifyAttestationChain(chain))
    }

    @Test
    fun brokenChainsAreRejected() {
        val anyPin = setOf(
            TeppekiCrypto.sha256Hex(testRoot.publicKey.encoded),
            TeppekiCrypto.sha256Hex(otherRoot.publicKey.encoded),
        ) + TeppekiCrypto.GOOGLE_ATTESTATION_ROOTS
        // The leaf was not signed by these roots
        assertEquals(TeppekiCrypto.ChainStatus.INVALID, TeppekiCrypto.verifyAttestationChain(listOf(testLeaf, otherRoot), anyPin))
        assertEquals(TeppekiCrypto.ChainStatus.INVALID, TeppekiCrypto.verifyAttestationChain(listOf(testLeaf, googleEcRoot), anyPin))
        // A leaf alone is not self-signed (and is not a CA)
        assertEquals(TeppekiCrypto.ChainStatus.INVALID, TeppekiCrypto.verifyAttestationChain(listOf(testLeaf), anyPin))
        assertEquals(TeppekiCrypto.ChainStatus.INVALID, TeppekiCrypto.verifyAttestationChain(emptyList(), anyPin))
        assertTrue(TeppekiCrypto.GOOGLE_ATTESTATION_ROOTS.all { it.matches(Regex("[0-9a-f]{64}")) })
    }

    @Test
    fun rkpChainsEnforceValidityDatesWhileFactoryRootsTolerateOldDates() {
        // Year 2040: past googleEcRoot's notAfter (2035-07-15), within googleRsaRoot's (2042)
        // Year 2050: past BOTH roots' notAfter
        val year2050 = java.util.Date(2524608000000L) // 2050-01-01T00:00:00Z
        // RKP EC root MUST fail validity check when expired (Google 2026-11 spec)
        assertEquals(
            TeppekiCrypto.ChainStatus.INVALID,
            TeppekiCrypto.verifyAttestationChain(listOf(googleEcRoot), now = year2050),
        )
        // Legacy factory RSA root still validates signature when date is expired
        assertEquals(
            TeppekiCrypto.ChainStatus.GOOGLE_ROOT,
            TeppekiCrypto.verifyAttestationChain(listOf(googleRsaRoot), now = year2050),
        )
    }
}
