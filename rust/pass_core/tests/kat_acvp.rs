//! NIST ACVP known-answer tests (FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-65).
//!
//! `fixtures/acvp_subset.json` is a small subset of the public-domain vectors published in
//! usnistgov/ACVP-Server (`gen-val/json-files/*/internalProjection.json`).

use ml_kem::{FromSeed, KeyExport, MlKem1024, TryKeyInit};
use pass_core::pqc::{mldsa_verify, MlDsaKeypair};
use pass_core::util::{hex, unhex};
use serde_json::Value;

fn fixtures() -> Value {
    serde_json::from_str(include_str!("fixtures/acvp_subset.json")).unwrap()
}

fn field(v: &Value, k: &str) -> Vec<u8> {
    unhex(v[k].as_str().unwrap()).unwrap()
}

#[test]
fn mlkem1024_keygen_from_seed_matches_acvp() {
    let f = fixtures();
    let cases = f["mlkem1024_keygen"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let mut seed = field(case, "d");
        seed.extend_from_slice(&field(case, "z"));
        let seed: [u8; 64] = seed.try_into().unwrap();
        let (_dk, ek) = MlKem1024::from_seed(&seed.into());
        assert_eq!(
            hex(&ek.to_bytes()),
            case["ek"].as_str().unwrap().to_lowercase(),
            "tc {}",
            case["tcId"]
        );
        // Same seed through the vault's own hybrid secret type.
        let hs = pass_core::pqc::HybridSecret {
            mlkem_seed: seed,
            x25519_sk: [1u8; 32],
        };
        assert_eq!(
            hex(&hs.public().mlkem_ek),
            case["ek"].as_str().unwrap().to_lowercase()
        );
    }
}

#[test]
fn mlkem1024_encapsulation_matches_acvp() {
    let f = fixtures();
    for case in f["mlkem1024_encaps"].as_array().unwrap() {
        let ek = <MlKem1024 as ml_kem::Kem>::EncapsulationKey::new_from_slice(&field(case, "ek"))
            .unwrap();
        let m: [u8; 32] = field(case, "m").try_into().unwrap();
        let (c, k) = ek.encapsulate_deterministic(&m.into());
        assert_eq!(
            hex(&c),
            case["c"].as_str().unwrap().to_lowercase(),
            "tc {}",
            case["tcId"]
        );
        assert_eq!(
            hex(&k),
            case["k"].as_str().unwrap().to_lowercase(),
            "tc {}",
            case["tcId"]
        );
    }
}

#[test]
fn mldsa65_keygen_from_seed_matches_acvp() {
    let f = fixtures();
    for case in f["mldsa65_keygen"].as_array().unwrap() {
        let kp = MlDsaKeypair::from_seed(&field(case, "seed")).unwrap();
        assert_eq!(
            hex(&kp.public_key()),
            case["pk"].as_str().unwrap().to_lowercase(),
            "tc {}",
            case["tcId"]
        );
    }
}

#[test]
fn mldsa65_sigver_matches_acvp() {
    let f = fixtures();
    let cases = f["mldsa65_sigver"].as_array().unwrap();
    assert!(cases.iter().any(|c| c["testPassed"].as_bool().unwrap()));
    assert!(cases.iter().any(|c| !c["testPassed"].as_bool().unwrap()));
    for case in cases {
        let ok = mldsa_verify(
            &field(case, "pk"),
            &field(case, "message"),
            &field(case, "context"),
            &field(case, "signature"),
        );
        assert_eq!(
            ok,
            case["testPassed"].as_bool().unwrap(),
            "tc {}",
            case["tcId"]
        );
    }
}
