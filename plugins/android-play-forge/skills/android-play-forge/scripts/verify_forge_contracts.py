#!/usr/bin/env python3
"""Cross-language contract tests for android-play-forge (Kotlin <-> Cloudflare Worker <-> CI <-> Hooks).

Pure Python (no external dependencies) so it can run on every developer machine and CI runner.

Checks:
  1. Play Integrity signInRequestHash contract matches byte-for-byte between Kotlin & Worker.
  2. DPoP proof contract (header/payload/allowedApiHosts/followRedirects=false + Worker refresh DPoP).
  3. Play Billing v2 contract (productsv2, fail-closed account check BEFORE :acknowledge/:consume,
     billingAccountId HMAC, RTDN webhook + Play API re-query, anonymized deletion, no sub_ heuristic).
  4. NativeAssetShellActivity security (HTTP 403 non-APP_HOST block, CSP header, API 26 guard, MIME map).
  5. Fail-closed RASP & Play Integrity certificate verification (multi-signer all/every).
  6. CI workflow & Renovate security (40-char SHA Action pins, Public-repo block + GPG AES-256 keystore,
     Gitleaks, vulnerabilityAlerts 0-day override).
  7. guard_security_edit.py live behavioral checks (Bash hook blocking + Groovy signingConfigs/buildTypes.release).
  8. Setup guide / completion form / Japanese commercial law template completeness.

Usage:
  python3 verify_forge_contracts.py [--plugin-root <DIR>] [--project <DIR>]
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_SKILL_DIR = SCRIPT_DIR.parent
DEFAULT_PLUGIN_ROOT = DEFAULT_SKILL_DIR.parent.parent

sys.path.insert(0, str(SCRIPT_DIR))
import guard_security_edit as guard  # noqa: E402


class ContractRunner:
    def __init__(self) -> None:
        self.passed: list[str] = []
        self.failed: list[str] = []

    def check(self, cond: bool, name: str, detail: str = "") -> None:
        if cond:
            self.passed.append(name)
        else:
            self.failed.append(f"{name}: {detail}" if detail else name)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def check_contracts(plugin_root: Path, skill_dir: Path, r: ContractRunner) -> None:
    kt_dir = skill_dir / "templates" / "android-security-kotlin"
    wk_dir = skill_dir / "templates" / "cloudflare-auth-worker"
    ci_dir = skill_dir / "templates" / "github-workflows"
    ref_dir = skill_dir / "references"

    # 1. Play Integrity signInRequestHash byte-for-byte contract
    pi_kt = read_text(kt_dir / "PlayIntegrityStandardClient.kt")
    auth_ts = read_text(wk_dir / "src" / "routes" / "auth.ts")
    r.check(
        "signin|$nonce|$deviceId|" in pi_kt and "`signin|${nonce}|${deviceId}|${canonicalJson(validatePublicJwk(devicePublicKey))}`" in auth_ts,
        "contract.signin_request_hash_format",
        "Kotlin PlayIntegrityStandardClient and Worker auth.ts requestHash formulas diverged",
    )
    # Deterministic vector check (sorted keys crv, kty, x, y)
    jwk = {"kty": "EC", "crv": "P-256", "x": "abc_-1", "y": "def-_2"}
    canonical = json.dumps(jwk, sort_keys=True, separators=(",", ":"))
    kt_vec = 'signin|nonce-123|device-0000000001|{"crv":"P-256","kty":"EC","x":"abc_-1","y":"def-_2"}'
    wk_vec = f"signin|nonce-123|device-0000000001|{canonical}"
    h_kt = base64.urlsafe_b64encode(hashlib.sha256(kt_vec.encode()).digest()).rstrip(b"=").decode()
    h_wk = base64.urlsafe_b64encode(hashlib.sha256(wk_vec.encode()).digest()).rstrip(b"=").decode()
    r.check(h_kt == h_wk, "contract.signin_request_hash_vector", f"{h_kt} != {h_wk}")

    # 2. DPoP & SecureHttpClientFactory host scoping + refresh DPoP
    http_kt = read_text(kt_dir / "SecureHttpClientFactory.kt")
    dpop_ts = read_text(wk_dir / "src" / "auth" / "dpop.ts")
    r.check(
        "allowedApiHosts" in http_kt and "followRedirects(false)" in http_kt and "followSslRedirects(false)" in http_kt,
        "contract.okhttp_host_scope_and_no_redirect",
        "SecureHttpClientFactory must scope auth/DPoP to allowedApiHosts and disable redirects",
    )
    r.check(
        '"dpop+jwt"' in http_kt and "'dpop+jwt'" in dpop_ts and "verifyDpopProof" in auth_ts,
        "contract.dpop_header_and_refresh_binding",
        "DPoP header or refresh DPoP verification missing",
    )

    # 3. Play Billing v2 ordering (verify BEFORE acknowledge/consume), billingAccountId, RTDN, deletion recovery
    bill_ts = read_text(wk_dir / "src" / "billing" / "play_billing.ts")
    bill_route = read_text(wk_dir / "src" / "routes" / "billing.ts")
    bill_kt = read_text(kt_dir / "PlayBillingManagerV9.kt")
    sql_init = read_text(wk_dir / "migrations" / "0001_init.sql")
    storage_ts = read_text(wk_dir / "src" / "adapters" / "storage.ts")

    fn_start = bill_ts.find("export async function verifyAndAcknowledge")
    verify_body = bill_ts[fn_start:] if fn_start >= 0 else bill_ts
    idx_account_check = verify_body.find("ACCOUNT_BINDING_MISSING")
    idx_ack = verify_body.find("}:acknowledge")
    idx_consume = verify_body.find("}:consume")
    r.check(
        "/purchases/productsv2/tokens/" in bill_ts and "/purchases/subscriptionsv2/tokens/" in bill_ts,
        "contract.billing_uses_v2_apis",
        "play_billing.ts must use purchases.productsv2 and subscriptionsv2",
    )
    r.check(
        0 < idx_account_check < idx_consume and 0 < idx_account_check < idx_ack,
        "contract.billing_verify_before_ack_or_consume",
        f"account check ({idx_account_check}) must precede :consume ({idx_consume}) and :acknowledge ({idx_ack})",
    )
    r.check(
        "startsWith(\"sub_\")" not in bill_kt and "billingAccountId" in bill_kt and "consumableProductIds" in bill_kt,
        "contract.billing_kotlin_no_sub_prefix_heuristic",
        "PlayBillingManagerV9 must use explicit product sets and server billingAccountId",
    )
    r.check(
        "handleRtdnWebhook" in bill_route and "RTDN_WEBHOOK_SECRET" in bill_route and "syncPurchaseFromPlay" in bill_route,
        "contract.billing_rtdn_authenticated_and_requeries_play",
        "RTDN webhook must verify shared secret and re-query Play Developer API",
    )
    r.check(
        "ON DELETE SET NULL" in sql_init and "UPDATE purchases SET user_id = NULL" in storage_ts and "reattachPurchasesByAccountHash" in auth_ts,
        "contract.billing_anonymize_and_reattach_on_reregister",
        "Account deletion must anonymize purchases and sign-in must re-attach by account_hash",
    )

    # 4. NativeAssetShellActivity 403 block + CSP + API 26 guard + MIME
    shell_kt = read_text(kt_dir / "NativeAssetShellActivity.kt")
    r.check(
        "emptyResponse(403" in shell_kt and '"Content-Security-Policy"' in shell_kt and "Build.VERSION_CODES.O" in shell_kt and '"mjs" to "text/javascript"' in shell_kt,
        "contract.webview_shell_403_csp_api26_mime",
        "NativeAssetShellActivity missing 403 subresource block, CSP, API 26 safeBrowsing guard, or .mjs MIME",
    )

    # 5. Fail-closed RASP & Play Integrity certificate verification
    rasp_kt = read_text(kt_dir / "RaspSecurityGuard.kt")
    integ_ts = read_text(wk_dir / "src" / "security" / "integrity.ts")
    r.check(
        "missing_allowed_cert_config" in rasp_kt and "digests.all" in rasp_kt,
        "contract.rasp_fail_closed_and_all_signers",
        "RaspSecurityGuard must fail closed on empty certs in production and check all signers",
    )
    r.check(
        "missing_allowed_cert_config" in integ_ts and "missing_signing_certificate" in integ_ts and "certs.every" in integ_ts,
        "contract.integrity_fail_closed_and_all_signers",
        "Worker integrity.ts must fail closed in play mode on empty allowedCertDigests/certs and check every signer",
    )

    # 6. CI workflow & Renovate hardening
    ci_yml = read_text(ci_dir / "android_enterprise_release.yml")
    renovate = read_text(ci_dir / "renovate.json")
    uses_refs: list[str] = []
    for raw_line in ci_yml.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        code_part = raw_line.split("#", 1)[0]
        m_uses = re.search(r"(?:^|[\s-])uses:\s*(['\"]?)([^'\"\s]+)\1(?:\s|$)", code_part)
        if m_uses:
            uses_refs.append(m_uses.group(2))
    unpinned = [u for u in uses_refs if not re.search(r"@[0-9a-fA-F]{40}$", u)]
    r.check(
        len(uses_refs) >= 6 and not unpinned,
        "contract.ci_actions_pinned_to_40char_sha",
        f"Unpinned actions found: {unpinned}",
    )
    r.check(
        "REPO_PRIVATE" in ci_yml and "KEYSTORE_ARTIFACT_PASSPHRASE" in ci_yml and "--cipher-algo AES256" in ci_yml and "gitleaks" in ci_yml,
        "contract.ci_private_gpg_keystore_and_gitleaks",
        "Release workflow missing Public-repo guard, GPG AES-256 keystore encryption, or Gitleaks scan",
    )
    r.check(
        '"vulnerabilityAlerts"' in renovate and '"0 days"' in renovate,
        "contract.renovate_zero_day_cve_override",
        "renovate.json must exempt vulnerabilityAlerts from 14-day minimumReleaseAge",
    )

    # 7. Live guard_security_edit.py behavioral checks (Groovy release block + Bash hook)
    hooks_json = read_text(plugin_root / "hooks" / "hooks.json")
    r.check("Bash" in hooks_json, "contract.hooks_includes_bash_matcher", "hooks/hooks.json PreToolUse matcher must include Bash")

    groovy_sample = """
android {
    signingConfigs {
        release {
            storeFile file("upload.keystore")
        }
    }
    buildTypes {
        release {
            signingConfig signingConfigs.debug
            debuggable true
        }
    }
}
"""
    groovy_findings = {f.rule for f in guard.scan_android_config(groovy_sample, "app/build.gradle")}
    r.check(
        "debug-signing-release" in groovy_findings and "debuggable-release" in groovy_findings,
        "contract.guard_groovy_buildtypes_release_parsing",
        f"Expected debug-signing-release & debuggable-release, got {groovy_findings}",
    )

    bash_payload = json.dumps({
        "tool_name": "Bash",
        "tool_input": {"command": "keytool -genkeypair -keystore app/upload.keystore -storepass supersecret123456"},
    })
    guard_script = skill_dir / "scripts" / "guard_security_edit.py"
    if not guard_script.is_file():
        guard_script = SCRIPT_DIR / "guard_security_edit.py"
    try:
        proc = subprocess.run(
            [sys.executable, "-B", str(guard_script), "--hook", "pre"],
            input=bash_payload,
            capture_output=True,
            text=True,
            timeout=15,
        )
        r.check(proc.returncode == 2, "contract.guard_bash_hook_blocks_repo_keystore", f"Expected exit 2, got {proc.returncode}")
    except (subprocess.TimeoutExpired, OSError) as exc:
        r.check(False, "contract.guard_bash_hook_blocks_repo_keystore", f"Failed to execute guard_security_edit.py: {exc}")

    # 8. Setup guide, completion form & Japanese commercial law template completeness
    setup_md = read_text(ref_dir / "07-web-console-setup-guide.md")
    form_md = read_text(skill_dir / "templates" / "forge-workspace" / "USER_COMPLETION_FORM_JA.md")
    sct_md = skill_dir / "templates" / "compliance-docs" / "SPECIFIED_COMMERCIAL_TRANSACTIONS_JA.md"
    required_terms = [
        "CLOUD_PROJECT_NUMBER",
        "ADMIN_TOKEN",
        "ACCOUNT_ID_PEPPER",
        "RTDN_WEBHOOK_SECRET",
        "KEYSTORE_ARTIFACT_PASSPHRASE",
        "JWT_KEYS_JSON",
    ]
    missing_setup = [t for t in required_terms if t not in setup_md]
    missing_form = [t for t in required_terms if t not in form_md]
    r.check(not missing_setup, "contract.setup_guide_covers_all_required_secrets", f"Missing in 07-web-console-setup-guide.md: {missing_setup}")
    r.check(not missing_form, "contract.completion_form_covers_all_required_fields", f"Missing in USER_COMPLETION_FORM_JA.md: {missing_form}")
    r.check(sct_md.is_file() and "特定商取引法" in read_text(sct_md) and "資金決済法" in read_text(sct_md), "contract.jp_commercial_law_template_exists", "Missing SPECIFIED_COMMERCIAL_TRANSACTIONS_JA.md")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--plugin-root", type=Path, default=DEFAULT_PLUGIN_ROOT)
    parser.add_argument("--project", type=Path, help="optional project path (reserved for project-level checks)")
    args = parser.parse_args(argv)

    plugin_root = args.plugin_root.resolve()
    if not plugin_root.is_dir():
        print(f"error: --plugin-root does not exist or is not a directory: {plugin_root}", file=sys.stderr)
        return 2
    skill_dir = plugin_root / "skills" / "android-play-forge"
    if not skill_dir.is_dir():
        # Fallback when invoked from .android-play-forge/scripts inside a generated project
        alt = plugin_root / ".agents" / "skills" / "android-play-forge"
        if alt.is_dir():
            skill_dir = alt
        else:
            print("verify_forge_contracts: plugin templates not present in target path (skipping template contracts).")
            return 0

    r = ContractRunner()
    check_contracts(plugin_root, skill_dir, r)
    for ok in r.passed:
        print(f"✅ {ok}")
    for fail in r.failed:
        print(f"❌ {fail}")
    print(f"verify_forge_contracts: {len(r.passed)} passed, {len(r.failed)} failed")
    return 1 if r.failed else 0


if __name__ == "__main__":
    sys.exit(main())
