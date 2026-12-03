#!/usr/bin/env python3
"""1200 FIX Project — Agent D Cycle 2 Regression Tests ([D-101]..[D-200]).

Lives in tools/ (NOT inside plugins/android-play-forge/) so packaged plugin ZIPs
stay unpolluted. Tests Python scripts, verify_16kb_and_signing.sh, the
Cloudflare Auth Worker template (TypeScript + Vitest + live edge cases),
Android Kotlin security templates, CI workflow template, and Gradle template.
"""
from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_ROOT = REPO_ROOT / "plugins" / "android-play-forge"
SKILL_DIR = PLUGIN_ROOT / "skills" / "android-play-forge"
SCRIPTS_DIR = SKILL_DIR / "scripts"
TEMPLATES_DIR = SKILL_DIR / "templates"
WORKER_DIR = TEMPLATES_DIR / "cloudflare-auth-worker"
KOTLIN_DIR = TEMPLATES_DIR / "android-security-kotlin"
BACKEND_NODE_MODULES = REPO_ROOT / "backend" / "node_modules"

sys.path.insert(0, str(SCRIPTS_DIR))
import audit_android_security as audit_mod  # noqa: E402
import check_latest_versions as versions_mod  # noqa: E402
import generate_compliance_evidence as evidence_mod  # noqa: E402
import guard_security_edit as guard_mod  # noqa: E402
import validate_plugin_integrity as validate_mod  # noqa: E402
import verify_forge_contracts as contracts_mod  # noqa: E402


def _build_minimal_elf64(p_align: int) -> bytes:
    """Build a minimal 64-bit little-endian ELF with 1 PT_LOAD segment."""
    phoff = 64
    phentsize = 56
    phnum = 1
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    struct.pack_into("<Q", ehdr, 0x20, phoff)
    struct.pack_into("<HH", ehdr, 0x36, phentsize, phnum)
    phdr = bytearray(56)
    struct.pack_into("<I", phdr, 0x00, 1)  # PT_LOAD
    struct.pack_into("<Q", phdr, 0x30, p_align)
    return bytes(ehdr + phdr)


def _build_minimal_elf32(p_align: int) -> bytes:
    """Build a minimal 32-bit little-endian ELF (52-byte header) with 1 PT_LOAD segment."""
    phoff = 52
    phentsize = 32
    phnum = 1
    ehdr = bytearray(52)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 1  # ELFCLASS32
    ehdr[5] = 1  # ELFDATA2LSB
    struct.pack_into("<I", ehdr, 0x1C, phoff)
    struct.pack_into("<HH", ehdr, 0x2A, phentsize, phnum)
    phdr = bytearray(32)
    struct.pack_into("<I", phdr, 0x00, 1)  # PT_LOAD
    struct.pack_into("<I", phdr, 0x1C, p_align)
    return bytes(ehdr + phdr)


class GuardSecurityEditTests(unittest.TestCase):
    def test_balanced_block_handles_braces_in_comments_and_strings(self) -> None:
        gradle = """
android {
    buildTypes {
        release {
            // brace inside comment: }
            val note = "brace inside string: }"
            signingConfig = signingConfigs["debug"]
            isDebuggable = true
        }
    }
}
"""
        rules = {f.rule for f in guard_mod.scan_android_config(gradle, "app/build.gradle.kts")}
        self.assertIn("debug-signing-release", rules)
        self.assertIn("debuggable-release", rules)

    def test_xml_comments_ignored_and_single_quotes_detected(self) -> None:
        manifest = """
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <!-- android:debuggable="true" android:usesCleartextTraffic="true" -->
  <application android:debuggable='true' android:usesCleartextTraffic='true' />
</manifest>
"""
        rules = {f.rule for f in guard_mod.scan_android_config(manifest, "app/src/main/AndroidManifest.xml")}
        self.assertIn("debuggable-manifest", rules)
        self.assertIn("cleartext-manifest", rules)

        commented_only = """
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <!-- android:debuggable="true" -->
  <application android:debuggable="false" />
</manifest>
"""
        rules_clean = {f.rule for f in guard_mod.scan_android_config(commented_only, "app/src/main/AndroidManifest.xml")}
        self.assertNotIn("debuggable-manifest", rules_clean)

    def test_debug_source_relative_paths_and_bash_guard(self) -> None:
        self.assertTrue(guard_mod._is_debug_source("src/debug/res/xml/network_security_config.xml"))
        self.assertFalse(guard_mod._is_debug_source("src/main/res/xml/network_security_config.xml"))

        # Bash traversal outside /tmp blocked, user CA bash write blocked, release_keystore_base64.txt blocked
        f1 = guard_mod.scan_bash_command("keytool -genkeypair -keystore /tmp/../app/upload.keystore")
        self.assertTrue(any(f.rule == "bash-keystore-write" for f in f1))
        f2 = guard_mod.scan_bash_command("echo '<certificates src=\"user\"/>' > res/xml/network_security_config.xml")
        self.assertTrue(any(f.rule == "bash-insecure-android-config" for f in f2))

        hook_payload = json.dumps({
            "tool_name": "Write",
            "tool_input": {"file_path": "release_keystore_base64.txt", "content": "AAAA"},
        })
        proc = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS_DIR / "guard_security_edit.py"), "--hook", "pre"],
            input=hook_payload,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 2)

    def test_missing_scan_path_exits_2_and_symlinks_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "does_not_exist"
            self.assertEqual(guard_mod.main(["--scan", str(missing)]), 2)

            outside = Path(td) / "outside.txt"
            outside.write_text("AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
            scan_dir = Path(td) / "proj"
            scan_dir.mkdir()
            (scan_dir / "link.txt").symlink_to(outside)
            findings = guard_mod.scan_tree(scan_dir)
            self.assertEqual(findings, [])


class AuditAndroidSecurityTests(unittest.TestCase):
    def test_elf_min_load_align_hardening(self) -> None:
        self.assertEqual(audit_mod.elf_min_load_align(_build_minimal_elf64(0x4000)), 0x4000)
        self.assertEqual(audit_mod.elf_min_load_align(_build_minimal_elf32(0x1000)), 0x1000)
        bad_class = bytearray(_build_minimal_elf64(0x4000))
        bad_class[4] = 99
        self.assertIsNone(audit_mod.elf_min_load_align(bytes(bad_class)))
        bad_phent = bytearray(_build_minimal_elf64(0x4000))
        struct.pack_into("<H", bad_phent, 0x36, 4)  # phentsize too small
        self.assertIsNone(audit_mod.elf_min_load_align(bytes(bad_phent)))

    def test_dtd_manifest_rejected_and_missing_nsc_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            (proj / "app").mkdir(parents=True)
            (proj / "app" / "build.gradle.kts").write_text(
                'plugins { id("com.android.application") }\nandroid { defaultConfig { targetSdk = 37 } }\n',
                encoding="utf-8",
            )
            manifest = proj / "app" / "src" / "main" / "AndroidManifest.xml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text(
                '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><manifest><application/></manifest>',
                encoding="utf-8",
            )
            rep = audit_mod.run_audit(proj, audit_mod.DEFAULT_EXCLUDES)
            ids = {c.id: c.status for c in rep.checks}
            self.assertEqual(ids.get("platform.manifest[app]"), "FAIL")

            # Now test missing network_security_config + half-protected exported provider
            manifest.write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:allowBackup="false" android:networkSecurityConfig="@xml/missing_nsc">
    <provider android:name=".MyProvider" android:exported="true" android:readPermission="com.example.READ" />
  </application>
</manifest>
""",
                encoding="utf-8",
            )
            rep2 = audit_mod.run_audit(proj, audit_mod.DEFAULT_EXCLUDES)
            by_id = {c.id: c.status for c in rep2.checks}
            self.assertEqual(by_id.get("network.nsc[app]"), "FAIL")
            self.assertEqual(by_id.get("platform.exported[app:.MyProvider]"), "FAIL")

    def test_resolve_sdk_ignores_comments_and_missing_project_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proj = Path(td)
            (proj / "gradle").mkdir()
            (proj / "gradle" / "libs.versions.toml").write_text('[versions]\ntarget-sdk = "36"\n', encoding="utf-8")
            gradle_text = "// targetSdk = 33\nandroid { defaultConfig { targetSdk = libs.versions.target.sdk.get().toInt() } }\n"
            catalog = audit_mod.load_catalog(proj)
            sdk_val, _ = audit_mod.resolve_sdk(gradle_text, ["targetSdk"], catalog, None)
            self.assertEqual(sdk_val, 36)
            self.assertEqual(audit_mod.main(["--project", str(proj / "nope")]), 2)
            self.assertTrue(audit_mod.excluded("node_modules/pkg/index.js", ["**/node_modules/**"]))


class ValidateAndContractsTests(unittest.TestCase):
    def test_validate_plugin_integrity_clean_and_no_pycache(self) -> None:
        pycache_dir = SCRIPTS_DIR / "__pycache__"
        if pycache_dir.exists():
            shutil.rmtree(pycache_dir)
        rc = validate_mod.main(["--root", str(PLUGIN_ROOT)])
        self.assertEqual(rc, 0)
        self.assertFalse(pycache_dir.exists(), "validate_plugin_integrity must not create __pycache__ inside plugin")

    def test_validate_crlf_and_non_dict_manifest(self) -> None:
        fm = validate_mod.parse_frontmatter("---\r\nname: 'demo'\r\ndescription: \"hello\"\r\n---\r\nbody")
        self.assertEqual(fm.get("name"), "demo")
        self.assertEqual(fm.get("description"), "hello")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".claude-plugin").mkdir()
            (root / ".claude-plugin" / "plugin.json").write_text("[]", encoding="utf-8")
            r = validate_mod.Result()
            validate_mod.check_manifests(root, r)
            self.assertTrue(r.errors)

    def test_verify_forge_contracts_passes_and_rejects_missing_root(self) -> None:
        self.assertEqual(contracts_mod.main(["--plugin-root", str(PLUGIN_ROOT)]), 0)
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(contracts_mod.main(["--plugin-root", str(Path(td) / "missing")]), 2)


class CheckLatestVersionsAndEvidenceTests(unittest.TestCase):
    def test_prerelease_regex_and_offline_prerelease_detection(self) -> None:
        self.assertFalse(versions_mod.is_prerelease("crc32-1.0.0"))
        self.assertTrue(versions_mod.is_prerelease("1.0.0-rc1"))
        self.assertTrue(versions_mod.is_prerelease("1.0.0rc2"))
        self.assertTrue(versions_mod.is_prerelease("2.0.0-alpha01"))

        with self.assertRaises(ValueError):
            versions_mod.fetch("http://example.com/test")
        with self.assertRaises(ValueError):
            versions_mod.maven_versions(versions_mod.GOOGLE_MAVEN, "bad..group:art")

        with tempfile.TemporaryDirectory() as td:
            cat = Path(td) / "libs.versions.toml"
            cat.write_text('[versions]\nagp = "9.0.0-alpha01"\n', encoding="utf-8")
            orig_sources = dict(versions_mod.SOURCES)
            try:
                for k in list(versions_mod.SOURCES):
                    versions_mod.SOURCES[k] = lambda _q: (_ for _ in ()).throw(urllib.error.URLError("offline"))
                rows = versions_mod.run(cat, strict_catalog=True)
                agp_row = next(r for r in rows if r.key == "agp")
                self.assertTrue(agp_row.status.startswith("ERROR"))
            finally:
                versions_mod.SOURCES.clear()
                versions_mod.SOURCES.update(orig_sources)

            self.assertEqual(versions_mod.main(["--catalog", str(Path(td) / "missing.toml")]), 2)

    def test_compliance_evidence_info_only_and_severity_sorting(self) -> None:
        mark, _ = evidence_mod.evaluate([{"id": "network.info_only", "status": "INFO"}], ("network.",))
        self.assertEqual(mark, "📝")
        mark_fail, sorted_rel = evidence_mod.evaluate(
            [
                {"id": "network.a", "status": "PASS"},
                {"id": "network.b", "status": "PASS"},
                {"id": "network.c", "status": "PASS"},
                {"id": "network.d", "status": "PASS"},
                {"id": "network.e", "status": "FAIL", "location": "a|b\nc"},
            ],
            ("network.",),
        )
        self.assertEqual(mark_fail, "❌")
        self.assertEqual(sorted_rel[0]["status"], "FAIL")

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "evidence.md"
            self.assertEqual(
                evidence_mod.main(["--project", td, "--output", str(out), "--audit-json", str(Path(td) / "missing.json")]),
                2,
            )
            audit_json = Path(td) / "audit.json"
            audit_json.write_text(
                json.dumps({
                    "project": "demo|pipe",
                    "checks": [
                        {"id": "network.1", "status": "PASS", "title": "p1"},
                        {"id": "network.2", "status": "PASS", "title": "p2"},
                        {"id": "network.3", "status": "PASS", "title": "p3"},
                        {"id": "network.4", "status": "PASS", "title": "p4"},
                        {"id": "network.5", "status": "FAIL", "title": "f|1", "location": "x|y"},
                    ],
                }),
                encoding="utf-8",
            )
            self.assertEqual(evidence_mod.main(["--project", td, "--output", str(out), "--audit-json", str(audit_json)]), 0)
            md = out.read_text(encoding="utf-8")
            self.assertIn("FAIL `network.5`", md)
            self.assertIn("(+1)", md)
            self.assertIn("x\\|y", md)


class Verify16kbScriptTests(unittest.TestCase):
    def test_verify_16kb_rejects_unknown_flag_and_corrupt_arm64_so(self) -> None:
        script = SCRIPTS_DIR / "verify_16kb_and_signing.sh"
        proc_bad_flag = subprocess.run(["bash", str(script), "--bogus"], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc_bad_flag.returncode, 2)

        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "bad.apk"
            with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("lib/arm64-v8a/libcorrupt.so", b"NOT_AN_ELF")
            proc = subprocess.run(
                ["bash", str(script), "--allow-debug-cert", str(apk)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("invalid/non-64-bit ELF", proc.stdout)
            self.assertIn("FAILED", proc.stdout)


class CloudflareWorkerTemplateTests(unittest.TestCase):
    def test_worker_typecheck_vitest_and_cycle2_regressions(self) -> None:
        self.assertTrue(BACKEND_NODE_MODULES.is_dir(), "backend/node_modules required for template typecheck/vitest")
        with tempfile.TemporaryDirectory() as td:
            tmp_worker = Path(td) / "worker"
            shutil.copytree(WORKER_DIR, tmp_worker)
            (tmp_worker / "node_modules").symlink_to(BACKEND_NODE_MODULES)

            # Add an ephemeral regression test file inside the temp copy only
            reg_test = tmp_worker / "test" / "cycle2_regression.test.ts"
            reg_test.write_text(
                """
import { describe, expect, it } from 'vitest';
import { readJson, HttpError } from '../src/env.js';
import { base64ToBytes, base64UrlToBytes, canonicalJson, normalizeCertDigest } from '../src/util/encoding.js';
import { maskPii, shardKeyFor } from '../src/security/audit_log.js';
import { parseAppConfig, isRouteDisabled } from '../src/security/kill_switch.js';
import { ConsoleTelemetry } from '../src/adapters/telemetry.js';
import { evaluateIntegrity } from '../src/security/integrity.js';
import { getGoogleAccessToken } from '../src/google/service_account.js';
import { routeRequest } from '../src/index.js';
import { MemoryStorage } from '../src/adapters/memory_storage.js';
import { verifyDpopProof } from '../src/auth/dpop.js';

describe('Cycle 2 worker hardening regressions', () => {
  it('readJson rejects non-object JSON roots and enforces UTF-8 byte limits', async () => {
    await expect(readJson(new Request('https://x/', { method: 'POST', body: 'null' }))).rejects.toMatchObject({ status: 400, code: 'INVALID_JSON' });
    await expect(readJson(new Request('https://x/', { method: 'POST', body: '[1,2]' }))).rejects.toMatchObject({ status: 400, code: 'INVALID_JSON' });
    const multiByte = JSON.stringify({ s: 'あ'.repeat(40) }); // > 120 UTF-8 bytes, < 50 UTF-16 chars
    await expect(readJson(new Request('https://x/', { method: 'POST', body: multiByte }), 64)).rejects.toMatchObject({ status: 413, code: 'PAYLOAD_TOO_LARGE' });
  });

  it('encoding rejects invalid padding and canonicalJson handles undefined in arrays', () => {
    expect(() => base64UrlToBytes('a')).toThrow();
    expect(() => base64ToBytes('YWJj=')).toThrow();
    expect(canonicalJson([1, undefined, 2])).toBe('[1,null,2]');
    expect(normalizeCertDigest('ab+cd/ef==')).toBe('ab-cd_ef');
  });

  it('kill_switch blocks disabling /v1/admin/ or root and ignores malformed feature values', () => {
    const cfg = parseAppConfig({
      disabledRoutes: ['/', '/v1', '/v1/admin', '/v1/admin/app-config', '/v1/billing/verify'],
      features: { bad: null, good: { enabled: true, rollout: Number.NaN } },
      killedVersionCodes: [1, -5, 2.5, 'x'],
    });
    expect(cfg.disabledRoutes).toEqual(['/v1/billing/verify']);
    expect(isRouteDisabled(cfg, '/v1/admin/app-config')).toBe(false);
    expect(cfg.killedVersionCodes).toEqual([1]);
    expect(cfg.features.good?.rollout).toBeUndefined();
  });

  it('audit_log redacts extended sensitive keys and handles bad shard/ts args', () => {
    const masked = maskPii({ apiKey: 'k1', cookie: 'c1', pepper: 'p1' }) as Record<string, unknown>;
    expect(masked).toEqual({ apiKey: '[redacted]', cookie: '[redacted]', pepper: '[redacted]' });
    expect(shardKeyFor('u1', Number.NaN, 0)).toMatch(/^\\d{4}-\\d{2}-\\d{2}:s\\d+$/);
  });

  it('ConsoleTelemetry prevents metadata spoofing and handles BigInt/circular', () => {
    const logs: string[] = [];
    const orig = console.log;
    console.log = (s: string) => logs.push(s);
    try {
      const cyc: Record<string, unknown> = { severity: 'error', event: 'spoof', ts: 1, big: 42n };
      cyc.self = cyc;
      new ConsoleTelemetry().log('info', 'real_event', cyc);
      const parsed = JSON.parse(logs[0]!) as Record<string, unknown>;
      expect(parsed.severity).toBe('info');
      expect(parsed.event).toBe('real_event');
      expect(parsed.big).toBe('42');
      expect(parsed.self).toBe('[circular]');
    } finally {
      console.log = orig;
    }
  });

  it('service_account rejects non-Google token_uri (SSRF guard)', async () => {
    const badSa = JSON.stringify({ client_email: 'a@b.iam.gserviceaccount.com', private_key: 'x', token_uri: 'https://evil.example/token' });
    await expect(getGoogleAccessToken(badSa, 'scope')).rejects.toBeInstanceOf(HttpError);
  });

  it('integrity rejects omitted appIntegrity.packageName in play mode and non-digit timestampMillis', () => {
    const nowMs = 1_800_000_000_000;
    const res = evaluateIntegrity(
      {
        requestDetails: { requestPackageName: 'com.ex.app', requestHash: 'h', timestampMillis: String(nowMs) },
        appIntegrity: { appRecognitionVerdict: 'PLAY_RECOGNIZED', certificateSha256Digest: ['AAAA'] },
        deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_DEVICE_INTEGRITY'] },
      },
      { packageName: 'com.ex.app', expectedRequestHash: 'h', allowedCertDigests: ['AAAA'], mode: 'play', nowMs },
    );
    expect(res.accepted).toBe(false);
    expect(res.reasons).toContain('app_package_mismatch');
  });

  it('dpop rejects null JSON header/payload and colon in jti with 401', async () => {
    const storage = new MemoryStorage();
    const nullSeg = btoa('null').replace(/=+$/, '');
    await expect(
      verifyDpopProof({
        proof: `${nullSeg}.${nullSeg}.${btoa('x'.repeat(64)).replace(/=+$/, '')}`,
        method: 'GET',
        url: 'https://api.example.com/v1/me',
        publicJwk: { kty: 'EC', crv: 'P-256', x: 'abc', y: 'def' },
        expectedKid: 'dev-1',
        storage,
      }),
    ).rejects.toMatchObject({ status: 401, code: 'INVALID_DPOP' });
  });

  it('config route requires strict Bearer prefix for admin and integer x-app-version-code', async () => {
    const storage = new MemoryStorage();
    const env = {
      APP_PACKAGE_NAME: 'com.ex.app',
      GOOGLE_CLIENT_IDS: 'cid',
      ADMIN_TOKEN: 'a'.repeat(40),
    } as unknown as Parameters<typeof routeRequest>[1];
    const r1 = await routeRequest(
      new Request('https://api.example.com/v1/app-config', { headers: { 'x-app-version-code': '12abc' } }),
      env,
      { storage },
    );
    expect(r1.status).toBe(400);

    const r2 = await routeRequest(
      new Request('https://api.example.com/v1/admin/app-config', {
        method: 'PUT',
        headers: { authorization: 'a'.repeat(40), 'content-type': 'application/json' },
        body: '{}',
      }),
      env,
      { storage },
    );
    expect(r2.status).toBe(401);
  });
});
""",
                encoding="utf-8",
            )
            tsc = subprocess.run(
                [str(tmp_worker / "node_modules" / ".bin" / "tsc"), "--noEmit"],
                cwd=tmp_worker,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(tsc.returncode, 0, f"tsc failed:\n{tsc.stdout}\n{tsc.stderr}")

            vitest = subprocess.run(
                [str(tmp_worker / "node_modules" / ".bin" / "vitest"), "run"],
                cwd=tmp_worker,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(vitest.returncode, 0, f"vitest failed:\n{vitest.stdout}\n{vitest.stderr}")


class KotlinAndTemplateHardeningTests(unittest.TestCase):
    def test_kotlin_ci_and_gradle_templates_have_cycle2_fixes(self) -> None:
        forced = (KOTLIN_DIR / "ForcedUpdateManager.kt").read_text(encoding="utf-8")
        self.assertIn("activity.applicationContext", forced)
        self.assertIn("CancellationException", forced)
        self.assertIn("activity.isFinishing || activity.isDestroyed", forced)

        shred = (KOTLIN_DIR / "KillSwitchAndCryptoShredder.kt").read_text(encoding="utf-8")
        self.assertIn('json.isNull("message")', shred)
        self.assertIn("UNKNOWN_DEVICE", shred)
        self.assertIn(".commit()", shred)

        shell = (KOTLIN_DIR / "NativeAssetShellActivity.kt").read_text(encoding="utf-8")
        self.assertIn("allowUniversalAccessFromFileURLs = false", shell)
        self.assertIn("MAX_BRIDGE_MESSAGE_CHARS", shell)
        self.assertIn("url.userInfo != null", shell)

        billing = (KOTLIN_DIR / "PlayBillingManagerV9.kt").read_text(encoding="utf-8")
        self.assertIn("SERVICE_DISCONNECTED", billing)
        self.assertIn("offerToken is required for subscription purchases", billing)

        integrity = (KOTLIN_DIR / "PlayIntegrityStandardClient.kt").read_text(encoding="utf-8")
        self.assertIn("CLIENT_TRANSIENT_ERROR", integrity)
        self.assertIn("Charsets.UTF_8", integrity)

        rasp = (KOTLIN_DIR / "RaspSecurityGuard.kt").read_text(encoding="utf-8")
        self.assertIn("signing.apkContentsSigners", rasp)
        self.assertIn("Debug.waitingForDebugger()", rasp)
        self.assertIn("SHA256_HEX_RE", rasp)

        http = (KOTLIN_DIR / "SecureHttpClientFactory.kt").read_text(encoding="utf-8")
        self.assertIn("retryOnConnectionFailure(false)", http)
        self.assertIn("Charsets.UTF_8", http)

        crypto = (KOTLIN_DIR / "StrongBoxCryptoStore.kt").read_text(encoding="utf-8")
        self.assertIn("GCM_IV_BYTES + GCM_TAG_BYTES", crypto)
        self.assertIn("Non-minimal DER integer leading zero", crypto)

        audit_q = (KOTLIN_DIR / "TamperEvidentAuditQueue.kt").read_text(encoding="utf-8")
        self.assertIn("writeTextAtomic", audit_q)
        self.assertIn("SENSITIVE_KEYS_RE", audit_q)

        ci = (TEMPLATES_DIR / "github-workflows" / "android_enterprise_release.yml").read_text(encoding="utf-8")
        self.assertIn("git ls-files -z", ci)
        self.assertIn("10#${INPUT_VERSION_CODE}", ci)
        self.assertIn("--pinentry-mode loopback", ci)
        self.assertIn("No release APK/AAB artifacts found", ci)

        gradle = (TEMPLATES_DIR / "android-build-config" / "app" / "build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn("escapeBuildConfigString", gradle)
        self.assertIn("Locale.ROOT", gradle)


if __name__ == "__main__":
    unittest.main(verbosity=2)
