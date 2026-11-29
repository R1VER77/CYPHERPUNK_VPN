"""Three-tier security mode detection, hardwareless `vault-vm`, and Cypherpunk custom policy.

Provides a seamless, user-friendly setup experience across three clear protection modes:
1. `basic` — Basic mode (Hardwareless Vault-VM; zero dongle required; scrypt + AES-256-GCM
   encrypted vault, short-lived undumpable `session_signer` or Qubes `qrexec` / KVM `AF_UNIX`
   signing boundary; protects long-term identities against VPN process/VM compromise without
   hardware PIN retry lockout).
2. `advanced` — Advanced mode (Hardware-Bound Sessions; auto-detects connected Nitrokey /
   FIDO2 hmac-secret key; physical PIN + touch required for every session and shared-credit
   withdrawal, two-hop pinned PQ tunnel, multi-upstream PQ DoT, and cover-rate defense).
3. `cypherpunk` — Cypherpunk mode (Split Vault-VM + Hardware Token + Utmost Hardening;
   requires hardware key + VM isolation and supports bounded custom variations restricted to
   utmost-protection choices. Any setting that would drop below Advanced mode fails closed,
   and relaxing any Cypherpunk maximum emits an explicit warning).

Legacy aliases (`standard` -> `basic`, `safer` -> `advanced`, `safest` -> `cypherpunk`) are
accepted for backward compatibility.
"""

from __future__ import annotations

import base64
import copy
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import keyguard


VAULT_VM_SCHEMA = 1
VAULT_VM_AAD = b"cypherpunk-vpn/vault-vm/v1"
VAULT_VM_SCRYPT_N = 1 << 17
VAULT_VM_SCRYPT_R = 8
VAULT_VM_SCRYPT_P = 1
MIN_PASSPHRASE_LEN = 12

TIER_ALIASES: dict[str, str] = {
    "basic": "basic",
    "advanced": "advanced",
    "cypherpunk": "cypherpunk",
    # Backward-compatible aliases from the initial Tor-Browser naming:
    "standard": "basic",
    "safer": "advanced",
    "safest": "cypherpunk",
}

CYPHERPUNK_JITTER_MIN_US = 50
# The implementation also clamps to a third of the wire clock's grid step (`JITTER_FLOOR_US`
# and `jitter_ns_with` in src/cloak.rs), which at the `fast` class is about 83 us, so a
# request above that is clamped down rather than refused here.
CYPHERPUNK_JITTER_MAX_US = 150
CYPHERPUNK_JITTER_DEFAULT_US = 75
CYPHERPUNK_JITTER_WARN_BELOW_US = 65

# Bounded custom knobs permitted exclusively in Cypherpunk mode.
# Every option enforces an Advanced-mode minimum floor; values below Advanced fail closed.
CYPHERPUNK_CUSTOM_SCHEMA: dict[str, dict] = {
    "signer_isolation": {
        "label": "Key & Signer Isolation",
        "default": "hardware_vm",
        "enforcement": "applied",
        "options": {
            "hardware_vm": {
                "label": "Hardware token inside isolated signing VM (qrexec / KVM)",
                "level": "cypherpunk",
                "warning": None,
            },
            "hardware_local": {
                "label": "Hardware token on local host signer (Advanced floor)",
                "level": "advanced",
                "warning": (
                    "Signer isolation relaxed to local host hardware signer: removes the VM boundary "
                    "between the VPN host and hardware token (matches Advanced mode)."
                ),
            },
        },
    },
    "cover_defense": {
        "label": "Traffic-Analysis & Timing Defense",
        "default": "wire_clock_strict",
        # Recorded, not applied: the wire clock is enabled only by CPVPN_WIRE_CLOCK_PPS,
        # which no production path sets, and its availability gate has not passed
        # (227/240 page loads on 2026-11-29, docs/WF_REPLICATION.md). Owner decision
        # 2026-11-29: do not promote it for this tier until that gate passes.
        "enforcement": "recorded_only",
        "options": {
            "wire_clock_strict": {
                "label": "Kernel SO_TXTIME Wire-Clock + CSPRNG SlotJitter (TCP downgrade refused)",
                "level": "cypherpunk",
                "warning": None,
            },
            "daita_constant_rate": {
                "label": "DAITA constant-rate cover padding (Advanced floor)",
                "level": "advanced",
                "warning": (
                    "Traffic-analysis defense relaxed from kernel SO_TXTIME Wire-Clock to DAITA "
                    "constant-rate padding (matches Advanced mode)."
                ),
            },
        },
    },
    "hop_topology": {
        "label": "Multi-Hop Path Topology",
        "default": "multi_hop_bridge",
        # The hop count comes from the operator-signed profile, so this is checked
        # against the enrolled chain rather than configured locally.
        "enforcement": "verified_against_profile",
        "options": {
            "multi_hop_bridge": {
                "label": "3-hop client -> bridge -> relay -> exit",
                "level": "cypherpunk",
                "warning": None,
            },
            "two_hop_pinned": {
                "label": "2-hop pinned relay -> exit (Advanced floor)",
                "level": "advanced",
                "warning": (
                    "Path topology relaxed from 3-hop bridge chain to 2-hop pinned relay -> exit "
                    "(matches Advanced mode)."
                ),
            },
        },
    },
    "dns_time": {
        "label": "DNS Privacy",
        "default": "multi_dot_pq_pinned",
        # Authenticated time (RFC 8915 NTS) is not implemented anywhere in this tree, so it
        # is not offered here. See docs/ROADMAP.md.
        "enforcement": "applied",
        "options": {
            "multi_dot_pq_pinned": {
                "label": "Multiple pinned upstream PQ DoT resolvers (X25519MLKEM768), fail closed",
                "level": "cypherpunk",
                "warning": None,
            },
            "multi_dot_pq": {
                "label": "Multiple upstream PQ DoT resolvers without failing closed (Advanced floor)",
                "level": "advanced",
                "warning": (
                    "DNS privacy relaxed: a failing pinned upstream may be skipped rather than "
                    "refused, while multi-upstream PQ DoT is retained (matches Advanced mode)."
                ),
            },
        },
    },
    "app_containment": {
        "label": "Application & Browser Containment",
        "default": "ephemeral_browser_wipe",
        "enforcement": "applied",
        "options": {
            "ephemeral_browser_wipe": {
                "label": "Isolated namespace + overwrite-on-exit ephemeral browser profile",
                "level": "cypherpunk",
                "warning": None,
            },
            "isolated_netns": {
                "label": "Isolated network namespace without ephemeral browser wipe (Advanced floor)",
                "level": "advanced",
                "warning": (
                    "Application containment relaxed: disables overwrite-on-exit ephemeral browser "
                    "profiles while preserving network namespace isolation (matches Advanced mode)."
                ),
            },
        },
    },
}


def default_cypherpunk_custom() -> dict:
    """Return the maximum-protection default custom configuration for Cypherpunk mode."""
    out = {k: spec["default"] for k, spec in CYPHERPUNK_CUSTOM_SCHEMA.items()}
    out["wire_clock_jitter_us"] = CYPHERPUNK_JITTER_DEFAULT_US
    return out


ENFORCEMENT_NOTES: dict[str, str] = {
    "applied": "applied by the connect path",
    "verified_against_profile": "checked against the operator-signed profile; refuses to connect if the chain does not provide it",
    "recorded_only": "recorded only, not yet applied (its acceptance gate has not passed)",
}


def _check_schema() -> None:
    """Refuse to load a policy table that could relax protection without warning.

    Raised at import rather than asserted, so the check survives `python -O`: a weaker
    option whose `warning` is empty would otherwise be accepted silently, and the
    owner's requirement is that every relaxation is announced.
    """
    for key, spec in CYPHERPUNK_CUSTOM_SCHEMA.items():
        if spec.get("enforcement") not in ENFORCEMENT_NOTES:
            raise VaultVmError(f"Cypherpunk setting {key!r} has no known enforcement")
        for value, opt in spec["options"].items():
            if opt["level"] != "cypherpunk" and not opt.get("warning"):
                raise VaultVmError(f"Cypherpunk setting {key}={value} relaxes protection with no warning")


def custom_schema_copy() -> dict:
    """A deep copy of the policy table, so a caller cannot mutate the live schema."""
    return copy.deepcopy(CYPHERPUNK_CUSTOM_SCHEMA)


def enforcement_of(key: str) -> str:
    """How setting `key` is enforced: see `ENFORCEMENT_NOTES`."""
    return CYPHERPUNK_CUSTOM_SCHEMA[key]["enforcement"]


class VaultVmError(ValueError):
    """Raised when a vault-vm operation, tier requirement, or Cypherpunk floor check fails closed."""


_check_schema()


def normalize_tier_id(tier_id: str) -> str:
    """Normalize a security mode identifier (accepting legacy standard/safer/safest aliases)."""
    key = str(tier_id).strip().lower()
    if key not in TIER_ALIASES:
        raise VaultVmError(f"unknown security mode {tier_id!r}; choose basic, advanced, or cypherpunk")
    return TIER_ALIASES[key]


def validate_cypherpunk_custom(custom: dict | None) -> dict:
    """Validate Cypherpunk custom settings against strict utmost-protection bounds.

    Enforces two invariants:
    1. Every individual setting must stay at or above the Advanced mode floor; any attempt to
       disable hardware-bound signing, PQ DNS, multi-hop, cover defense, or namespace isolation
       fails closed with `VaultVmError`.
    2. As a whole, Cypherpunk mode cannot weaken down to (or below) Advanced mode: at least one
       Cypherpunk-exclusive hardening layer above Advanced must remain active.
    3. Every allowed relaxation away from Cypherpunk maximum emits an explicit warning.
    """
    defaults = default_cypherpunk_custom()
    if custom is None:
        return {
            "settings": defaults,
            "utmost_layers_active": len(CYPHERPUNK_CUSTOM_SCHEMA),
            "utmost_layers_total": len(CYPHERPUNK_CUSTOM_SCHEMA),
            "weakened_from_max": False,
            "at_or_above_advanced_floor": True,
            "enforcement": {key: enforcement_of(key) for key in CYPHERPUNK_CUSTOM_SCHEMA},
            "warnings": [],
        }
    if not isinstance(custom, dict):
        raise VaultVmError("Cypherpunk custom settings must be a JSON object")

    allowed_keys = set(CYPHERPUNK_CUSTOM_SCHEMA.keys()) | {"wire_clock_jitter_us"}
    unknown = sorted(set(custom.keys()) - allowed_keys)
    if unknown:
        raise VaultVmError(f"unsupported Cypherpunk custom setting(s): {', '.join(unknown)}")

    resolved: dict = {}
    warnings: list[str] = []
    utmost_active = 0

    for key, spec in CYPHERPUNK_CUSTOM_SCHEMA.items():
        val = custom.get(key, spec["default"])
        if not isinstance(val, str) or val not in spec["options"]:
            allowed = ", ".join(spec["options"].keys())
            raise VaultVmError(
                f"Cypherpunk setting {key!r}={val!r} is disallowed (would weaken below Advanced mode or is invalid); "
                f"allowed utmost-protection values: {allowed}"
            )
        opt = spec["options"][val]
        resolved[key] = val
        if opt["level"] == "cypherpunk":
            utmost_active += 1
        elif opt["warning"]:
            warnings.append(opt["warning"])

    raw_jitter = custom.get("wire_clock_jitter_us", CYPHERPUNK_JITTER_DEFAULT_US)
    if isinstance(raw_jitter, bool) or not isinstance(raw_jitter, int):
        raise VaultVmError("wire_clock_jitter_us must be an integer in microseconds (50..150)")
    if raw_jitter < CYPHERPUNK_JITTER_MIN_US or raw_jitter > CYPHERPUNK_JITTER_MAX_US:
        raise VaultVmError(
            f"wire_clock_jitter_us={raw_jitter} is outside utmost-protection bounds "
            f"[{CYPHERPUNK_JITTER_MIN_US}, {CYPHERPUNK_JITTER_MAX_US}] us; refusing to weaken timing defense"
        )
    resolved["wire_clock_jitter_us"] = raw_jitter
    if resolved["cover_defense"] == "wire_clock_strict" and raw_jitter < CYPHERPUNK_JITTER_WARN_BELOW_US:
        warnings.append(
            f"Wire-clock SlotJitter tightened to +/-{raw_jitter} us (default +/-{CYPHERPUNK_JITTER_DEFAULT_US} us): "
            "reduces margin above Linux fq softirq CPU-contention timing noise."
        )

    if utmost_active < 1:
        raise VaultVmError(
            "Cypherpunk custom settings cannot relax every hardening layer down to Advanced mode as a whole; "
            "keep at least one Cypherpunk utmost-protection layer enabled or select Advanced mode instead."
        )

    # Computed, not asserted: a claim about the settings must be derived from them, or a
    # later schema edit could leave it saying "True" about something it no longer covers.
    at_floor = all(
        CYPHERPUNK_CUSTOM_SCHEMA[key]["options"][value]["level"] in ("advanced", "cypherpunk")
        for key, value in resolved.items()
        if key in CYPHERPUNK_CUSTOM_SCHEMA
    )
    if not at_floor:
        raise VaultVmError("Cypherpunk custom settings fell below the Advanced-mode floor")

    # Derived from the levels rather than from how many warnings happened to be emitted.
    weakened = utmost_active < len(CYPHERPUNK_CUSTOM_SCHEMA)
    if weakened:
        warnings.insert(
            0,
            f"Warning: Cypherpunk mode is running with custom relaxations ({utmost_active}/{len(CYPHERPUNK_CUSTOM_SCHEMA)} "
            "utmost layers active). Overall protection remains above Advanced mode, but is below Cypherpunk maximum.",
        )

    return {
        "settings": resolved,
        "utmost_layers_active": utmost_active,
        "utmost_layers_total": len(CYPHERPUNK_CUSTOM_SCHEMA),
        "weakened_from_max": weakened,
        "at_or_above_advanced_floor": at_floor,
        "enforcement": {key: enforcement_of(key) for key in CYPHERPUNK_CUSTOM_SCHEMA},
        "warnings": warnings,
    }


def required_hops(settings: dict) -> int:
    """How many hops the enrolled chain must provide for `settings`."""
    return 3 if settings.get("hop_topology") == "multi_hop_bridge" else 2


def verify_profile(settings: dict, profile: dict) -> None:
    """Refuse `settings` that the operator-signed profile cannot deliver.

    The hop count is signed by the operator at enrolment, so selecting a 3-hop topology
    cannot configure one into existence. Checking it here, at the point of use, is what
    keeps the saved mode from being a label: a device enrolled on a 2-hop chain is told
    to re-enroll or to relax the setting, rather than connecting while reporting
    Cypherpunk mode.
    """
    want = required_hops(settings)
    have = profile.get("hops")
    if not isinstance(have, int):
        raise VaultVmError("the enrolled profile does not state its hop count")
    if have < want:
        raise VaultVmError(
            f"this security mode needs a {want}-hop chain but the enrolled profile provides {have}; "
            "enroll a longer chain or set hop_topology=two_hop_pinned"
        )


def applied_settings(settings: dict) -> dict:
    """What the connect path should do for `settings`, and what it cannot do yet.

    Returns `env` (process environment for the daemons), `ephemeral_browser` (whether a
    protected app launch gets a disposable browser profile), `dns_fail_closed`, and
    `recorded_only`: the settings that are stored but not acted on, each with the reason,
    so a caller can tell the user instead of implying more than is delivered.
    """
    env: dict[str, str] = {}
    recorded: dict[str, str] = {}

    for key, value in settings.items():
        if key not in CYPHERPUNK_CUSTOM_SCHEMA:
            continue
        if enforcement_of(key) == "recorded_only":
            recorded[key] = value

    # Only meaningful while the wire clock runs, which today is the lab and bench tools.
    jitter = settings.get("wire_clock_jitter_us")
    if isinstance(jitter, int) and not isinstance(jitter, bool):
        env["CPVPN_WIRE_CLOCK_JITTER_US"] = str(jitter)

    return {
        "env": env,
        "ephemeral_browser": settings.get("app_containment") == "ephemeral_browser_wipe",
        "dns_fail_closed": settings.get("dns_time") == "multi_dot_pq_pinned",
        "signer_in_vm": settings.get("signer_isolation") == "hardware_vm",
        "required_hops": required_hops(settings),
        "recorded_only": recorded,
    }


@dataclass(frozen=True)
class SecurityEnvironment:
    """Detected local hardware and VM isolation capabilities (no device serials retained)."""

    hardware_keys: tuple[str, ...]
    tpm2_usable: bool
    qubes_available: bool
    kvm_available: bool
    signing_vm_configured: bool

    @property
    def has_hardware_key(self) -> bool:
        """Return True if at least one supported FIDO2/Nitrokey device is connected."""
        return len(self.hardware_keys) > 0

    @property
    def has_vm_isolation(self) -> bool:
        """Return True if Qubes qrexec, KVM, or an explicit signing VM transport is present."""
        return self.qubes_available or self.kvm_available or self.signing_vm_configured


def detect_hardware_keys() -> tuple[str, ...]:
    """Probe connected FIDO2/CTAP2 USB HID keys without recording serials or AAGUIDs."""
    try:
        from fido2.hid import CtapHidDevice

        found = []
        for dev in CtapHidDevice.list_devices():
            label = getattr(dev.descriptor, "product_name", None) or "FIDO2 hardware key"
            found.append(str(label).strip() or "FIDO2 hardware key")
        return tuple(found)
    except Exception:
        return ()


def detect_security_environment() -> SecurityEnvironment:
    """Inspect local hardware keys, TPM2, Qubes qrexec, and KVM availability."""
    hw = detect_hardware_keys()
    try:
        tpm2 = bool(keyguard.tpm2_usable())
    except Exception:
        tpm2 = False
    qubes = Path("/etc/qubes-release").exists() and Path("/usr/bin/qrexec-client-vm").exists()
    kvm = Path("/dev/kvm").exists()
    vm_env = bool(os.environ.get("CPVPN_SIGNING_VM", "").strip())
    return SecurityEnvironment(
        hardware_keys=hw,
        tpm2_usable=tpm2,
        qubes_available=qubes,
        kvm_available=kvm,
        signing_vm_configured=vm_env,
    )


def evaluate_tiers(env: SecurityEnvironment) -> dict:
    """Evaluate Basic, Advanced, and Cypherpunk modes against `env` and pick the strongest recommendation."""
    basic = {
        "id": "basic",
        "legacy_alias": "standard",
        "name": "Basic mode (Hardwareless Vault-VM)",
        "available": True,
        "requires_hardware": False,
        "customizable": False,
        "protection_mode": "vault-vm",
        "transport": "qrexec" if env.qubes_available else "local-isolated",
        "summary": "No hardware token required. Long-term keys stay sealed in an isolated vault and never enter VPN daemons.",
        "boundary": "Protects against VPN process/VM compromise; no hardware-enforced PIN retry lockout against offline disk seizure.",
        "missing": [],
    }
    adv_missing = [] if env.has_hardware_key else ["Connect a supported Nitrokey 3 or FIDO2 hmac-secret key"]
    advanced = {
        "id": "advanced",
        "legacy_alias": "safer",
        "name": "Advanced mode (Hardware-Bound Sessions)",
        "available": env.has_hardware_key,
        "requires_hardware": True,
        "customizable": False,
        "protection_mode": "nitrokey",
        "transport": "local-signer",
        "summary": "Physical Nitrokey/FIDO2 PIN + touch required for every session and shared credit withdrawal.",
        "boundary": "Defeats offline disk theft and silent background signing; local CTAP PIN channel uses P-256 per CTAP 2.3.",
        "missing": adv_missing,
    }
    cp_missing = list(adv_missing)
    if not env.has_vm_isolation:
        cp_missing.append("Requires Qubes OS qrexec, KVM (/dev/kvm), or CPVPN_SIGNING_VM isolation")
    cypherpunk = {
        "id": "cypherpunk",
        "legacy_alias": "safest",
        "name": "Cypherpunk mode (Split Vault-VM + Hardware Token + Utmost Hardening)",
        "available": env.has_hardware_key and env.has_vm_isolation,
        "requires_hardware": True,
        "customizable": True,
        "protection_mode": "nitrokey",
        "transport": "qrexec" if env.qubes_available else ("unix-vm" if env.has_vm_isolation else "unavailable"),
        "summary": (
            "Hardware key attached only to an isolated signing VM, multiple pinned PQ DoT resolvers, a 3-hop "
            "bridge chain required of the enrolled profile, and ephemeral browser profiles. Supports custom "
            "utmost-protection variations with an enforced Advanced-mode floor and warnings. The kernel "
            "wire-clock timing defense is recorded but not yet applied: its availability gate has not passed."
        ),
        "boundary": "Defeats VPN-VM root compromise, offline disk theft, and silent signing; hypervisor/dom0 remains in trust boundary.",
        "missing": cp_missing,
        "custom_defaults": default_cypherpunk_custom(),
        "custom_schema": custom_schema_copy(),
        "jitter_bounds_us": [CYPHERPUNK_JITTER_MIN_US, CYPHERPUNK_JITTER_MAX_US],
        # Shipped so a caller can preview the same warning this module would raise
        # instead of hardcoding the threshold.
        "jitter_warn_below_us": CYPHERPUNK_JITTER_WARN_BELOW_US,
    }
    recommended = "cypherpunk" if cypherpunk["available"] else ("advanced" if advanced["available"] else "basic")
    return {
        "recommended": recommended,
        "detected": {
            "hardware_keys_count": len(env.hardware_keys),
            "hardware_keys": list(env.hardware_keys),
            "tpm2_usable": env.tpm2_usable,
            "qubes_available": env.qubes_available,
            "kvm_available": env.kvm_available,
            "signing_vm_configured": env.signing_vm_configured,
        },
        "tiers": [basic, advanced, cypherpunk],
        # Shipped so callers can render how each layer is enforced from one source
        # instead of keeping their own copy of the wording.
        "enforcement_notes": dict(ENFORCEMENT_NOTES),
    }


def select_tier(
    tier_id: str,
    env: SecurityEnvironment | None = None,
    *,
    custom: dict | None = None,
) -> dict:
    """Validate that `tier_id` (`basic`, `advanced`, `cypherpunk` or legacy alias) is supported; fail closed otherwise."""
    canonical = normalize_tier_id(tier_id)
    report = evaluate_tiers(env or detect_security_environment())
    by_id = {t["id"]: t for t in report["tiers"]}
    chosen = dict(by_id[canonical])
    if not chosen["available"]:
        raise VaultVmError(f"security mode {canonical!r} unavailable: {'; '.join(chosen['missing'])}")
    if custom is not None and canonical != "cypherpunk":
        raise VaultVmError("custom utmost-protection settings are only supported in Cypherpunk mode")
    if canonical == "cypherpunk":
        evaluation = validate_cypherpunk_custom(custom)
        chosen["custom"] = evaluation["settings"]
        chosen["custom_evaluation"] = evaluation
        chosen["warnings"] = evaluation["warnings"]
    else:
        chosen["custom"] = None
        chosen["custom_evaluation"] = None
        chosen["warnings"] = []
    return chosen


def _derive_kek(passphrase: str, salt: bytes, *, n: int = VAULT_VM_SCRYPT_N) -> bytes:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_LEN:
        raise VaultVmError(f"vault passphrase must be at least {MIN_PASSPHRASE_LEN} characters")
    raw = bytearray(passphrase.encode("utf-8"))
    try:
        return Scrypt(salt=salt, length=32, n=n, r=VAULT_VM_SCRYPT_R, p=VAULT_VM_SCRYPT_P).derive(bytes(raw))
    finally:
        raw[:] = bytes(len(raw))


class VaultVmStore:
    """Hardwareless isolated software vault sealing master secret + Ed25519 session-consent key."""

    @staticmethod
    def enroll(vault_dir: Path, passphrase: str, *, scrypt_n: int = VAULT_VM_SCRYPT_N) -> dict:
        """Create a new passphrase-sealed software vault inside `vault_dir` (0700/0600)."""
        vault_dir = Path(vault_dir)
        vault_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(vault_dir, 0o700)
        vault_file = vault_dir / "vault-vm.json"
        if os.path.lexists(vault_file):
            raise VaultVmError("vault-vm already exists; refusing to overwrite")
        salt = os.urandom(32)
        nonce = os.urandom(12)
        master_secret = os.urandom(32)
        consent_priv = ed25519.Ed25519PrivateKey.generate()
        consent_priv_raw = consent_priv.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        consent_pub_raw = consent_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        plaintext = bytearray(
            json.dumps(
                {
                    "secret": base64.b64encode(master_secret).decode("ascii"),
                    "consent_private": base64.b64encode(consent_priv_raw).decode("ascii"),
                },
                separators=(",", ":"),
            ).encode("utf-8")
        )
        kek = bytearray(_derive_kek(passphrase, salt, n=scrypt_n))
        try:
            ct = AESGCM(bytes(kek)).encrypt(nonce, bytes(plaintext), VAULT_VM_AAD)
        finally:
            plaintext[:] = bytes(len(plaintext))
            kek[:] = bytes(len(kek))
        meta = {
            "schema": VAULT_VM_SCHEMA,
            "mode": "vault-vm",
            "kdf": "scrypt",
            "scrypt_n": scrypt_n,
            "salt": base64.b64encode(salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
            "consent_public": base64.b64encode(consent_pub_raw).decode("ascii"),
            "credential": base64.b64encode(hashlib.sha256(consent_pub_raw).digest()[:16]).decode("ascii"),
            "created": int(time.time()),
        }
        keyguard.atomic(vault_file, json.dumps(meta, indent=2, sort_keys=True).encode("utf-8"))
        return meta

    @staticmethod
    def authorize_session(vault_dir: Path, statement: bytes, passphrase: str) -> tuple[bytes, dict, dict]:
        """Unseal `vault-vm.json`, sign `statement` with the vault Ed25519 key, and return `(secret, meta, assertion)`."""
        vault_file = Path(vault_dir) / "vault-vm.json"
        doc = json.loads(keyguard.read_private(vault_file))
        if doc.get("schema") != VAULT_VM_SCHEMA or doc.get("mode") != "vault-vm":
            raise VaultVmError("invalid vault-vm format")
        salt = base64.b64decode(doc["salt"], validate=True)
        nonce = base64.b64decode(doc["nonce"], validate=True)
        ct = base64.b64decode(doc["ciphertext"], validate=True)
        scrypt_n = int(doc.get("scrypt_n", VAULT_VM_SCRYPT_N))
        kek = bytearray(_derive_kek(passphrase, salt, n=scrypt_n))
        plaintext = bytearray()
        try:
            plaintext.extend(AESGCM(bytes(kek)).decrypt(nonce, ct, VAULT_VM_AAD))
            inner = json.loads(plaintext.decode("utf-8"))
            secret = base64.b64decode(inner["secret"], validate=True)
            consent_priv = ed25519.Ed25519PrivateKey.from_private_bytes(
                base64.b64decode(inner["consent_private"], validate=True)
            )
            sig = consent_priv.sign(b"cpvpn/vault-vm-consent/v1\0" + hashlib.sha3_512(statement).digest())
        except VaultVmError:
            raise
        except Exception:
            raise VaultVmError("incorrect vault passphrase or corrupted vault-vm") from None
        finally:
            kek[:] = bytes(len(kek))
            plaintext[:] = bytes(len(plaintext))
        assertion = {
            "mode": "vault-vm",
            "consent_public": doc["consent_public"],
            "signature": base64.b64encode(sig).decode("ascii"),
        }
        return secret, doc, assertion

    @staticmethod
    def verify_assertion(consent_public_b64: str, statement: bytes, assertion: dict) -> None:
        """Verify an offline `vault-vm` Ed25519 session-consent assertion."""
        if not isinstance(assertion, dict) or assertion.get("mode") != "vault-vm":
            raise VaultVmError("invalid vault-vm assertion")
        if assertion.get("consent_public") != consent_public_b64:
            raise VaultVmError("vault-vm consent key mismatch")
        pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(consent_public_b64, validate=True))
        sig = base64.b64decode(assertion["signature"], validate=True)
        try:
            pub.verify(sig, b"cpvpn/vault-vm-consent/v1\0" + hashlib.sha3_512(statement).digest())
        except Exception:
            raise VaultVmError("invalid vault-vm consent signature") from None
