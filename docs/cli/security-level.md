# cypherpunk security-level

Detect connected FIDO2/Nitrokey hardware keys, TPM2, and VM isolation (Qubes `qrexec` or KVM),
and display or select one of three seamless protection modes: **Basic mode**, **Advanced mode**,
or **Cypherpunk mode**.

## Usage

    cypherpunk security-level
    sudo cypherpunk security-level --select basic|advanced|cypherpunk
    sudo cypherpunk security-level --select cypherpunk --custom '{"hop_topology":"two_hop_pinned"}'

## Options

- `--select basic|advanced|cypherpunk`: persist the chosen protection mode in `preferences.json` (legacy aliases `standard`, `safer`, `safest` remain accepted). Fails closed if `advanced` or `cypherpunk` is selected without a detected supported hardware key (or without VM isolation for `cypherpunk`).
- `--custom JSON`: optional bounded customization for **Cypherpunk mode** only. Restricted strictly to utmost-protection variations: any value that would weaken below **Advanced mode** fails closed, relaxing every layer down to Advanced as a whole is refused, and any relaxation away from Cypherpunk maximum emits an explicit warning.

## Security Modes

1. **Basic mode (`basic`) — Hardwareless Vault-VM:** Zero hardware dongle required. Seals long-term identities and shared-access credits inside a passphrase-protected `scrypt` + `AES-256-GCM` isolated software vault (`vault-vm`), unsealed only inside short-lived undumpable `session_signer` or a Qubes/KVM signing VM.
2. **Advanced mode (`advanced`) — Hardware-Bound Sessions:** Requires a detected Nitrokey 3 or FIDO2 `hmac-secret` key for physical PIN + touch authorization, two-hop pinned PQ tunnel, multi-upstream PQ DoT, and cover-rate defense.
3. **Cypherpunk mode (`cypherpunk`) — Split Vault-VM + Hardware Token + Utmost Hardening:** Requires both a detected hardware key and VM isolation (`qrexec`, KVM, or `CPVPN_SIGNING_VM`). Defaults to all 5 utmost-protection layers (`hardware_vm`, `wire_clock_strict` with `±75 us` `SlotJitter`, `multi_hop_bridge`, `multi_dot_pq_strict_nts`, `ephemeral_browser_wipe`) and allows bounded custom overrides that stay strictly above Advanced mode as a whole with explicit warnings.

## Example

    cypherpunk security-level
    sudo cypherpunk security-level --select basic
    sudo cypherpunk security-level --select cypherpunk --custom '{"wire_clock_jitter_us":90}'
