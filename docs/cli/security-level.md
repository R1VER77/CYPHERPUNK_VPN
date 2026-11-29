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
- `--custom JSON`: optional bounded customization for **Cypherpunk mode** only. Restricted strictly to utmost-protection variations: any value that would weaken below **Advanced mode** fails closed, relaxing every layer down to Advanced as a whole is refused, and any relaxation away from Cypherpunk maximum emits an explicit warning. Must be a JSON object.
- `--accept-warnings`: acknowledge every warning a relaxed Cypherpunk configuration raises. Saving a relaxed configuration without it is refused, on this path as well as in the desktop app.

## Security Modes

1. **Basic mode (`basic`) — Hardwareless Vault-VM:** Zero hardware dongle required. Seals long-term identities and shared-access credits inside a passphrase-protected `scrypt` + `AES-256-GCM` isolated software vault (`vault-vm`), unsealed only inside short-lived undumpable `session_signer` or a Qubes/KVM signing VM.
2. **Advanced mode (`advanced`) — Hardware-Bound Sessions:** Requires a detected Nitrokey 3 or FIDO2 `hmac-secret` key for physical PIN + touch authorization. The enrolled chain must provide at least two hops; the constant-rate cover defense is signed into every chain.
3. **Cypherpunk mode (`cypherpunk`) — Split Vault-VM + Hardware Token + Utmost Hardening:** Requires both a detected hardware key and VM isolation (`qrexec`, KVM, or `CPVPN_SIGNING_VM` — note that KVM detection only checks that `/dev/kvm` exists, which is a capability, not a running guest). Defaults to all five utmost-protection layers and allows bounded custom overrides that stay strictly above Advanced mode as a whole with explicit warnings.

## What each layer does today

Selecting a mode is enforced at connect time: the signer binding is checked against
`protection.json`, the saved custom policy is re-validated (a corrupt or edited policy
refuses the connection rather than falling back to the defaults it was written to
override), and the layers below are applied or checked. `cypherpunk security-level
--select` prints this for each layer.

| Layer | Default | How it is enforced |
| --- | --- | --- |
| `signer_isolation` | `hardware_vm` | Applied: the mode must match this device's `protection.json` key protection, or the connection is refused. |
| `hop_topology` | `multi_hop_bridge` | Checked against the operator-signed profile. The hop count is signed at enrolment, so a 3-hop setting on a 2-hop chain is refused rather than silently reported as satisfied. |
| `dns_time` | `multi_dot_pq_pinned` | Applied: multiple pinned upstream PQ DoT resolvers (`X25519MLKEM768`). Authenticated time (RFC 8915 NTS) is **not implemented** and is therefore not offered here. |
| `app_containment` | `ephemeral_browser_wipe` | Applied: a protected app launch gets a disposable overwrite-on-exit browser profile. |
| `cover_defense` | `wire_clock_strict` | **Recorded only, not yet applied.** The kernel `SO_TXTIME` wire clock is enabled by `CPVPN_WIRE_CLOCK_PPS`, which no production path sets, and its availability gate has not passed (227/240 page loads on 2026-11-29, see [WF_REPLICATION.md](../WF_REPLICATION.md)). Owner decision of 2026-11-29: it stays opt-in until that gate passes. |
| `wire_clock_jitter_us` | `75` | Applied to the data plane's environment, and effective only while the wire clock runs. The implementation refuses an amplitude below `50 us` unless an explicit lab hatch is set, and clamps to a third of the clock's grid step (about `83 us` at the `fast` class). |

## Example

    cypherpunk security-level
    sudo cypherpunk security-level --select basic
    sudo cypherpunk security-level --select cypherpunk --custom '{"wire_clock_jitter_us":90}'
