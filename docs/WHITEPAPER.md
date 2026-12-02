---
title: "CYPHERPUNK VPN"
subtitle: "Managed multi-hop tunnels, shared access, and the limits of traffic-analysis defenses"
author: "CYPHERPUNK VPN Project"
date: "December 2026"
abstract: |
  CYPHERPUNK VPN is a managed Linux VPN that uses signed route enrollment, nested hybrid post-quantum tunnels, and fail-closed routing. This paper describes which parties can observe a connection, what the cryptographic layers protect, and how a shared-access pilot separates authorization from payment and contribution. In one 720-attempt website-fingerprinting experiment, two defended profiles reached 5.0% accuracy in the both-directions view of a 20-site task, against 5.0% nominal chance and 99.2% for the undefended control. Both profiles failed the page-load success criterion, and independent replication remains open. The paper records the implementation and the conditions under which its evidence applies.
---

# Overview {.unnumbered}

The VPN moves traffic across an entry relay and an exit, with an optional middle relay in a three-hop route. The Linux client enforces a traffic scope and uses signed enrollment to establish the identities and parameters it expects. The data plane uses a GotaTun WireGuard carrier with DAITA support on the first hop, nested QUIC tunnels, and paced encrypted links between servers. These mechanisms address different observations. Tunnel encryption limits who can read traffic. Routing limits which operator sees the client address and which sees egress. Padding changes the packet sizes and timings an observer can measure. [Managed architecture and operating modes][readme].

This paper uses the signed source snapshot `780693688c7b6420893d6852b04f7437b9cf7122` for baseline implementation claims. Experimental results identify their own source commits when those differ. Managed connection, optional features, lab demonstrations, and deployment qualification have separate evidence requirements. [Source snapshot][snapshot].

# Threat model

## Observation by network position

An access network or ISP can associate the originating address with an upstream connection and can observe its duration, timing, volume, and interruptions. The first CYPHERPUNK relay ordinarily sees the client source address. An independent upstream can substitute its address at that relay while retaining visibility of the original client on its own side. The exit observes onward network connections, handles the configured exit DNS path, and can recognize a pinned client credential in a managed profile. Applications that use HTTPS retain the confidentiality protections and dependencies of HTTPS after VPN egress. [Privacy model][privacy] and [privacy notice][notice].

Separating relay and exit limits the information held by either in isolation. Operators, hosting providers, and autonomous systems can overlap even when server countries differ. An observer with both sides of a route can compare connection timing, volume, and disruptions, and cooperating operators can combine what each observes. Signed route labels identify configured locations and roles. Measuring network paths, operator independence, or what a hosting provider logs requires separate evidence. [Route and mesh design][mesh].

A website can associate its sessions using a sign-in, persistent cookies, or browser fingerprints. A compromised endpoint can observe data before tunnel encryption or after decryption. Provider onboarding and billing identify the cloud contributor to the provider, and recurring deployments or traffic may be recognizable. Shared access can move that relationship away from the VPN user. Providers and operators still hold their own records, and one person filling several roles can create additional links. [Privacy notice][notice] and [shared-access design][shared].

## Local scope and failure

Whole-device mode routes ordinary device traffic through the VPN subject to its documented routing and bootstrap rules. Applications mode scopes protection to processes launched through CYPHERPUNK. Ordinary browser sessions outside that scope continue to use the host network. A persistent kill switch enforces the selected scope through startup and failures. An explicitly stopped service can leave the guard armed. A process list shows that daemons started, while the exit DNS check measures whether that probe can traverse the protected path. Application reachability and browser performance need their own measurements. [Managed client and recovery documentation][readme].

# Managed VPN architecture

## Enrollment and data plane

The client and servers start from signed enrollment containing the route and cryptographic parameters. The client establishes the nested tunnel layers toward the route. The entry terminates its own layer and forwards the inner stream toward the exit. The inner tunnel keys stay with their endpoints. The exit terminates its layer and sends traffic onward. A middle relay adds another independently administered forwarding position when the operator deploys a three-hop route. [Managed architecture][readme] and [signed profile implementation][profile].

On the first hop, the GotaTun carrier uses WireGuard and a 256-bit preshared key. DAITA uses public Maybenot defense machines. The cloak can carry traffic in an HTTP/3-shaped flow and has a TLS-over-TCP fallback. The cloak's enrolled-key confirmation is layered over its hybrid exchange. The browser-facing certificate and the enrolled-key confirmation serve different authentication roles. [Cryptographic inventory][inventory] and [cloak implementation][cloak].

Inter-server links pace encrypted cells. Padding and cover traffic consume bandwidth when the application has little to send. A fixed-rate budget can also queue data during bursts. The link still has observable startup and failure behavior, and pacing at the sender does not imply perfectly timed arrivals at a remote observation point. The website-fingerprinting benchmark measures what a specific observer and classifier can recover under the tested configurations. [Paced link implementation][link] and [benchmark protocol][wf].

## Key exchange and authentication

The baseline tunnel and cloak exchanges use `X25519MLKEM768`. This combines a classical and a lattice component. The managed tunnel verifies ML-DSA-65 authentication. Enrollment signatures, device consent, cloak key proof, and between-server link authentication are distinct from the exchange. The per-layer inventory records remaining classical boundaries, including the CTAP PIN channel, WebPKI used for some exit DNS configurations, and traffic beyond the VPN. [Enforcing TLS code][tls] and [cryptographic inventory][inventory].

The default paced link v2 combines ephemeral X25519 and ML-KEM-1024. A dual-hash derivation uses HKDF-SHA-512 and HKDF-SHA3-512. The optional v3 link adds HQC-256, a code-based KEM, alongside the X25519 and lattice legs, and binds the exchange inputs into the transcript. The `hqc` feature is off by default at the cited snapshot. The dual-hash derivation and the presence of two post-quantum KEM families address different assumptions. Other network boundaries retain the families and authentication schemes in the inventory. [Paced link implementation][link] and [cryptographic inventory][inventory].

The symbolic Tamarin model checks link key secrecy for an honestly initiated exchange when the model exposes the link PSK and classical and lattice secrets while retaining the HQC assumption. Omission models exercise the modeled contribution of each leg under the corresponding compromise assumptions. The model abstracts the primitives and the combiner and has a narrower scope than implementation assurance, endpoint security, or traffic anonymity. [Link model and omission models][formal].

## Hardware and key isolation

A hardware-backed setup can require consent from an enrolled FIDO2 authenticator and can use a Nitrokey to protect stored material. That control constrains use of copied material under the documented setup. A live machine may still hold session keys and an unlocked machine can still be compromised. A separate vault lab verified session signing and rotation across a subprocess boundary. Its evidence covers those functional checks, with hypervisor isolation and physical hardware outside that lab's scope. [Hardware setup][readme] and [vault lab record][vault].

# Shared access and checkout

The shared-access pilot is designed to let a user obtain route access while separate operators supply relay and exit capacity. Signed grants limit scope and lifetime. The tested carrier path admits the entry peer and then reaches exit admission through the entry with a pinned TLS identity. Ephemeral peer material, distinct PSKs and exporters, expiry, rollback, and revocation of forwarding on upstream loss limit what survives an interrupted admission. Token or grant formats alone cannot hide a stable connection source, a unique time window, or relationships inferred from operator records. [Shared-access design][shared].

An isolated two-hop GotaTun and DAITA lab used a disposable credential on a physical Nitrokey to seal and reopen a batch. DNS and HTTPS succeeded with both peers in place. The lab observed the intended block on upstream loss, rollback, expired grants, direct DNS, IPv6, and disconnect, with zero received packets on the tested direct fallback. These checks describe the sampled paths on that fixture. They leave public pool availability and Internet-scale operator independence open. [Physical-token carrier evidence][carrier].

The checkout pilot separates issuance from redemption using blind tokens. The pilot's live Tor onion flow exercised checkout and redemption using a mock funded note, and the client batch excludes order and transaction identifiers. Separate testnet checks compared block data from two independently operated watchers over Tor. Those checks establish agreement at the recorded block height. The evidence marks a funded testnet purchase incomplete and public sales disabled. Timing, amount or denomination, low issuance volume, wallet funding history, and colluding observers can still create links even when a redemption token carries no payment identifier. [Checkout pilot evidence][checkout], [testnet watcher evidence][watchers], and [RFC 9578][rfc9578].

# Traffic-analysis evaluation

## Website fingerprinting

The 29 November 2026 experiment ran on one GCP host and one network in `europe-west4-a`. It collected 720 real browser attempts across three 240-attempt arms. The task was closed-world top-1 classification among 20 sites, with nominal chance of 5.0%. Upstream-only, downstream-only, and both-directions views distinguish signal by direction. The undefended arm is a positive control for the tested classifier. Reported intervals are round-bootstrap intervals, and permutation tests use Holm adjustment across nine primary views. [Benchmark method][wf] and [aggregate evidence][wfjson].

| Profile | Both directions (95% CI) | Upstream | Downstream | Loads | Median |
|--------------|------------------------:|-----------:|------------:|---------:|---------:|
| Undefended | 99.2% (98.3–100.0%) | 96.3% | 99.2% | 240/240 | 1.29 s |
| relay30 | 5.0% (3.3–6.7%) | 5.0% | 4.6% | 227/240 | 3.09 s |
| relay5 | 5.0% (2.5–7.5%) | 5.8% | 6.7% | 228/240 | 2.96 s |

The six defended views had Holm-adjusted `p = 1.000`. The three positive-control views had adjusted p-values of approximately 0.009. Each defended 95% upper bound fell within the experiment's ceiling of chance plus five percentage points. The prior day's upstream-only accuracy was 10.4% for relay30 and 12.9% for relay5. Several settings changed together, so the comparison measures their combined result. A near-chance score bounds what this classifier resolved with these traces and this sample. Open-world classification, adaptive methods, different paths, and dual-ended correlation remain outside that result. [Benchmark report][wf] and [aggregate evidence][wfjson].

## Reliability and default promotion

The acceptance rule required the lower paired confidence bound for page-load success relative to control to be at least −5 percentage points. The paired two-way cluster intervals were [−10.8, −1.2] for relay30 and [−10.4, −0.8] for relay5. Relay5 also recorded two unexpected protection windows. Acceptance failed for both profiles, the report recorded `promotes_default: false`, and external replication was unqualified. The medians in the table describe successful loads. Timeout rates and protection windows matter alongside the classifier results. [Aggregate evidence and acceptance checks][wfjson].

A separate two-hop lab held one TCP connection open for about 150 seconds in each of two configurations, with the exit pinned and sessions rotating every 30 seconds. The connections survived rotation, with measured stalls of roughly 1.0 to 1.9 seconds. This narrows one failure hypothesis for a single held flow through a fixed exit. It leaves browser timeouts, three-hop rebuilds, access-network changes, and an exit address change outside the trial. [Held-connection record][rotation].

## Synthetic traces and asynchronous mixing

The project's earlier fixed-grid synthetic website traces used a different 100-class task with 1% nominal chance. Synthetic results help isolate mechanisms under a chosen trace generator. The 20-site browser run measures a different task on a deployed fixture. Neither provides an estimate of anonymity across all user traffic. [Research review][review].

Asynchronous shared-access mixing has a different latency budget and a different observer model from web browsing. The recorded GCP EU timing-margin trial measured one such run and reported a pass for its local criterion. Repeat trials across days, networks, and independently reproduced conditions remain necessary for a general timing-linkability conclusion. [Mix timing trial][mix] and [independent evidence requirements][roadmap].

# Deployment and evidence boundaries

The most actionable measured trade-off is the combination of lower classification accuracy and lower page-load success in the defended browser configurations. Turning a local experiment into a deployment default requires meeting the predefined reliability and sampled-protection criteria, then reproducing the result on independent networks. Client diagnostics should continue to report scope, guard state, and the exit probe distinctly so a user can interpret a failed check without assuming what happened to their other traffic. [Benchmark report][wf], [managed client documentation][readme], and [roadmap][roadmap].

Shared access still requires evidence from a funded checkout and broader operator deployment. For link cryptography, enabling HQC on the optional inter-server profile leaves the tunnel and cloak exchange boundaries unchanged at the cited baseline. Multi-family coverage requires per-boundary verification alongside interoperability, downgrade rejection, and real deployment measurements. [Checkout evidence][checkout], [cryptographic inventory][inventory], and [risk review][risk].

```{=latex}
\clearpage
\appendix
```

# Claim and evidence map

| Subject | Evidence at publication |
|---|---|
| Managed Linux VPN | Signed source baseline and documented routing policy |
| Paced link v3 | Feature-gated implementation and symbolic model |
| Shared carrier | Isolated two-hop run with physical Nitrokey |
| Shared checkout | Live onion flow with mock funding and separate watcher checks |
| Website fingerprinting | Measured single-network trial with failed default qualification |
| Asynchronous mix timing | Single recorded timing-margin run |
| Vault signer | Isolated functional subprocess lab |

The references distinguish a source baseline from the revision that recorded an experiment. A machine-readable summary supports checking reported conditions and counts. Reproducing a deployment claim requires the corresponding topology, traffic scope, software revision, feature flags, and acceptance criteria. [Roadmap][roadmap] and [benchmark protocol][wf].

# References {.unnumbered}

1. [CYPHERPUNK VPN signed source snapshot][snapshot], [managed architecture][readme], [privacy model][privacy], [privacy notice][notice], and [mesh design][mesh].
2. [Cryptographic inventory][inventory], [lattice risk review][risk], [TLS][tls], [cloak][cloak], [signed profiles][profile], [paced link][link], and [symbolic model][formal].
3. [Shared-access evidence and design][shared], [physical-token carrier record][carrier], [checkout record][checkout], and [watcher record][watchers].
4. [RFC 9578, Privacy Pass Issuance Protocols][rfc9578].
5. [Website-fingerprinting protocol][wf], [29 November measured results][wfjson], and [held-connection record][rotation].
6. [Research review][review], [mix timing record][mix], [vault signer record][vault], and [deployment roadmap][roadmap].

[snapshot]: https://github.com/R1VER77/CYPHERPUNK_VPN/tree/780693688c7b6420893d6852b04f7437b9cf7122
[rfc9578]: https://www.rfc-editor.org/rfc/rfc9578.html
[readme]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/README.md
[privacy]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/docs/cli/privacy.md
[notice]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/docs/PRIVACY_NOTICE.md
[mesh]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/docs/MESH_DESIGN.md
[shared]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/research/shared-access/README.md
[profile]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/tools/managed_profile.py
[inventory]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/docs/PQ_INVENTORY.md
[cloak]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/src/cloak.rs
[tls]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/src/tls.rs
[link]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/src/link.rs
[formal]: https://github.com/R1VER77/CYPHERPUNK_VPN/tree/780693688c7b6420893d6852b04f7437b9cf7122/formal/link
[risk]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/docs/PQ_LATTICE_RISK_20261201.md
[wf]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/docs/WF_REPLICATION.md
[review]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/docs/RESEARCH_REVIEW_20261118.md
[roadmap]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/780693688c7b6420893d6852b04f7437b9cf7122/docs/ROADMAP.md
[wfjson]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/611b226c3c6e67b8d6f2ef3d6d7349ea3d0a472e/docs/evidence/WF_REPLICATION_WIRECLOCK_20261129.json
[rotation]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/314b82ceefd309e2857d3b73df823e34c7a62cab/docs/evidence/ROTATION_HELD_CONNECTION_20261130.json
[carrier]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/deabd042442e404fbf47249cd608941bf4206ff6/docs/evidence/SHARED_ACCESS_CARRIER_20261126.json
[checkout]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/deabd042442e404fbf47249cd608941bf4206ff6/docs/evidence/SHARED_ACCESS_CHECKOUT_20261126.json
[watchers]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/27e4dddecca3b711a8b6fe586695a2493ba6ade9/docs/evidence/SHARED_ACCESS_TAZ_WATCHERS_20261129.json
[mix]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/545c42ed4a3eef7d9af023ddd7189d7b4673ecf2/docs/evidence/SHARED_ACCESS_GCP_EU_20261129.json
[vault]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/1722c4088534c8f0b47bd7db4c672fa4c0078f82/docs/evidence/VAULT_VM_LAB_20261129.json
