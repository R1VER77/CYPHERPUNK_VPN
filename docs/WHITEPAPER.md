---
title: "CYPHERPUNK VPN"
subtitle: "Multi-hop transport, oblivious control, and unlinkable access"
author: "CYPHERPUNK VPN Project"
date: "December 2026 · Expanded edition"
abstract: |
  CYPHERPUNK VPN is a managed Linux VPN that uses signed route enrollment, nested hybrid post-quantum tunnels, and fail-closed routing. Its design separates interactive traffic, asynchronous requests, and authorization into different paths. The system composes hardware-bound sessions, authenticated traffic shaping, privacy-preserving directory requests, and blind credits. This paper explains the trust assumptions of those compositions and compares implemented capabilities with pilot and research evidence. In one 720-attempt website-fingerprinting experiment, two defended profiles reached 5.0% accuracy in the both-directions view of a 20-site task, against 5.0% nominal chance and 99.2% for the undefended control. Both profiles failed the page-load success criterion, and independent replication remains open. The paper records the implementation and the conditions under which its evidence applies.
---

# Overview {.unnumbered}

The VPN moves traffic across an entry relay and an exit, with an optional middle relay in a three-hop route. The Linux client enforces a traffic scope and uses signed enrollment to establish the identities and parameters it expects. The data plane uses a GotaTun WireGuard carrier with DAITA support on the first hop, nested QUIC tunnels, and paced encrypted links between servers. These mechanisms address different observations. Tunnel encryption limits who can read traffic. Routing limits which operator sees the client address and which sees egress. Padding changes the packet sizes and timings an observer can measure. [Managed architecture and operating modes][readme].

This paper uses the signed source snapshot `e86f4847261aa9b06bb14e6ed91a891702ded28b` for baseline implementation claims. Experimental results identify their own source commits when those differ. Managed connection, optional features, lab demonstrations, and deployment qualification have separate evidence requirements. [Source snapshot][snapshot].

## Three paths with different privacy goals {.unnumbered}

The project uses established primitives and protocols, including WireGuard, TLS, QUIC, Privacy Pass, and Katzenpost. Its architectural contribution is how it composes them and where it places trust boundaries. In the managed path, endpoint-authenticated encryption survives the relay that forwards it. The asynchronous path can trade seconds of latency for mixing. The control plane addresses the separate problem of linking a directory lookup or permission to an identity. Compromise or correlation at one boundary has to be assessed on its own terms. [Process and packet architecture][architecture], [mix lane][mixcli], and [mesh design][mesh].

| Path | Carries | Main separation | Availability |
|------------------|------------------------|--------------------------------------|----------------------|
| Interactive data | IP packets and ordinary app traffic | Entry sees the source address and the exit handles egress | Managed client |
| Asynchronous data | Small delay-tolerant requests | Timing and ordering change across a separate mixnet | Optional Katzenpost integration |
| Directory and access | Lookups, signed descriptors, credits, and grants | Client address, request contents, and authorization can be handled by different parties | Mesh mechanisms and separate shared-access pilot |

The same user can cross these boundaries in a short period. An observer with logs of enrollment, token issuance, and tunnel use may still correlate them. Security evaluation therefore covers the transitions between planes as well as the protocols inside them. [Threat model][threat] and [verification scope][verification].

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

## What crosses each hop

The protected IP packet enters the nested QUIC data plane at a configured inner MTU of 1100 bytes. On the access leg the WireGuard payload travels through the authenticated cloak, normally over UDP 443. The entry removes its own layer, then forwards the remaining encrypted cell across a paced inter-server link. A middle hop repeats that transition if present. The exit terminates the innermost tunnel and routes traffic onward. QUIC datagrams normally preserve the unreliable packet semantics through the tunnel. The TCP cloak fallback adds a reliable outer transport with different timing and head-of-line behavior. [Managed architecture][architecture], [cloak code][cloak], and [paced link implementation][link].

The cloak separates the public TLS appearance from authorization to forward VPN traffic. Before forwarding, both peers produce role-specific HMACs over a TLS exporter using the enrolled cloak key. Requiring the negotiated hybrid group alongside the proof ties authorization to that live channel. The inter-server link instead authenticates its key exchange with a link PSK and derives traffic keys from fresh exchange material. Directional keys, replay rejection, and periodic rekeying constrain how captured packets and later PSK compromise can affect a link. These are distinct from the inner mutual-TLS identities. [Cryptographic inventory][inventory] and [formal verification scope][verification].

## Traffic shaping and the cost of cover

The managed path uses several traffic-shaping boundaries. DAITA and Maybenot operate on the access carrier. Inter-server links emit encrypted cells on their own schedules. An optional wire clock schedules cloak departures against a grid. Each layer has separate observables and interacts with the operating system and access link. A nominal departure rate can coexist with burst clustering, queueing, loss or a detectable startup pattern. Signed rate classes constrain the configured traffic budget. Application goodput depends on how many scheduled cells carry payload, and unused slots consume cover bandwidth. [Access carrier and link design][readme], [wire-clock change][clock], and [benchmark protocol][wf].

The December implementation update corrected the opt-in TCP pacing path for the highest rate class. It groups cells into each timer tick so the mean scheduled rate follows the signed class, with a two-cell burst at that class. The clock now reports the fraction of cells used as decoys on both carriers. A separate rate benchmark compared four cold three-hop runs per release and recorded medians of 87.75 and 116.81 Mbit/s across the two versions bracketing the change from NewReno to BBR. Those measurements show that the inner transport can use different fractions of an unchanged schedule on the test fixture. They leave sustained field goodput and traffic classification under other conditions open. [Scheduler change][clock] and [rate-class measurement][rate].

## Key exchange and authentication

The baseline tunnel and cloak exchanges use `X25519MLKEM768`. This combines a classical and a lattice component. Managed identities are still issued with ML-DSA-65. The verifier accepts pinned ML-DSA-65 and ML-DSA-87 peers and refuses classical authentication. Accepting ML-DSA-87 allows a staged migration while ML-DSA-65 remains accepted. Enrollment signatures, device consent, cloak key proof, and between-server link authentication are distinct from the exchange. The per-layer inventory records remaining classical boundaries, including the CTAP PIN channel, WebPKI used for some exit DNS configurations, and traffic beyond the VPN. [Enforcing TLS code][tls] and [cryptographic inventory][inventory].

The default paced link v2 combines ephemeral X25519 and ML-KEM-1024. A dual-hash derivation uses HKDF-SHA-512 and HKDF-SHA3-512. The optional v3 link adds HQC-256, a code-based KEM, alongside the X25519 and lattice legs, and binds the exchange inputs into the transcript. The `hqc` feature is off by default at the cited snapshot. The dual-hash derivation and the presence of two post-quantum KEM families address different assumptions. Other network boundaries retain the families and authentication schemes in the inventory. [Paced link implementation][link] and [cryptographic inventory][inventory].

The symbolic Tamarin model checks link key secrecy for an honestly initiated exchange when the model exposes the link PSK and classical and lattice secrets while retaining the HQC assumption. Omission models exercise the modeled contribution of each leg under the corresponding compromise assumptions. The model abstracts the primitives and the combiner and has a narrower scope than implementation assurance, endpoint security, or traffic anonymity. [Link model and omission models][formal].

## Hardware and key isolation

A hardware-backed setup can require consent from an enrolled FIDO2 authenticator and can use a Nitrokey to protect stored material. That control constrains use of copied material under the documented setup. A live machine may still hold session keys and an unlocked machine can still be compromised. A separate vault lab verified session signing and rotation across a subprocess boundary. Its evidence covers those functional checks, with hypervisor isolation and physical hardware outside that lab's scope. [Hardware setup][readme] and [vault lab record][vault].

## Containment, retention, and quota

The Linux controller owns privileged routing, network namespaces, firewall state, and process lifecycle. It supplies secrets to unprivileged data-plane workers through sealed memory file descriptors. The client exposes protection scope and tunnel health separately from guard state. Boot-time and release validation cover different failure windows from ordinary user commands. The managed tests exercise forced underlay failure, an available direct route, DNS isolation, and recovery in disposable environments. [Process boundary][architecture], [managed validation][managed], and [offline installation][offline].

Managed server hardening keeps operational state in RAM, configures volatile logging, and checks conditions such as disabled swap before starting. The fee guard deliberately keeps a coarse host-wide monthly outbound counter across restarts. A kernel quota and egress filter enforce the local budget while the cap is in effect. These controls limit the VPN-managed server's retained data and outbound traffic. Hosting providers, upstream operators, external flow logs, and account-level billing retain separate visibility. [Retention policy][retention] and [fee guard][fees].

The signer modes express different custody assumptions. Basic mode supports an encrypted software vault and classical Ed25519 session consent. Advanced mode uses a FIDO2 token and a signed multi-hop profile. Cypherpunk mode checks a combined hardware and signer-isolation policy, and rejects invalid saved overrides. Availability of a hypervisor device is an eligibility signal. It does not establish that a signing guest ran, and the optional wire clock remains separately gated. In hardware-bound sessions, the authenticator signs a challenge binding fresh leaf public keys and their validity window. Peers that pin the credential check the assertion alongside the tunnel identity. This limits later use of copied long-term material, while a compromised client during a session can still see traffic. [Signer policies][modes], [session authorization design][hardware], and [vault lab record][vault].

## Installation and release trust

The CLI and Linux desktop expose enrollment, connection status, and diagnostics through managed control paths. Operator tooling can provision supported cloud routes or configure existing compatible servers. Separating the controller from the installer permits packages to be staged before activation. Recorded offline installation and replacement trials apply to the tested package and Linux images. Hardware support depends on the authenticator capabilities required by the selected operation. A separately signed code release binds the source revision, while GitHub build attestations on supported releases identify the build workflow and exact commit. Neither an artifact signature nor a passing installer trial measures tunnel behavior under live production conditions. [Linux and hardware support matrix][support], [offline installation][offline], and [release verification][readme].

# Mesh discovery and oblivious control

## Directory integrity and request privacy

The mesh publishes signed descriptors. Ingestion checks the signing key against the node identifier, and deployments can check attributes used for route policy against the signed directory. This gives operators an authenticated directory with stable descriptor identities. Clients can route some control-plane requests through an Oblivious HTTP relay. The relay sees the client connection and forwards ciphertext. The gateway opens the request and sees the relay's address. Both separation of operators and resistance to correlation across their records matter to request privacy. [Mesh design][mesh], [membership review][creditreview], and [OHTTP implementation][ohttp].

A malicious gateway could distinguish clients by giving them different keys. The client checks for agreement on the gateway key from at least two independent signed beacon descriptors before using the protected route beyond initial directory fetches. Requests use a 30-second bucket from the entry relay's clock to reduce leakage from client clock skew. ProVerif models request unlinkability at the gateway within stated witness, relay, and time assumptions. A single bucket with few clients, colluding parties, or a compromised endpoint can still disclose a relationship. [Mesh control-plane documentation][readme], [OHTTP proof record][proverif], and [model scope][models].

## Contribution credits and membership

The mesh uses signed membership and blind contribution credits for different purposes. A signed descriptor authenticates a node and carries a stable identifier. A blind issuance protocol can separate the token shown during earning from the token presented at redemption. Public-pool credits and private-group VOPRF credits have distinct verification rules. The cryptographic blindness property has a narrower scope than resistance to forged credits, repeated spending, or operational timing linkage. The public-pool model's spending invariant assumes one shared spent set. Issuer epochs and supply checks bound how the system handles suspected inflation without making classical token schemes post-quantum unforgeable. [Credit and membership review][creditreview] and [model scope][models].

Two-server private directory lookup and anonymous membership are separate mechanisms. The private lookup relies on splitting a query across servers that do not combine their views. The membership prototype is a hash-based STARK over a registered Merkle commitment. It scopes a nullifier to an epoch and purpose so the verifier can limit repeated actions without seeing the member key. The proof separately binds the request hash to prevent replay against a different action. The forward hash chain protects older nullifiers after later compromise under its erasure assumption. The recorded million-member fixture measured 458.2 seconds for the reported proving case and 34 ms for verification. Shipping mesh admission continues to use signed descriptors. [Directory lookup implementation][pir], [membership design][zk], and [prototype measurement][zkdata].

# Shared access and checkout

The shared-access pilot is designed to let a user obtain route access while separate operators supply relay and exit capacity. Signed grants limit scope and lifetime. The tested carrier path admits the entry peer and then reaches exit admission through the entry with a pinned TLS identity. Ephemeral peer material, distinct PSKs and exporters, expiry, rollback, and revocation of forwarding on upstream loss limit what survives an interrupted admission. Token or grant formats alone cannot hide a stable connection source, a unique time window, or relationships inferred from operator records. [Shared-access design][shared].

An isolated two-hop GotaTun and DAITA lab used a disposable credential on a physical Nitrokey to seal and reopen a batch. DNS and HTTPS succeeded with both peers in place. The lab observed the intended block on upstream loss, rollback, expired grants, direct DNS, IPv6, and disconnect, with zero received packets on the tested direct fallback. These checks describe the sampled paths on that fixture. They leave public pool availability and Internet-scale operator independence open. [Physical-token carrier evidence][carrier].

The checkout pilot separates issuance from redemption using blind tokens. The pilot's live Tor onion flow exercised checkout and redemption using a mock funded note, and the client batch excludes order and transaction identifiers. Separate testnet checks compared block data from two independently operated watchers over Tor. Those checks establish agreement at the recorded block height. The evidence marks a funded testnet purchase incomplete and public sales disabled. Timing, amount or denomination, low issuance volume, wallet funding history, and colluding observers can still create links even when a redemption token carries no payment identifier. [Checkout pilot evidence][checkout], [testnet watcher evidence][watchers], and [RFC 9578][rfc9578].

## Separating checkout, stamping, and route admission

The pilot imports fixed-size batches of four entry/exit token pairs and activates them in a later UTC epoch. It can seal the batch locally to a Nitrokey and consumes separate one-use permissions at each hop. The manifest witnesses and operator pin constrain who can issue acceptable directory keys. A checkout attester and an optional separate epoch stamper divide the credit authorization roles. Shuffling, batch boundaries, and delayed activation are intended to reduce direct correlation. Low issuance volume, unique timing, or collusion can still shrink the effective set. [Pilot client policy][sharedcli], [admission client][session], and [wallet implementation][wallet].

Admission combines ephemeral X25519, X448, and ML-KEM-1024 and verifies pinned Ed25519, ML-DSA-87, and SLH-DSA server confirmation before presenting a credit. The exchange includes one post-quantum KEM family. The confirmation uses separate lattice and hash-based signature families. These controls protect the admission exchange under their own assumptions. They do not extend the same composition to every TLS or GotaTun boundary. The pilot also requires a configured upstream connection for shared sessions, so the upstream remains a party that can observe the source. [Shared cryptographic inventory][inventory], [admission cryptography][sharedpq], and [pilot client policy][sharedcli].

# The asynchronous lane and research transports

## Katzenpost and the measured latency trade-off

The optional Katzenpost integration starts its client and local proxy inside the protected namespace. Its gateway therefore observes the managed VPN exit as the upstream address for that connection. The mix network adds random delays, reshuffles forwarding order, and uses cover packets, with seconds of delay and a small reply budget. The configuration checker requires X-Wing for Sphinx and link key exchange and hybrid directory signatures. The project's fetch service separately restricts onward TLS key exchange. These controls serve small requests that can wait, while ordinary browser traffic continues through the interactive path. [Mix client contract][mixcli] and [cryptographic inventory][inventory].

In a 10-client lab with 30 live sites, the modeled network-law observer identified senders at 88.2% through a low-latency proxy and 10.7% through the mix, with 10% nominal chance for sender attribution. The mix run matched 308 arrivals, measured a 4.38-second median among answered fetches, and recorded roughly 555 kbit/s of client upload. This experiment predicts sender rather than website identity. A sweep also found that a different cover assumption could expose more signal at short per-hop delay. Measuring who can distinguish cover clients is part of the threat model. [Mix lane evidence][mixlab] and [delay and cover sweep][mixsweep].

## Compact Sphinx and DC-net prototypes

The compact Sphinx implementation, called Option E in the repository, reduces header overhead by using ML-KEM-768 at entry and X25519 at inner hops. It includes per-hop transformation, replay controls, delay queues, and single-use reply blocks. Its simulation identified two ways unchanged byte regions could link cells across hops. Per-hop payload remasking and rerandomization of consumed header space address those byte-matching findings. The fixture checks reference vector agreement and selected observer behavior. Later-hop secrecy still relies on classical assumptions, and the implementation remains gated behind cutover criteria. [Implementation notes][optmix] and [cutover criteria][mixgate].

The DC-net reference explores a complementary sender-hiding property for small control cells. Participants mask their round contributions with pairwise one-time pads. Pair contributions cancel when combined, so an honest transmission can be recovered from the aggregate. Under the ideal model, sufficient independent unused pad entropy on honest edges can hide which eligible participant sent the message. Availability and accountability require handling collisions, missing participants, and jamming. The real pad tools do not establish joint conditional entropy, extractor seed and reuse bounds, or physical custody. Tests gate the narrow claim against accidental extension to pseudorandom streams. No shipping VPN command uses this DC-net core. [DC-net design][dcnet], [assumptions and review][padreview], [validation record][paddata], and [claim gate][entropy].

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

Asynchronous shared-access mixing has a different latency budget and a different observer model from web browsing. A US run and a later EU run passed their local timing gates. An Asia rerun passed coverage and live fetch, but missed the worst-window margin. The regional results therefore leave multi-day qualification and independent replication open. [US trial][mixus], [EU trial][mix], [Asia rerun][mixasia], and [independent evidence requirements][roadmap].

## How evidence composes

The verification program separates symbolic traces, code-level invariants, integration tests, and network trials. Tamarin models cover authentication, state and compromise properties. ProVerif checks selected protocol equivalences. Kani checks bounded code properties including replay-window and reply-credit arithmetic. Wire-level vectors test agreement between implementations, and isolated network tests exercise enforcement with actual processes. These methods identify different failure classes. A validated symbolic trace carries no empirical estimate of side-channel exposure, and a passing traffic run does not prove the cryptographic model. [Verification program][verification], [model boundaries][models], and [managed validation][managed].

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
| Hardware-bound leaf authorization | Signed session binding and tested rejection cases |
| Mesh directory and credits | Signed descriptors, OHTTP and credit models, with separate operator assumptions |
| Shared carrier | Isolated two-hop run with physical Nitrokey |
| Shared checkout | Live onion flow with mock funding and separate watcher checks |
| Website fingerprinting | Measured single-network trial with failed default qualification |
| Asynchronous mix timing | Sender-attribution lab and separate regional qualification trials |
| Compact Sphinx | Byte-matched reference and simulation with gated cutover |
| DC-net and pad tooling | Reference and conditional model, outside VPN command path |
| Anonymous membership | Measured STARK prototype, outside shipping admission |
| Vault signer | Isolated functional subprocess lab |

The references distinguish a source baseline from the revision that recorded an experiment. A machine-readable summary supports checking reported conditions and counts. Reproducing a deployment claim requires the corresponding topology, traffic scope, software revision, feature flags, and acceptance criteria. [Roadmap][roadmap] and [benchmark protocol][wf].

# References {.unnumbered}

1. [CYPHERPUNK VPN signed source snapshot][snapshot], [managed architecture][readme], [privacy model][privacy], [privacy notice][notice], and [mesh design][mesh].
2. [Cryptographic inventory][inventory], [lattice risk review][risk], [TLS][tls], [cloak][cloak], [signed profiles][profile], [paced link][link], and [symbolic model][formal].
3. [Shared-access evidence and design][shared], [physical-token carrier record][carrier], [checkout record][checkout], and [watcher record][watchers].
4. [RFC 9578, Privacy Pass Issuance Protocols][rfc9578].
5. [Website-fingerprinting protocol][wf], [29 November measured results][wfjson], and [held-connection record][rotation].
6. [Research review][review], [mix timing record][mix], [vault signer record][vault], and [deployment roadmap][roadmap].
7. [Process architecture][architecture], [hardware session design][hardware], [signer policies][modes], [retention][retention], [server quota][fees], and [managed validation][managed].
8. [Mesh membership and credit review][creditreview], [OHTTP implementation][ohttp], [OHTTP proof record][proverif], [private directory prototype][pir], and [STARK measurement][zkdata].
9. [Katzenpost integration][mixcli], [sender-attribution lab][mixlab], [cover sweep][mixsweep], [compact Sphinx implementation][optmix], and [cutover criteria][mixgate].
10. [DC-net design][dcnet], [pad assumptions][padreview], [pad validation][paddata], [formal scope][models], and [verification program][verification].

[snapshot]: https://github.com/R1VER77/CYPHERPUNK_VPN/tree/e86f4847261aa9b06bb14e6ed91a891702ded28b
[rfc9578]: https://www.rfc-editor.org/rfc/rfc9578.html
[readme]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/README.md
[privacy]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/cli/privacy.md
[notice]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/PRIVACY_NOTICE.md
[mesh]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/MESH_DESIGN.md
[shared]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/research/shared-access/README.md
[profile]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/tools/managed_profile.py
[inventory]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/PQ_INVENTORY.md
[cloak]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/src/cloak.rs
[tls]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/src/tls.rs
[link]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/src/link.rs
[formal]: https://github.com/R1VER77/CYPHERPUNK_VPN/tree/e86f4847261aa9b06bb14e6ed91a891702ded28b/formal/link
[risk]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/PQ_LATTICE_RISK_20261201.md
[wf]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/WF_REPLICATION.md
[review]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/RESEARCH_REVIEW_20261118.md
[roadmap]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/ROADMAP.md
[wfjson]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/611b226c3c6e67b8d6f2ef3d6d7349ea3d0a472e/docs/evidence/WF_REPLICATION_WIRECLOCK_20261129.json
[rotation]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/314b82ceefd309e2857d3b73df823e34c7a62cab/docs/evidence/ROTATION_HELD_CONNECTION_20261130.json
[carrier]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/deabd042442e404fbf47249cd608941bf4206ff6/docs/evidence/SHARED_ACCESS_CARRIER_20261126.json
[checkout]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/deabd042442e404fbf47249cd608941bf4206ff6/docs/evidence/SHARED_ACCESS_CHECKOUT_20261126.json
[watchers]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/27e4dddecca3b711a8b6fe586695a2493ba6ade9/docs/evidence/SHARED_ACCESS_TAZ_WATCHERS_20261129.json
[mix]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/545c42ed4a3eef7d9af023ddd7189d7b4673ecf2/docs/evidence/SHARED_ACCESS_GCP_EU_20261129.json
[vault]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/1722c4088534c8f0b47bd7db4c672fa4c0078f82/docs/evidence/VAULT_VM_LAB_20261129.json
[architecture]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/architecture.md
[threat]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/cli/threat-model.md
[mixcli]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/cli/mix.md
[verification]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/VERIFICATION_PLAN.md
[clock]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/src/cloak.rs
[rate]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/evidence/RATE_CLASSES_v0_10_1.json
[managed]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/MANAGED_VALIDATION.md
[offline]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/OFFLINE_INSTALLATION.md
[retention]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/cli/retention.md
[fees]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/FEE_GUARD.md
[modes]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/cli/security-level.md
[hardware]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/HARDWARE_BOUND_SESSIONS.md
[ohttp]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/tools/ohttp.py
[proverif]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/evidence/PROVERIF.json
[models]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/formal/README.md
[creditreview]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/MESH_CREDIT_REVIEW_20261122.md
[pir]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/tools/pir_directory.py
[zk]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/ZK_MEMBERSHIP_DESIGN.md
[zkdata]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/evidence/ZK_MEMBERSHIP.json
[sharedcli]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/cli/shared.md
[session]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/tools/shared_session.py
[wallet]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/tools/shared_wallet.py
[sharedpq]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/tools/shared_pq.py
[mixlab]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/evidence/MIX_LANE.json
[mixsweep]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/evidence/MIX_LANE_SWEEP.json
[optmix]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/crates/cpvpn-mix-lane/IMPLEMENTATION_NOTES.md
[mixgate]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/crates/cpvpn-mix-lane/CUTOVER_KATZENPOST.md
[dcnet]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/DCNET_CONTROL_DESIGN.md
[padreview]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/INFORMATION_THEORETIC_REVIEW_20261117.md
[paddata]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/evidence/PAD_EXPOSURE_VALIDATION_20261117.json
[entropy]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/tools/test_pad_entropy_gate.py
[support]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/SUPPORT_MATRIX.md
[mixus]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/evidence/SHARED_ACCESS_GCP_US_20261126.json
[mixasia]: https://github.com/R1VER77/CYPHERPUNK_VPN/blob/e86f4847261aa9b06bb14e6ed91a891702ded28b/docs/evidence/SHARED_ACCESS_GCP_ASIA_20261128_R2.json
