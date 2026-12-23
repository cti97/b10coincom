# b10coin

<p align="center">
  <img src="docs/assets/logo.png" alt="b10coin" width="300">
</p>

b10coin is a from-scratch, proof-of-stake-style cryptocurrency built for small
computers: the stated target is a validator node on Raspberry Pi class
hardware. There is **no proof-of-work consensus** and **there is no premine**.

Above all: **this is a testnet project. Coins on it are valueless test
currency. There is no sale, no token offering, and there is no mainnet.** The
goal is a chain that is deeply understood, not a market launch — the design
specification is the contract for what b10coin is and what it deliberately is
not (`docs/2026-10-02-b10coin-design.md`: no smart contracts, no privacy
features, no scaling layers, no governance, no token sale, no mainnet launch).

## Why no proof of work?

The design document's own argument (`docs/2026-10-02-b10coin-design.md` §2):
"no PoW because it must run on a Pi" conflates two different jobs. Validating
transactions and storing the chain costs disk and bandwidth, and a Pi does that
fine — a Pi runs a Bitcoin full node today. Producing blocks under
proof-of-work requires ASIC farms, so on a PoW chain a Pi owner could run the
node but could never *earn* the coin. The real objection to PoW is therefore
distributional, and the project puts its difficulty in **issuance and
distribution** rather than in consensus: a capped emission schedule and a
keyless claim faucet, with consensus treated as a solved problem instead of an
invention (Tendermint-style BFT; implemented in M3 — see
[Consensus](#consensus)). The accepted trade-off is the
design's, stated honestly in §3: *permissionless + fairly distributed + no-PoW
— pick two*. b10coin begins federated — a genesis committee of held public
keys (`--genesis`/`--key`), or the public fixture set for development only —
with staking-based admission from M5 (see [Staking](#staking)). Where PoW does
survive, in the M2 faucet, it is only a rate limiter on coin claims — tuned so a
Pi completes a claim in seconds — never a consensus mechanism.

## Quick start

Requires a supported Go — the `go` directive in `go.mod` sets the language
floor (currently **1.26.0**), and the `toolchain` line names a toolchain
(currently **1.27.3**) which is the **minimum toolchain version the go
command switches to**, not an exact pin: an install older than it downloads
and uses that toolchain automatically (GOTOOLCHAIN=auto, the default); an
installed newer toolchain is kept. Two direct external
dependencies: `lukechampine.com/blake3` (v1.4.1) and `golang.org/x/crypto`
(v0.58.0, for Argon2id). From the repository root:

```sh
make build                                # go build -o bin/b10coin ./cmd/b10coin
make test                                 # go test -count=1 ./...
go run ./cmd/b10coin devnet --blocks 100  # the single-node acceptance check
go run ./cmd/b10coin devnet --validators 4 --blocks 100  # the consensus acceptance check
go run ./cmd/b10coin devnet --validators 6 --epoch-blocks 40 --blocks 105 \
    --rotate-demo --plot-nakamoto         # the M5 rotation + Nakamoto acceptance check
./scripts/acceptance-walkthrough.sh       # the M6 walkthrough, extracted from docs/ and run (CI runs it too)
```

`devnet --blocks 100` builds a fresh local chain in a temporary directory,
signs and appends 100 blocks, includes one real transfer transaction, persists
everything to append-only segment files, and reports a reproducible state root
(verified as stable across repeated runs). Since M2 the default run also
exercises the faucet: it solves the Argon2id puzzle for an ephemeral claimant
key and pays one claim from protocol emission, then immediately attempts a
second claim from the same key in the same epoch, which is refused — the
anti-farming rule, proven. Those two extra blocks put the chain at height 102.
It prints:

```text
chain        b10coin-devnet-1
height       102
state root   98e5cf468ecf0b6ca9c148a4ef7e5056c14254dead11efaa1f2890631cdd11cc
txs included 2
claims paid  1 of 1 attempts, 100000000 sparks each
double claims refused 1 (one claim per key per epoch)
claimant bal 100000000 sparks
faucet bal   5050000000 sparks (emitted 5150000000 sparks in total)
OK
```

and exits 0. The state root is the M5 figure. It moved once inside M5, from
`3c1dae9ce528daa3377f3b040d7e0596f8488c9f8c1ebc87c62baa03cea8e93d` when the
bond leaf began committing the bond's **unfunded** amount (audit ST-3: the
devnet genesis seats one validator at `power: 1` with no balance behind it, so
that bond's leaf changed even though no transaction did). It had already changed
from the M4 figure
`12a643be48c13ffb35d1339e07f2e174346ec110c6c347e206d043a049b3cf54` when
`Bond`/`Unbond`/`Withdraw` became real transaction types and bonds became
committed state — the second deliberate hard fork on this branch (the first was
the chain identifier). It is reproducible: the command is deterministic, and a
re-run prints the same root.

The multi-validator acceptance command runs the same idea as a consensus
committee: four validators, each with its own chain, driven to height 100 over
a deterministic simulated network, and a report of each validator's final
height plus whether the validators hold one history. A single node producing
blocks proves nothing about consensus, so the run fails (no `OK`, exit 1)
unless the validators agree:

```text
$ go run ./cmd/b10coin devnet --validators 4 --blocks 100
chain        b10coin-simnet-4
validators   4
heights      v0=100 v1=100 v2=100 v3=100
agreed       yes
OK
```

The M5 acceptance run is a real rotation: one seat unbonds through an ordinary
`Unbond` transaction mid-epoch, leaves at the boundary at height 40 (6 seats
become 5), and the Nakamoto coefficient is computed from committed state at
each boundary. Seats and coefficient can both be read off the series; the run
exits 0 only when every validator holds the same history:

```text
$ go run ./cmd/b10coin devnet --validators 6 --epoch-blocks 40 --blocks 105 --rotate-demo --plot-nakamoto
chain        b10coin-simnet-6
validators   6
heights      v0=105 v1=105 v2=105 v3=105 v4=105 v5=105
agreed       yes

nakamoto coefficient across the run (smallest k whose k seats exceed 1/3 of committee power)
  height  epoch  seats  k   top share
       0      0      6  3   1 of 6 (16%)
      40      1      5  2   1 of 5 (20%)
      80      2      5  2   1 of 5 (20%)
     105      2      5  2   1 of 5 (20%)
OK
```

**Read that coefficient as committee composition, not as stake distribution.**
The powers it is computed from are the SEATED committee's powers, i.e. after the
one-quarter cap, and the cap is a fixed point over the seated total: whenever
one seat dominates it is dragged DOWN rather than left at its stake — to the
others' power on a four-seat committee, and to a quarter of the seated total on
a larger one, with the floor seats sharing the other three quarters. Four seats
at 10,000 / 1,000 / 1,000 / 1,000 b10 therefore all come out at a quarter of the
committee each, so the three `MIN_STAKE` seats hold **3/4 between them and can
commit alone**, while the plot prints `k=2` as if the committee were evenly
distributed — although one party holds ~77% of the stake behind it.
A seat therefore costs `MIN_STAKE` flat, stake above the cap buys no additional
share, and the plotted coefficient OVERSTATES how distributed the stake is: it
answers "how many keys must collude", never "how many b10 must collude". The
uncapped stake is visible in `/account`'s `bonded` figures and in the
derivation, not in this series. If a minimum power-per-seat ratio (or capping
against the uncapped total stake) is wanted, it is a protocol change; the plan
carries it as a proposal and nothing in this milestone implements it.

## Platforms and releases

b10coin builds for **six targets, and its test suite compiles for all of
them**: darwin/amd64, darwin/arm64, linux/amd64, linux/arm64, windows/amd64
and windows/arm64. The Raspberry Pi is M4's *acceptance* target (three Pis
across separate networks finalize blocks — the deployment recipe below), not
the only platform the software runs on: a contributor on a laptop builds and
runs the same binaries, on macOS or Windows just as on Linux.

```sh
make release
```

builds **both binaries for every target** into `dist/` — no flags to get
right, no per-platform incantations:

```text
dist/b10coin-0.1.0-darwin-amd64            dist/b10coin-relay-0.1.0-darwin-amd64
dist/b10coin-0.1.0-darwin-arm64            dist/b10coin-relay-0.1.0-darwin-arm64
dist/b10coin-0.1.0-linux-amd64             dist/b10coin-relay-0.1.0-linux-amd64
dist/b10coin-0.1.0-linux-arm64             dist/b10coin-relay-0.1.0-linux-arm64
dist/b10coin-0.1.0-windows-amd64.exe       dist/b10coin-relay-0.1.0-windows-amd64.exe
dist/b10coin-0.1.0-windows-arm64.exe       dist/b10coin-relay-0.1.0-windows-arm64.exe
dist/SHA256SUMS
dist/BUILD-INFO
```

Guarantees a release keeps (all enforced by `scripts/build-release.sh`, the
one build story the Makefile, CI and the deployment wrapper share): the
version comes from `internal/version` — the binary prints it, so file names
cannot disagree with what a binary says; `dist/` starts empty every run and
is swapped in only after everything succeeds — the builds, the architecture
assertions AND the checksums — so a failure at any of those steps leaves no
`dist/` at all to be mistaken for a release; the artifact count must equal
the target count, so a build that silently produced only the host platform
fails instead of shipping a hole; every artifact is `file(1)`-checked to
report its own architecture — its format and architecture tokens (`Mach-O`,
`ELF` or `PE32+`, plus `x86_64`, `arm64`, `x86-64` or `aarch64`) must appear
wherever they sit in `file`'s output, so the check holds for Apple's `file`
word order ("Mach-O 64-bit executable arm64") and upstream libmagic's ("Mach-O
64-bit arm64 executable", which the Linux CI runners emit) alike, and `Mach-O`
/ `PE32+` names never appear except where they belong. **Every artifact carries
a build identity** (audit S-10): it is built with `-trimpath -buildvcs=auto`,
so the toolchain stamps the commit and the modification state into the binary,
and that stamp is what `b10coin version` and the node startup banner print —
`0.1.0 rev ded04c891698 (clean)`. A release therefore requires a git checkout
and the script refuses an artifact that cannot name its commit; there is no
second constant to bump. `dist/BUILD-INFO` records the toolchain the go command
actually ran, the exact flags, and the `vcs.revision`/`vcs.modified` **read
back out of the artifacts** with `go version -m`, so the record describes the
bytes rather than the tree.

**What is actually evidenced about reproducibility** is narrower than
"deterministic": the 2026-10-30 Docker re-run reports that a warm build and a
cold-`GOCACHE` build in separate containers (sharing the module cache)
produced byte-identical `SHA256SUMS` for all 12 artifacts. The first 2026-10-30
report says a cold-cache cross-check matched only 2 of 12, so the two runs
disagree. CI builds ONCE and compares nothing. Reproducibility is therefore
supported by one reported run, not continuously verified. **Dropping
`-buildvcs=false` narrowed that claim in two concrete ways**, and they should
be read as the price of the identity above: a git checkout and a source tarball
of the same commit no longer produce identical bytes (only the checkout can be
stamped), and a dirty tree's artifacts differ from the clean ones at the same
commit (which is the signal working, not a regression). Two builds of the SAME
VCS state on the same toolchain remain byte-identical, `-trimpath` is unchanged
and no checkout path is recorded.

This repository has never executed a signed release: every `SHA256SUMS` it has
produced is **UNSIGNED**. CI can sign now (see the signing boundary below), but
a signature only becomes real when the maintainer sets the secret and publishes
the public key, and no run has done that yet.
On the target machine, verify what you copied:

```sh
( cd dist && sha256sum -c SHA256SUMS )    # or: shasum -a 256 -c SHA256SUMS
# with a signed release, also verify the signature against the published key:
# minisign -Vm SHA256SUMS -p b10coin.pub
```

**Signing boundary.** `SHA256SUMS` is signed only when the operator supplies a
[`minisign`](https://jedisct1.github.io/minisign/) secret key — an external
tool, never a Go dependency and never committed here. Generate a key out of
band (`minisign -G -p b10coin.pub -s b10coin.key`), publish `b10coin.pub`,
then run `B10COIN_RELEASE_SIGN_KEY=/abs/path/to/b10coin.key make release`; the
script writes `dist/SHA256SUMS.minisig` and says so. With no key it still
produces a complete, verified release and states loudly that the checksums are
**UNSIGNED**. The user supplies the key and the published public key; the
repository supplies neither, and a committed signing key would be worthless as
a signature anyway.

CI (`.github/workflows/ci.yml`) runs a matrix over all six targets on every
push: each one is cross-compiled with `go build ./...` **and** `go vet
./...` — vet, not the build, is what caught this milestone's one
cross-platform defect (a Unix-only syscall in the relay's test code, which
made `GOOS=windows go vet` fail while every build stayed green) — plus a
release job that builds and asserts all twelve artifacts on every push, so no
platform can rot silently. **That job publishes only on a tag** (audit S-11):
the upload step is gated on `refs/tags/`, and the uploaded name carries the tag
and the signing state (`b10coin-release-<tag>-signed` or `-UNSIGNED`), so an
unsigned `dist/` from a branch or a Dependabot bump is never published as if it
were a release, and a downloaded artifact says which it is. The signing path is
wired to the `B10COIN_RELEASE_SIGN_KEY` repository secret (written to a 0600
file outside the workspace, removed by a trap on every path, never logged) with
minisign pinned by version and digest; when the secret is set and no
`.minisig` appears, the job fails.

## The CLI

`cmd/b10coin` implements twelve subcommands: `devnet`, `keygen`, `node`,
`claim`, `balance`, `history`, `send`, `stake`, `unstake`, `withdraw`,
`version` and `help`. With no
subcommand, or with an unknown one, it prints the usage text and exits with
code 2.

### `b10coin devnet`

Builds and verifies a self-contained local chain — the milestone acceptance
check (M0–M2), shared by the CLI and the test suite. Since M3 it is also the
consensus acceptance check: `--validators N` swaps the single-node fixture for
a committee of `N` consensus validators driven through the simulated network,
reported per validator, and failing unless the validators hold one history.
`--claims` runs the **single-node** faucet scenario; the consensus run does not
drive that scenario, so an explicit `--claims` alongside `--validators` is
refused rather than silently dropped. (The committee itself does accept
transactions — M5's rotation fixture submits an ordinary `Unbond` through a
committee's mempool — but not through the `--claims` flag.) The `--validators`
committee is the
**fixture committee** (below): every seat's key is derivable from public
seeds, which is exactly what makes these runs deterministic and reproducible
— and what makes it development-only.

| Flag | Default | Meaning |
|---|---|---|
| `--blocks N` | `100` | number of blocks to produce (must be > 0) |
| `--claims N` | `1` | faucet-claim attempts after the block loop (single-node run only); each paid claim is followed by the same key's same-epoch double claim, which must be refused (a run that sees the double claim applied fails) |
| `--validators N` | *unset (single node)* | committee size; omitting the flag keeps the M0–M2 single-node run as it shipped, and any explicit value — `1` included — runs the consensus committee of that size |
| `--epoch-blocks N` | `0` (the compiled-in length) | epoch length in blocks for **both** the committee epoch (0-based) and the faucet claim epoch (1-based), overridden in the genesis before hashing; `--dir` built at another length is refused by the store rather than silently reused. Use `40` with `--validators 6 --blocks 105` to cross two rotation boundaries in a short run |
| `--rotate-demo` | `off` | rotation fixture (needs `--validators` ≥ 5, `--epoch-blocks` ≥ 4, `--blocks` > `--epoch-blocks`, not with `--claims`): one seat unbonds mid-epoch through an ordinary `Unbond` transaction and leaves at the boundary, so 6 seats become 5 and every validator must still hold one history |
| `--plot-nakamoto` | `off` | print the Nakamoto coefficient per epoch boundary plus the head, computed from **committed state** (needs `--validators`; the threshold is 1/3, the BFT figure, not 1/2) |
| `--dir PATH` | *fresh temporary directory* | data directory; a temporary one is deleted afterwards, an explicit path is kept (multi-validator runs lay out one chain per validator under `PATH/v0`, `PATH/v1`, …) |

### `b10coin keygen`

Generates one real validator key and writes it to a key file with owner-only
permissions (`0600`). The command refuses to overwrite an existing key file —
a careless rerun derives a *different* key, which would orphan the seat the
committee file lists — and prints the **public** key (the value you paste into
the committee file every validator shares) and the key's seat address.

```text
$ go run ./cmd/b10coin keygen --out /var/lib/b10coin/b10coin.key
key file     /var/lib/b10coin/b10coin.key (owner-only 0600; regenerate elsewhere, never over this one)
public key   a4198cc4f3ee076a810f62c3fa58502c3d13a1d5b54ca99a257ba9686c27853c
seat address b10tleywhxwbe7uw54ty57hit34rf2pbjstmhk4j7i
```

| Flag | Default | Meaning |
|---|---|---|
| `--out PATH` | `./b10coin.key` | key file to create; written with owner-only permissions and **never overwritten** (a second run on an existing path fails with `refusing to overwrite`) |
| `--scheme NAME` | `ed25519` | `ed25519` (validator and everyday key, the original format) or `shrincs` (a post-quantum account key; see [Post-quantum accounts](#post-quantum-accounts-shrincs)) |

The file is versioned JSON (`private_key`, `public_key`, creation time as
hex key material in owner-readable form). Loading re-derives the public key
and refuses a file whose two halves disagree, and refuses a file readable by
group or others (`chmod 600` fixes it) — a key that leaks its permissions
leaks its votes.

`--scheme shrincs` writes the same owner-only, no-overwrite JSON file with a
`"scheme": "shrincs"` field and an 82-byte SHRINCS secret key. It prints
`public key` and `account` instead of `seat address` and says plainly that the
key cannot be a validator seat. Old key files with no `scheme` field are
Ed25519 keys.

### `b10coin node`

Runs a chain serving HTTP RPC. Without any networking flag it is the M1
single-node producer: the devnet fixture chain, unilateral blocks, the
fixture devnet key — safe only because devnet coins are valueless.

With networking flags (`--genesis`/`--key`, `--peers`, `--relay`, `--listen`,
or the development-only `--validators`/`--index`), a node joins the
M4 consensus committee over real TCP. **How the committee is named decides
whose keys sign, and that is the security boundary:**

- **`--genesis PATH --key PATH` — the committee of held keys.** `--genesis`
  names a small JSON committee file every validator shares, listing the
  members' **public keys** and powers and the operators' chosen chain ID;
  `--key` names this machine's key file (`b10coin keygen`). A node's seat is
  the position of its public key in that list, and **a node whose key is not
  in the committee refuses to start** with a message naming the problem —
  it never silently signs as a seat it does not hold. Nothing about this
  committee is derivable from the repository, and the chain ID comes from
  the operators: no committee-size is published through it. The committee
  file deliberately carries ONLY the committee section: the rest of the
  genesis is the compiled-in fixture (trivial puzzle, 1 b10 claims), so a
  shared chain remains valueless test currency and its economy cannot be
  rewritten by whoever writes the file. This is the mode the
  [deployment recipe](scripts/deploy/README.md) uses.
- **`--validators N --index I` — the fixture committee, development only.**
  This is the pre-A-1 path kept for local development: every seat's private
  key is derived from the public seed `b10coin-simnet-validator` plus the
  seat number, so **anyone with this repository can sign proposals, prevotes
  and precommits for ANY seat of `b10coin-simnet-N`** — and the chain ID,
  which `/status` reports, publishes the committee size. A node running this
  mode prints a loud warning on stderr; `usage()` says the same; the deploy
  recipe forbids it on any reachable network. It exists so the M3/M4
  acceptance commands keep running unchanged with their legitimate,
  deliberately-public fixture keys.

| Flag | Default | Meaning |
|---|---|---|
| `--dir PATH` | `./b10coin-data` | data directory |
| `--http ADDR` | `127.0.0.1:8645` | HTTP RPC listen address (loopback-only by default; keep it that way). The same address serves the `GET /faucet`, `GET /explorer` and `GET /wallet/{address}` pages beside the JSON API |
| `--block-time DURATION` | `2s` | target block interval (single-node producer only; refused with networking) |
| `--genesis PATH` | *unset* | shared committee file listing the validators' public keys; giving it runs the consensus committee that file names |
| `--key PATH` | *unset* | this validator's key file (`b10coin keygen`); **required with `--genesis`**, refused elsewhere — a key that is not in the committee refuses to start |
| `--peers ADDR,...` | *unset* | comma-separated peer addresses to dial (committee mode) |
| `--relay ADDR` | *unset* | the dumb forwarder relay to dial (committee mode), through the transport's relay mode: the connection announces its own ID and reads nothing back (with an access token, it reads only the relay's two fixed gate frames), is registered under the fixed name `relay:<addr>`, and reconnects with backoff — no frame the relay forwards can name, duplicate, or silence it (audit N-1). The address itself is **reserved against peer hints** (audit PX-6): a hint may not name the relay this node dials, or the node would open a second, direct-mode connection to it. Literal IP:port relay addresses are compared as parsed, canonical addresses, so a different spelling of the same endpoint is still refused |
| `--relay-access-token-file PATH` | *unset* | the relay's pre-shared access token (audit N-8; at least 16 bytes, refused below that). **This is a LIVENESS credential, not just access control** - a holder cannot forge a vote or fork the chain, but can halt the committee by filling every `--max-conns` slot or by flooding frames (`docs/audit-2026-11-14-relay-token-adversary.md`). One shared token is fleet-wide liveness compromise: prefer one per node, rotate on exposure, and keep it out of shared command lines and logs. The secret is **never sent**: the node waits for the relay's **gate greeting** and its per-connection **challenge** (32 fresh random bytes plus the relay's own address), answers `HMAC-SHA-256(token, challenge)`, and only then expects the relay's **confirmation**, `HMAC-SHA-256(token, challenge ‖ answer)` — a value only a party holding the token can produce, so a stranger looping public frames cannot make the node install the link (audit D-1). A relay that does not gate — one started without `--access-token-file`, which would forward whatever it received to every peer — gets no proof at all and the refusal is logged; a stranger who drives the greeting through such a relay receives a MAC, never the token, and that MAC is useless on any other connection (audit PX-3). The token still travels in plaintext at the relay's end of the comparison: see the relay section |
| `--listen ADDR` | *unset* | P2P listen address for direct connections (committee mode) |
| `--advertise IP:PORT` | *unset* | the address `PEER_EXCHANGE` should advertise when `--listen` binds a **wildcard** address (`0.0.0.0:7001`, `[::]:7001`), which names no endpoint a peer can dial. This is the port-forwarded home node's flag: `--listen 0.0.0.0:7001 --advertise <public IP>:7001` (audit PX-8). It must be a literal IP:port, not unspecified or multicast, and it requires `--listen`. Without it a wildcard-bind node advertises nothing and says so **once** in the log |
| `--allow-local-peer-hints` | *off* | accept `PEER_EXCHANGE` hints that name a **loopback, private or link-local** address. Off by default, and it must stay off on any node reachable from the public internet: it is the one switch that turns a peer's advertised string into a dial at an address on the operator's own network. Turn it **on** for a private-range deployment — a lab VLAN, a Docker bridge, a home network on `10/8` or `192.168/16` — where every address a member can advertise is private, so without it every hint is refused and peer exchange links nobody. (Audit M-2: the capability existed but had no CLI flag, so a private-range chain had no way to opt in.) |
| `--validators N` | *unset* | fixture committee size — development only, see the security note above |
| `--index I` | *unset* | fixture seat number — development only |
| `--epoch-blocks N` | `0` (the fixture's own) | **fixture mode only**: override the derived committee's epoch length before the genesis is hashed. It exists for the M7 pruning scenario, whose first prune would otherwise need ~5000 blocks (an hour at the fixture pace); refused with `--genesis`, where the shared committee file owns the epoch, and refused below 2. Two nodes that disagreed on it would hash different chains — which is why the fixture mode is development-only in the first place |
| `--retain-blocks N` | `0` (**keep everything**) | bound the data directory to the last `N` blocks (M7). Off by default, so a node started without it behaves exactly as it did before. Refused below `4 × epoch_blocks` blocks, and only a **consensus** validator may use it: pruning is allowed only when the horizon's quorum certificate can be written into a checkpoint, and a single-node producer records none. Prunes only at epoch boundaries, so the state at the horizon is exactly reproducible; what is never pruned is `rounds.log`, `locks.log`, `genesis.hash`, the head block and its certificate, the horizon committee, the base marker and the checkpoint itself (`internal/retention`) |
| `--checkpoint PATH` | *unset* | start this node from a checkpoint written by `b10coin checkpoint export`. The file is **verified before it is installed**: its precommit votes must reach a quorum of the **genesis** committee for the block it carries, and its state must hash to that block's committed root. A checkpoint whose committee has **rotated** is refused here; see `--checkpoint-trust`. It is only accepted into an **empty** data directory — importing over a chain is refused, never silently merged. Without the flag a pruned directory still starts: it reads its own `checkpoint.json` |
| `--checkpoint-trust` | `false` | **TRUST DOWNGRADE.** With `--checkpoint`, admit a checkpoint whose committee is *not* the genesis committee by checking only that **the file agrees with itself** — its own committee signed its own block, whose header commits its own state. Anyone can fabricate that with their own keys, so it proves internal consistency, **not** that the file is the real chain. Bounded by `--checkpoint-max-age`. A file whose genesis-anchored verification succeeds never needs it |
| `--checkpoint-max-age EPOCHS` | `4` | the hard age bound a `--checkpoint-trust` import gets, in epochs (converted with the chain's nominal `epoch_blocks × block_time`). The file's `issued_at` is compared with the local clock; `0` is refused, because an unbounded trusted checkpoint pins a node to an arbitrary past fork forever. Meaningful only with `--checkpoint-trust` |
| `--timeout-base D` | `2s` | how long a consensus round **waits** for its votes before the timeout ladder starts. It is **not** a block interval: a healthy round commits as soon as its votes arrive, so widening it costs no throughput and only tolerates a slower path. The default was raised from 200 ms to 2 s because one TCP retransmit on a WAN costs ~230 ms — already past the old deadline — and a missed round-0 deadline is what starts the round-divergence ratchet on a three-seat committee, where a quorum is 3 of 3 (`docs/bug-2026-11-16-round-divergence-ratchet.md`). Negative values are refused; `0` means the default |
| `--timeout-step D` | `100ms` | the amount the round deadline grows per further round. It sets how fast a round divergence closes (the lower-round node fires sooner) and how long every round after the first waits; leave it alone unless the operator has measured a reason. `0` means the default |

**Peer exchange, and who it actually helps.** M5 adds `PEER_EXCHANGE`: a node
that has a listener advertises its `IP:port` at most once every four waves
(one frame per ~2 s at the default 500 ms wave), and a peer that receives the
frame may dial it directly, through the same maintainer, backoff and
committee-HELLO admission as any other peer. The message carries **listening
addresses, the advertising member's key, the chain height it advertises at, and
a signature over all three** (audit PX-1) — no vote and no chain state, and the
relay still parses none of it, because it only ever forwards bytes. The
receiver dials only if the signature verifies and the key held a seat at that
height; a stranger on a token-less relay, or a relay sender replaying someone
else's frame, is not a hint authority. A member that advertises junk addresses
is bounded per member per wave, and a learned address whose handshake never
completes is evicted rather than retried until restart. The address policy is
refused, not merely discouraged: loopback, RFC 1918 private, link-local,
CGNAT `100.64/10`, `0.0.0.0/8`, `192.0.0.0/24`, `198.18/15`, `240/4` (including
the broadcast address), IPv6 site-local `fec0::/10` and NAT64-embedded local
IPv4 (`64:ff9b::/96`), plus this node's own listener, its advertised address,
the configured relay's own address and the `relay:` name. A zone suffix is
dropped before the budget is charged, so one target costs one slot however it
is spelled (audit PX-7). A connection this node dialled because a peer named
the address also never outranks one the operator configured or that the peer
itself dialled, so a hint cannot hold an honest peer's transport name by
announcing it (audit PX-5). **A relay-only or NAT'd
Pi advertises nothing and can be dialled by nobody**: a node with no `--listen`
(and a `0.0.0.0`/unspecified listener counts as no address unless `--advertise`
names the public one) sends no frame, so the mesh never gains a direct path
*to* it and the relay remains its only inbound path. It can still *receive*
hints and dial peers that do have a public listener, which bypasses the relay
for those links — but the benefit is one-sided, and the mesh only forms among
nodes that are directly reachable. A **port-forwarded** node is the case that
used to fail silently: it listens on `0.0.0.0:7001`, which is not an address a
peer can dial, so it advertised nothing while the operator believed the
forwarded port was enough. `--listen 0.0.0.0:7001 --advertise <public
IP>:7001` advertises the address the router forwards; a wildcard bind with
neither advertises nothing and now logs one line saying so (audit PX-8).
This is design decision 5's honest limit, not a bug: `PEER_EXCHANGE` is a hint
to dial, never an admission, and admission is still the signed committee HELLO.

**Two limits found by the 2026-10-30 live run (audit M-2), both documented rather
than hidden.** (1) *Private addresses need the flag.* A hint naming a loopback,
private or link-local address is refused by default (`errHintLocal`), so a
chain whose members all sit on a private range — a Docker bridge, a home LAN, a
lab VLAN — exchanged no hints at all and stalled even though every member was
reachable; `--allow-local-peer-hints` is the opt-in, and it is off unless the
operator asks for it, because it lets a peer point this node at its own
internal network. (2) *A `--peers` CHAIN does not become a mesh.* A member
advertises **only its own listener**, never an address it learned, so a node can
learn the address of a peer it is *already* connected to and never a
second-hop one: the hint set equals the link set. A relay hides this, because
every member is connected to the relay's link and one broadcast reaches all of
them, which is why "listeners learned through the relay form a full mesh". With
no relay and a chain (`b->a`, `c->b`, `d->c`), the graph stays a chain and the
chain does not finalise — 4 validators stalled at height 0 in every variant
tested. The fix, if one is wanted, is for an advertisement to carry the
advertiser's *proven* neighbours as well as itself (one extra hop, and a
re-eviction policy for addresses learned second-hand); until then this is a
limitation of the message, not a defect in the dial path, and it is pinned by
`TestPeerExchangeDoesNotMeshAChain`. Use `--relay`, or give every member every
other member's address in `--peers`, for a topology that must mesh without one.

**Bounded history and recovery (M7).** A validator's data directory used to grow
forever: measured at height 824,350, it was 558 MB (~710 B/block, ~1.7 GB/day at
the observed rate), 68% of it the single append-only `certs.log`. Two flags bound
it:

```sh
b10coin node ... --retain-blocks 200000
```

`--retain-blocks N` keeps the last `N` blocks and drops whole block and
certificate segments below a horizon. The horizon is always the **last block
before an epoch boundary** (`k × epoch_blocks − 1`), because that state is what
decides the first retained epoch's committee — a mid-epoch horizon would leave
the resumed node unable to judge the block it resumes into. Retention is in
heights, not hours: a height is exact and the operator can convert.

Pruning is **only** performed when the node can write a verifiable **checkpoint**
at that horizon, and a checkpoint is *(height H, block H, state at H, the
precommit votes for block H)*. If the node holds no certificate for H it
**refuses to prune** and says so on stderr — a node that looks healthy and cannot
recover is worse than a full disk, because a full disk is visible. The default is
`0`: nothing is pruned, and nothing about a default node changed.

A pruned node restarts from its own `checkpoint.json` and replays the retained
blocks. It can also hand that file to another machine:

```sh
b10coin checkpoint export --dir ./b10coin-data --at 12000 --out cp.json
b10coin node ... --dir ./fresh --checkpoint cp.json
```

The import verifies three things before adopting anything: the certificate is a
quorum of the **genesis** committee (the trust anchor stays genesis — a peer
cannot forge the signatures that founded the chain), the state snapshot hashes to
the root that block commits (so a swapped state is refused), and the retained
blocks then replay on top of it and must reproduce every stored header's root.
`--checkpoint` is accepted only into an empty `--dir`.

**Rotated committees: the default refuses, and the opt-in is a trust
downgrade (M8).** The trust anchor stays genesis: a default import refuses a
checkpoint whose committee is not the genesis committee, because a node with no
history has no other committee it can authenticate. Rotation does not create a
new kind of evidence — a checkpoint that carries its own committee *verifies
against itself*, and an attacker who fabricates a state, a committee of their
own keys and matching votes produces a file that passes that check trivially.
Self-consistency is not authenticity.

So the rotation-aware path is explicit and bounded:

```sh
# on the exporting node (stopped), write the rotation-aware form:
b10coin checkpoint export --dir ./b10coin-data --at 12000 --out cp.json --trust

# on the importing node (empty --dir):
b10coin node ... --dir ./fresh --checkpoint cp.json --checkpoint-trust --checkpoint-max-age 4
```

* `--checkpoint-trust` verifies **internal consistency only**: the votes form a
  quorum of the committee the file carries, and the state hashes to the root the
  certified block commits. That is a real check, and it does not touch the real
  chain.
* `--checkpoint-max-age` (default 4 epochs) is **hard** and not optional. The
  file's `issued_at` is its exporter's wall clock — block timestamps are
  **logical** on this chain (parent + 1, audit S-8), so a height cannot be
  dated. A trusted checkpoint past the bound is refused; without the bound a
  node could be pinned to a long-dead fork forever.
* The file says this in its own `note`, the importer prints a warning on
  stderr, and the exporter warns too. A trust downgrade must be impossible to
  acquire by accident.
* **What this is not:** a light client. Fully verifying a rotated checkpoint for
  a node that lost its history needs the header chain and the rotation
  transactions; that is a milestone of its own. This flag makes a rotated
  restore *possible* at the cost of trusting the file's provenance, which the
  operator must authenticate out of band. A node that still has its history can
  simply replay.

Note that the file now carries `committee_hex` — the committee that **signed**
block H — and `issued_at`, and the format version is 2. The signer committee is
read from the chain's per-height source and asserted at export by re-tallying
H's certificate under it; it is **not** derivable from the carried state, because
epoch e's committee comes from the state at `e × epoch_blocks − 1`, which is
earlier than H (the state at H decides the *next* epoch — which is why the prune
horizon sits one block before a boundary). Files from the M7 format are refused
rather than guessed at.

**What a prune may never take** is a table in code, not a convention
(`internal/retention`): `rounds.log` is the validator's restart position and
`locks.log` the double-vote promise (a validator that forgets either can sign
twice at one height — a safety bug, not a liveness one); `genesis.hash` is the
chain identity; the head block and its certificate are what the node last
committed; the horizon committee, the base marker and the checkpoint are what
recovery is made of. The pruner's every deletion asks that table, and a test
asserts the exclusions.

Ctrl-C (or, on Unix, SIGTERM) stops block production and the HTTP server
cleanly. The graceful stop listens for both through one cancellation
channel, so on Windows — where SIGTERM is a POSIX signal that is never
delivered — Ctrl-C still reaches the same clean path.

### `b10coin checkpoint export`

```
b10coin checkpoint export --dir PATH --at H [--out FILE] [--trust] [--genesis PATH | --validators N]
```

Writes the verifiable recovery artefact for height `H`: the block, the committed
state, the precommit votes that prove a committee agreed on it, and the
committee that signed it. Without `--trust` it is the **genesis-anchored** form:
it refuses a height whose committee has rotated. With `--trust` it writes the
rotation-aware form instead — see the trust section above for exactly what that
does and does not prove, and note that only a node started with
`--checkpoint-trust` accepts it. `--at H` must
be a height whose certificate this directory still holds. `--out` is optional
(the checkpoint goes to stdout without it). It is an **offline** verb: it opens
the data directory, so the node using it must be stopped — a running node holds
the directory lock and the export refuses with `data directory is in use` rather
than taking an inconsistent snapshot. `--genesis`/`--validators` name the chain
the directory belongs to, exactly as the node that wrote it did; neither means
the devnet genesis.

The output is JSON, indented so an operator can read it before trusting it.
Nothing in the file is authenticated by its own bytes: the votes and the state
root are the evidence, which is why the file may be copied, inspected and
re-served by anything.

A PRUNED directory can still export its own horizon. The pruner keeps that
height's certificate (it is the proof of the checkpoint) and the chain keeps the
horizon's block and state in memory because it resumed from them, so
`--at <base>` works even when the epoch that decided that committee is no longer
derivable. Heights strictly between the horizon and the head are exportable too
(they are retained); heights below the horizon are gone.

### `b10coin claim`

Solves the faucet puzzle locally and submits one claim to a running node (the
`node` command's default HTTP address is the claim command's default target).
**The claim follows the genesis of the node it is pointed at**: it reads
`/status` for that chain's genesis hash and epoch length, signs over the hash
the node reports, and derives the claim's epoch from the length the node
reports — so a committee-file chain and a simnet committee are claimable exactly
as the devnet is, and a claim is never signed for a chain this CLI assumed.
(The 2026-11-06 test run is why: the command used to refuse every chain whose ID
was not `b10coin-devnet-1`, which meant no shipped command could fund a key on a
chain built by the deploy recipe. The decision and its reasoning are in
[decisions-2026-11-06-s2-s3.md](docs/decisions-2026-11-06-s2-s3.md).)

The puzzle's **cost and target** are the one part of the parameters that is not
on the wire, and the command solves with the compiled-in fixture tuning. That is
correct rather than assumed: every chain a node of this build can open carries
it — the devnet genesis defines it, and both the simnet committee and the
committee-file loader start from `genesis.Devnet()` and override only the
identity, the validator list and the seat count. The node is the verifier — the
state machine re-derives the digest with its own parameters — so a claim solved
against another tuning cannot apply; it is dropped by the proposer's
applicability filter instead of riding a block.

| Flag | Default | Meaning |
|---|---|---|
| `--node URL` | `http://127.0.0.1:8645` | HTTP RPC of the node to submit the claim to |
| `--dir PATH` | `./b10coin-data` | accepted for uniformity with the other commands, and deliberately **never read**: the claim command never touches the data directory, reads nothing from it and writes nothing (with `--key` it reads the key file you name and nothing else) |
| `--key PATH` | *unset* | sign the claim with this key file (`b10coin keygen`) so the coins land on an address you hold. Without it the claim signs with an ephemeral key it never saves and, unless `--print-key` is given, never prints |
| `--print-key` | `false` | print the ephemeral signing key to stdout so a follow-up transfer is possible. Off by default (audit W-6): stdout is captured by shells, CI logs and journalctl, and `claim --key` is the shipped path to coins you can spend. Without it the ephemeral key is unrecoverable. No effect with `--key`, whose key is already a file |
| `--yes` / `--dry-run` | *off* | the shared transaction envelope's confirmation flags. They apply to `--key` only: the ephemeral claim prints no preview and asks for no confirmation, so either flag without `--key` is refused rather than silently ignored |

Without `--key`, the **claim command** has no key file and no keystore: it signs
with an ephemeral fresh key, and prints that key once — copy it out immediately
if you plan a follow-up transfer, because it cannot be recovered later. With
`--key PATH` it signs for a key you hold, so the claimed coins are spendable by
that key; the claim then goes through the same build-print-confirm-sign-post
envelope as `stake` and `send` (printed transaction, `--yes`/`--dry-run`, no
`--max-fee` because a claim may not carry a fee, and no wait for inclusion).
(This is about the `claim` command only; validator keys are real files, see
`keygen`.) The claim is only queued by this command; the node pays it when its
next block applies it.

### `b10coin balance`, `b10coin history`

Two **read-only clients** of a running node. Neither opens a data directory, a
store or a block file, and neither signs nor posts anything: `balance` is one
`/status` read plus one `/account/{address}` read, and `history` is one
`/history` read. `--key` and `--address` name the account and are alternatives;
both verbs are clients of the node, not a second chain.

| Verb | Flags | Reads |
|---|---|---|
| `balance` | `--node URL (--key PATH \| --address ADDR)` | spendable balance, nonce, bond, unbonding record count, and the node's chain and height, printed in sparks with the exact b10 render |
| `history` | `--node URL (--key PATH \| --address ADDR) [--blocks N]` | that account's transactions in the node's last `N` blocks (default 100, maximum 500) |

`history` is a **bounded backward scan, not an account ledger**: there is no
transaction index, so it walks at most `--blocks` committed blocks back from the
node's head and prints the window it scanned (`blocks A..B, scanned N`). A
window with no transfers does not prove an account never transacted, and a
transaction older than the window cannot be reached by asking for more than 500
blocks; the verb prints that sentence on every run, not only when the reply was
truncated. The numbers come from the node: the CLI has no independent copy of
the chain and cannot check them.

### `b10coin send`

`send` is the **transfer verb**, and it is the same envelope as `stake` —
literally the same `submit` path: it reads `/status` and `/account/{address}`,
builds one `transfer` (tag 1) with the account's nonce and the node's
`min_fee_sparks`, prints the decoded fields and the canonical bytes, asks for
confirmation (`--yes`, or `yes` at a TTY), signs with `--key`, and POSTs the
bytes to `/tx`. The fee ceiling (`--max-fee`, default 1 spark), `--dry-run`, the
redirect refusal and the printed-bytes rule are the staking verbs' rules, not a
second implementation. There is deliberately **no `--wait`**: no `/tx/{id}`
route exists, so inclusion is observed with `balance` or `history`.

| Flag | Default | Meaning |
|---|---|---|
| `--node URL` | `http://127.0.0.1:8645` | HTTP RPC of the node to submit to |
| `--key PATH` | *required* | key file that pays and signs |
| `--to ADDRESS` | *required* | recipient b10 address (canonical and checksummed); a self-transfer is refused before any network read |
| `--amount N` | *required* | b10 as an exact decimal (e.g. `0.5`), parsed by integer arithmetic; sparks only, never a float |
| `--max-fee SPARKS` | `1` | ceiling on the signed fee; a node asking for more is refused before any signature exists |
| `--yes` / `--dry-run` | *off* | skip the TTY confirmation / build and print only, signing and posting nothing |

Example, from the [walkthrough](docs/2026-11-01-m6-walkthrough.md) (lines
elided there as here):

```text
transaction to sign (built, not yet signed):
  type        transfer (1)
  from        b10iwvk7nvjvewzqtcx2i5r35p2fs2vksfslf7aera
  nonce       1  (the node's claim)
  fee         1 spark  (the node's claim; ceiling 1)
  amount      50000000 sparks (0.5 b10)  (from --amount)
  to          b10gsmtxpsxbrt2s4hdkx3pmj5eubtq7jvbcmvrjly  (the operator's --to; the address this transfer credits)
```

The recipient is credited only when a block includes the transaction; the
1-spark fee is burned (it pays no one), and the signature cannot be withdrawn.
`send` refuses a zero amount, a self-transfer, a bad address, a fee above the
ceiling, and a balance that cannot cover `amount + fee` — all before anything is
signed.

#### Where a transaction has to be posted

**A transaction is not gossiped**, and that is a property of the protocol, not a
gap to be filled in silence. The wire carries proposals, votes, HELLOs, block
sync and peer exchange — no message type carries a transaction at all. A block
is built from the **local mempool of the validator whose turn it is to
propose**: `POST /tx` puts the transaction in that one node's pool, and only
that node can put it in a block. Two consequences follow, and both change what
an operator should do:

- **Post to a validator that holds a seat.** A node whose key is not in the
  committee at the coming height never proposes, so its pool never feeds a
  block: a transaction posted there is **accepted with a txid and waits
  forever**. The measurement this section comes from: an `Unbond` posted to a
  displaced (unseated) seat sat in that node's mempool for **400 blocks**, and
  the same bytes posted to a seated validator applied in **12 seconds**.
- **Even on a seated validator, a transaction waits for that node's proposer
  turn** — one height in the committee size, so roughly **one height in ten** at
  ten seats. The txid is the receipt for *acceptance*; inclusion is a later
  block, observed with `balance` or `history`.

Since the 2026-11-06 test run, `POST /tx` says which case you are in. Its reply
carries `"seated": true|false` for the node's own signing key, evaluated at the
height the transaction would have to be carried at (head + 1, so an epoch
boundary is already the next epoch's committee), and when it is `false` a
`warning` sentence naming the height and what the pool now means. The wallet
verbs print that warning beside the txid, on stderr. `"seated": false` is still
a **200**: the transaction really was admitted, and a refusal would tell a
client its bytes were wrong when they are fine — what the operator needs to know
is that admission was the last thing that will happen to it, and to post the
same bytes to a seated validator. A node built without a signing key (a test, an
embedded reader) reports neither field rather than guessing.

### `b10coin stake`, `b10coin unstake`, `b10coin withdraw`

Three clients over the **ordinary transaction path**. Each one reads the node's
`/status` for the chain's genesis hash and stake parameters and
`/account/{address}` for the nonce, balance and bond, signs with `--key`, and
POSTs the canonical bytes to `/tx` — the same signing hash (bound to the genesis
hash the node reports), the same fee rule and the same mempool admission a
transfer uses. None of them opens the node's data directory: two processes
appending to one store is not a client design.

| Verb | Flags | Transaction |
|---|---|---|
| `stake` | `--node URL --key PATH --amount 1000 [--max-fee SPARKS] [--yes \| --dry-run]` | `Bond` (tag 3): moves `amount` b10 from the spendable balance into the key's bond, paying `min_fee_sparks` |
| `unstake` | `--node URL --key PATH [--amount 1000] [--yes \| --dry-run]` | `Unbond` (tag 4): moves all (the default) or part of the bond into an unbonding record; a partial exit must leave at least `MIN_STAKE` bonded; fee 0 by consensus rule |
| `withdraw` | `--node URL --key PATH [--yes \| --dry-run]` | `Withdraw` (tag 5): releases **every** matured unbonding record to the spendable balance; fee 0 by consensus rule |

`--amount` is b10 as an exact decimal, parsed by integer arithmetic (no float
ever holds an amount); the transaction carries sparks. `stake` refuses a bond
that would end below the node's `min_stake_sparks` — the floor is on the
RESULTING bond, so a top-up may itself be smaller than the floor — and a bond
the balance cannot cover, before submitting; `unstake` refuses more than is
bonded, and refuses a partial exit
that would leave a bond under `MIN_STAKE` — the state's candidacy floor, so the
verb and the chain refuse the same remainders; `withdraw` refuses while no
record has matured and names the next release height. None of the verbs waits
for inclusion: a bond is a transaction, and a *seat* changes only at the next
epoch boundary, so "nothing happened yet" is correct for up to an epoch.

**Every verb builds the transaction, prints it, and only then signs — after a
confirmation.** Type `yes` at the terminal prompt, or pass `--yes` when stdin
is not a terminal (a script, cron, CI); a run with no terminal and no `--yes`
prints the transaction and then refuses. `--dry-run` builds and prints, then
stops: nothing is signed and nothing is posted. The preview is printed **from
the bytes that get signed**: the hex on stdout is the unsigned canonical
encoding, the POSTed bytes are exactly those bytes plus the signature, and the
human-readable fields are decoded from the same bytes, so the summary cannot
disagree with what was authorized.

**The fee ceiling defaults to 1 spark.** That number is derived, not rounded:
both shipped chains set `min_fee_sparks = 1` (`genesis.sharedParams`, which the
devnet and testnet share), the mempool judges a fee only as "at least the
state's minimum" and `Take` hands transactions to a block in arrival order (no
fee market at this milestone, so a larger fee buys no earlier admission), and
`state.applyBond` charges the fee to the sender without crediting anyone — the
extra is burned. One spark is therefore the entire cost of admission and
anything above it destroys value for nothing. `--max-fee SPARKS` raises the
ceiling for a chain whose genesis really sets a higher minimum; a node asking
for more is refused before any signature exists.

What the ceiling does **not** fix: the nonce, balance, bond and genesis hash
still come from the node the verb is pointed at, and the CLI has no independent
copy of them. The preview makes them visible instead of silent — the nonce is
labelled the node's claim, and with no `--amount` an unbond says its amount is
*the whole bond as this node reports it*, with an under-report making it a
partial exit. A lying node can therefore still delay a bond with a future
nonce, turn a full exit into a partial one by under-reporting the bond (or
refuse a full `--amount` exit by reporting a bond below it), or make the
transaction invalid by misreporting the genesis hash. What it can no longer do
is choose the fee: the default bounds that loss to one spark, and the
confirmation shows the number before anything is signed.

There is deliberately **no `--chain-id` flag**. The genesis hash *is* the chain
binding, and the signature covers the hash the node reports: a transaction
built against a different chain's node is therefore only valid on that other
chain and invalid on the chain the operator meant — **useless, not dangerous**,
because it cannot move a spark on the intended chain. The preview prints that
hash so the operator can compare it. The CLI also refuses HTTP redirects, since
a redirect would move these reads outside the node the operator named.

Sparks cross the HTTP API as **JSON numbers, not strings** (`uint64`). Every
on-chain amount is bounded by the 2.1e15-spark supply cap, below 2^53, so an
IEEE-754 reader represents each value exactly; a client that does arithmetic on
them should still use 64-bit integers rather than doubles.

Example, from the live run in [Staking](#staking):

```text
$ b10coin stake --node http://127.0.0.1:8645 --key b10coin.key --amount 1000
transaction to sign (built, not yet signed):
  type        bond (3)
  from        b10n6bx7wjzbjlw4xd5aqbo5jp27uq5yxhcziim7dy
  public key  9f2c0e5a1d7b4386c9e2f0ab5d31c8e7a64b09df2c1e8a37b5d04f6c9a1e2b3d
  nonce       0  (the node's claim)
  fee         1 spark  (the node's claim; ceiling 1)
  amount      100000000000 sparks (1000 b10)  (from --amount)
  effect      the bond is applied when a block includes it; the seat it buys is considered at the next epoch boundary (every 1000 blocks as this node reports it), never mid-epoch
  genesis     bb884a8c1a688674dd329b1effd4551fba01fbf277f37d73f45bdf0053515111  (the node's claim; the signature is bound to it)
  bytes       03de98c0af74f66fcf8f2fbb7bd876ce6848b5b15c20595a3002843c7001986d530a75f3b22301018390eab909d88096b241c9c99f2d00000000000000000000000000000001000000174876e80000
  nonce, fee and genesis above come from http://127.0.0.1:8645 and this CLI cannot check
  them: a node reporting a future nonce builds a bond that applies later,
  and one under-reporting the bond makes an exit partial. Only --amount
  (when given) and the signing key are yours.
  The signature cannot be withdrawn: once a node accepts these bytes this CLI
  cannot cancel or replace the transaction, and a bond or exit is irreversible.
Type "yes" to sign and post this transaction: yes
txid        5586cdb24337ea3d0f1a9989777f0057bb74a3b6d66caeea1ef788f24bba47af
```

**Where the stake comes from is a real limitation, not a footnote.** A bond
must clear `MIN_STAKE` (1,000 b10 = 10^11 sparks), and **no shipped genesis gives
an operator's key that much in spendable funds** — the verbs are usable only
against a chain that already bonds a key (a genesis `power` at or above
`MIN_STAKE`, which is locked stake and not spendable, or the devnet fixture
account, which no shipped command turns into a key file). Since M6 the faucet is
no longer a dead end: `claim --key PATH` signs a claim for a key file the
operator holds, and `send` transfers the result. The path to a bond therefore
exists, but it is long: **1,001 claims from 1,001 keys, then 1,001 transfers
into one address**, because each transfer burns its 1-spark fee —
1,001 × 10^8 − 1,001 = 100,099,998,999 sparks ≥ 10^11 — paid by **2,002
blocks** of 0.5 b10/block emission, about **67 minutes** at 2 s blocks.

That path is walkable **on any chain a node of this build can open**, not only
on the devnet fixture: `claim` follows the genesis of the node it is pointed at
(see [`b10coin claim`](#b10coin-claim)), so the arithmetic above — which is the
shipped parameters' 1 b10 per claim — applies to a committee-file chain too, and
the claim amount a page or a node reports is the chain's own parameter. There is
also a **cheaper route** for an operator who can edit the committee file: list
the key there. A genesis seat is a genesis bond — which is what the deploy
recipe does — and then no claims are needed at all. The walkthrough takes one
claim and one send, not this path, and M6 does not shorten it. The refusal
messages say no shipped genesis funds the key and point at
[Staking](#staking), which carries the derivation.

### `b10coin-relay`

A separate binary (`cmd/b10coin-relay`) — the one component of the network a
stranger can reach. It runs on a cheap public VPS; every home validator dials
**outbound** to it, which is what makes the topology work with no port
forwarding and nothing to do about CGNAT (inbound to a home Pi is blocked,
outbound almost never is). The relay keeps a registry of connected peers and
forwards every frame it receives to every **other** peer. It parses nothing
beyond the frame's 4-byte length prefix — it does not know what a vote is,
and that is the design, not a shortcut.

The trust trade it rests on: every consensus message is signed with a key
its sender actually holds, so **a malicious relay can censor or delay, but
it cannot forge a vote or a proposal**. Consensus safety is never at risk from
the relay; only liveness is (a relay that partitions the validator set stalls
consensus, which the round protocol's rebroadcasts and the reconnection
backoff pay for).

**That trade holds only for committees of held keys** — validators started
with `--genesis` (the shared committee file of public keys) and `--key`
(`b10coin keygen`), above. It does **not** hold for the development fixture
committee (`--validators/--index`), whose keys are derived from public seeds
anyone with this repository can reproduce: with a fixture committee, anyone
can be every validator, and no property of the relay matters because forging
needs no relay at all. That is why the deployment recipe's firewall step
allowlists the validators' IPs — and why the relay also supports a
**pre-shared access token** (`--access-token-file` on the relay,
`--relay-access-token-file` on each node), which is the layer that works
behind CGNAT where a source-IP allowlist cannot, and why the fixture
committee must never reach a publicly reachable relay. The token is used only
as an HMAC key and is opaque to the relay: the relay still decodes nothing.
The exchange is four frames and no decoding anywhere: the relay announces
gating (`b10coin-relay-gate-v1`), sends a per-connection challenge (32 random
bytes plus its own listening address), the node answers
`HMAC-SHA-256(token, challenge)` — the token itself is NEVER written — and the
relay confirms with `HMAC-SHA-256(token, challenge ‖ answer)`, comparing the
answer in constant time (`subtle.ConstantTimeCompare`). So a node refuses to
answer a relay that has not announced it gates, a node whose proof is REFUSED
logs the handshake death instead of redialling in silence, a stranger on a
token-less relay who loops the greeting and a challenge of its own making
harvests a MAC, not the token (audit PX-3), and that stranger cannot complete
the exchange at all: the confirmation is keyed by the token, so the node does
not install a link through a relay that never gated (audit D-1). The token must be at least 16 bytes on both ends (a
shorter one is brute-forced by dialling: one byte falls in 256 attempts).
**One limit remains:** the challenge and the answer travel in **plaintext**
over TCP, so a passive observer sees a proof that is valid for that one
connection while it is live. A captured proof is worthless on any other
connection, because the challenge is fresh per connection. Use the token over
a trusted path (a VPN) or accept that its compromise is a connection you must
be able to absorb. It authenticates a connection, never a peer. If relay-only trust ever stops
being acceptable the answer is multiple relays and direct connections — never
a smarter relay, because a relay that understood consensus would be a relay
that could be wrong about it.

Because it authenticates nothing, it binds everything a stranger controls,
with **structural bounds only** (byte budgets, socket deadlines, endpoint
counts — the relay parses the frame length and nothing beyond it): a frame
whose declared length exceeds the bound is refused before any allocation and
its connection is ended; dials past the connection bound are closed at
accept, in total (`--max-conns`) and per source **prefix**
(`--max-conns-per-ip` — IPv6 `/64`, IPv4 `/24`, so one routed prefix cannot
rotate addresses past the cap); every connection buffers at most a bounded
**byte** queue (`--write-queue-bytes`) **and** a bounded frame count
(`--write-queue-frames`, because a byte budget cannot bound the queue's
per-frame entry memory when the smallest legal frame is one byte), so a peer
that stops reading cannot stall the relay for the others (dropped frames,
never a blocked forwarder) and cannot occupy more than its allowance of
another connection's queue — the allowance is the sender's equal share of the
**receiver's own queue capacity** (`limit/senders`, over the sender accounts
registered for it) once another account is actually holding bytes, and the
**whole budget** while none is. A lone sender — even among registered peers
that are not sending — therefore uses the whole queue and loses nothing while
the receiver has room; a sender that is actually sharing the queue is held to
its equal share, and its allowance is never below `limit/senders`, so a host
that queues frames cannot crowd another account below that share, nor displace
bytes that account already holds (queued bytes are only removed by that
receiver's writer). The share is keyed on the
**sender's source group**, not the connection, so two connections from one host
share one account and cannot split a receiver's budget between them. The
residual is stated rather than glossed: a flooder that fills the queue
*before* another sender has queued anything can still occupy all of it, and
that late sender's frames drop until the backlog drains; a receiver too slow
to drain it is ended by the write timeout below, which is what bounds the pin.

**A size reservation keeps consensus frames out of the bulk.** The fair share
is per *sender*, and in a catch-up it does not help: the peers that answer
BLOCK_SYNC are the same peers that vote, so one sender legitimately sends both
a 160 KiB response and a 150-byte vote, and two such responses fill a 2 MiB
queue between them. Frame **size** is the one property that separates the two
flows, and it is the one the relay already reads (the length prefix), so a
queue now keeps its last **64 KiB** free of frames larger than **4 KiB**: bulk
(catch-up responses, transaction-bearing proposals) may hold
`write-queue-bytes - 64 KiB`, while a consensus-sized frame (a vote, a HELLO,
a peer exchange, a sync request, a transaction-free proposal) may use the whole
budget exactly as before. The writer also takes consensus-sized frames first,
so the reservation does not merely turn a dropped vote into a late one. It is
a **sub-limit on bulk, never new capacity**: the byte budget, the frame count,
the entry ring and therefore `MaxPinnedBytes` are unchanged to the byte, and
nothing is decoded to enforce it. It cannot be gamed without parsing either: a
frame reaches the reserved room only by *being* at most 4 KiB, and no header
can make a 160 KiB response small. 64 KiB is sized from the receiving node's
own relay byte budget (`tcp.Options.RelayBytesPerSec`, default 512 KiB/s,
audit PX-4): its drain is 125 ms, inside the 200 ms base round timeout, and it
holds ~330 vote-sized frames. The irreducible residual is one bulk frame
already in the writer's hand — the socket cannot carry another frame in the
middle of one — so a vote that arrives mid-response waits for the rest of that
frame (typically ~0.3 s, at worst one `--max-frame-bytes` frame) rather than for
the whole queue.

And two socket-level timers
bound how long a connection may *hold* what it has taken — nothing is parsed to
enforce them. The per-frame read timeout (`--read-timeout`, default 120
seconds) is armed before each frame's 4-byte header and refreshed at every
completed frame, so an actively sending peer is never cut off. The write
timeout (`--write-timeout`, default 30 seconds) is anchored to the instant a
connection's queue became **non-empty**: the backlog must drain back to empty
inside it, so a sink that never reads is ended — **keepalive frames refresh
only the read deadline, so the write deadline is what bounds a sink's pin** —
and so is a sink that merely reads too slowly for the backlog to clear, which
a per-write deadline alone never caught because each individual write
"succeeded". A peer that drains as it goes empties its queue constantly and
is never cut off.

**The node adds a third bound on the relay link it dials**, and it is an
application-frame bound, not a socket timer: TCP keepalive only asks whether
the far end's *kernel* is alive, so a relay that holds the socket while its
writer is parked answers every probe and looks healthy. Each relay link
records the age of the last frame it received, and once that link has
delivered at least one frame a watchdog closes it — with a log line naming the
relay address and the measured silence — after **60 seconds** without a frame
(`DefaultRelaySilenceTimeout`, 4 × the relay's 15-second keepalive; it is
derived rather than exposed as a flag, so the two constant families cannot
drift apart unnoticed). Four periods stay above the churn a two-period
(30-second) bound would cause and inside the node's 120-second idle read
deadline, so the relay-specific line is the one an operator sees instead of a
silent generic teardown. A link that has **never** delivered a frame is not
judged: a lone validator behind a relay has nobody to hear from, and the idle
deadline remains that link's backstop. The teardown forces a fresh socket,
which is what made the difference in the three-host stall at height 5,794:
restarting the relay committed within seconds because it did exactly that.

**The memory arithmetic, derived rather than asserted.** One connection can
hold, at one instant, at most: its write-queue **payload** budget
(`write-queue-bytes`); its write-queue **entry ring**, at most
`write-queue-frames` entries of 32 bytes each; the single frame in its
writer's hand (≤ `max-frame-bytes`); and the single frame in its reader's
hand (≤ `max-frame-bytes`); the aggregate over the registry is therefore
`max-conns × (write-queue-bytes + write-queue-frames × 32 + 2 × max-frame-bytes)`.
At the defaults (the frame bound is one max-size block plus its envelope, see
`--max-frame-bytes` below):
**32 × (2 MiB + 4096 × 32 B + 2 × 1.0625 MiB) = 32 × 4.25 MiB = 136 MiB**. (Two
earlier claims on this spot were wrong. The first omitted the write-queue
factor entirely: 256 conns could each queue 64 *frames* × 1 MiB = 64 MiB —
**16 GiB**, not the 256 MiB documented — and hold it *indefinitely*, a sink
that never reads having no write deadline to end it. The second omitted the
queue's **per-frame entry cost**, so a 2 MiB byte budget admitted ~2 million
one-byte entries: 8 connections from one source IP measured **231.6 MiB** of
heap and the full registry over **1 GiB**, against a documented 128 MiB, and
`MemoryMax=256M` was 4× too small. This derivation has all three terms, the
frame cap is what bounds the entries structurally, and
`relay.Options.MaxPinnedBytes` computes exactly it from the option fields.)
`--max-conns-per-ip` additionally bounds slots per source prefix — and the
operators it can surprise are the honest ones: a Docker bridge, a LAN or one
home NAT puts every validator behind ONE IPv4 `/24`, so a committee bigger than
8 on one prefix loses the rest at accept, and the node that lost its dial says
EOF (its message now names this cap beside the token; the relay's
`RefusedConns` counter confirms it). The bound is not raised by default because
it is the number of registry slots one host may hold — raise the flag instead,
and TCP
keepalive (`--keepalive`, default 15 seconds) reaps a half-open connection —
a peer that vanished without closing, e.g. a power cut — after the kernel's
unanswered probes, again without the relay looking at any byte. In production
the access policy does not live in the relay's forwarding path at all — run it
behind the shipped unit's `IPAddressDeny=any` / `IPAddressAllow=` filter (the
deploy recipe's §6) and the VPS firewall allowlisting the validator IPs. The
binary itself refuses a wildcard `--addr` with no access token unless
`--external-allowlist` acknowledges an outside allowlist (audit S-16), so an
unauthenticated relay on every interface is a decision the operator states,
never a default. Validators reconnect to a restarted relay with exponential
backoff. Bandwidth is kilobytes per second.

| Flag | Default | Meaning |
|---|---|---|
| `--addr ADDR` | `:7001` | listen address (all interfaces — validators must reach this one). A wildcard address with no `--access-token-file` is refused (exit 2) unless `--external-allowlist` is given (audit S-16) |
| `--external-allowlist` | *off* | acknowledge that a wildcard `--addr` with no token is safe because something outside this process restricts who can reach the port — a cloud security group, a ufw allowlist, or the shipped systemd unit's `IPAddressDeny`/`IPAddressAllow`. Without it that combination exits 2 before a listener exists (audit S-16) |
| `--max-frame-bytes N` | `1114112` | largest frame any connection may send; a larger declared length ends that connection (keep at or above the validators' own frame bound, or the relay severs mid-sized honest traffic). The default is `wire.MaxFrameBytes`: one max-size block (`types.MaxBlockBytes`, 1 MiB) plus 64 KiB for the envelope a message may wrap around it — a certificate at the 255-seat committee ceiling is 36,975 bytes — because a bound equal to the block bound would sever exactly the max-size blocks validators are entitled to propose |
| `--max-conns N` | `32` | maximum simultaneous connections; excess dials are closed at accept and the validator's backoff redials |
| `--max-conns-per-ip N` | `8` | how many of those slots one source **prefix** may hold — the IPv6 `/64` or IPv4 `/24`, IPv4-mapped IPv6 unmapped, masked — so a routed prefix cannot bypass the cap by rotating addresses; a dial from a prefix at its cap is closed at accept. **The consequence for validators behind one NAT, LAN or Docker bridge:** they share one IPv4 `/24`, so they share this budget, and a group of more than 8 loses the extra connections at the door — 2 of 10 validators on one bridge were refused in the 2026-11-06 run. Those validators commit without the refused ones (8 of 10 still reach quorum), so the symptom is *fewer validators than you started*, not a stalled chain. The default is deliberately not raised: the cap is the registry bound one host can hold. Raise it above the number of validators behind that prefix (`--max-conns-per-ip 16` for ten on one bridge), or run one prefix per validator. The node's refusal message names this cap as well as the token, because a refused dial is closed **before** the relay announces the access-token gate, so a node sees only EOF (testrun N-2) |
| `--write-queue-bytes N` | `2097152` | per-connection write-queue budget in **payload bytes** (floored at `--max-frame-bytes`); a full queue drops new frames for that peer instead of blocking the relay, and no single **sender source group** may occupy more than its contention-relative allowance — its equal share of the queue budget (`limit/senders`) once another account holds bytes there, and the whole budget while none does, so a lone sender uses the whole budget, a sharing sender is held to its share, and two connections from one host share one account. The last **64 KiB** of it is reserved for frames of at most **4 KiB** (votes, HELLOs, peer exchange, sync requests, transaction-free proposals) and bulk is capped at `N - 64 KiB`; the writer drains consensus-sized frames first. Residual: a flooder that fills the queue before another sender queues anything can occupy all of it until the write timeout reaps a slow receiver, and a frame queued while a bulk write is already in progress waits for the rest of that write |
| `--write-queue-frames N` | `4096` | per-connection write-queue bound in **frames**: the entry ring, so the queue's per-frame memory is structural (a byte budget alone admits ~2 million one-byte entries). Counted into `relay.Options.MaxPinnedBytes` at 32 bytes each |
| `--write-timeout SECONDS` | `30` | per-connection write deadline, anchored to when the queue became non-empty: the backlog must drain to empty within it, so a never-reading sink **and** a slow-reading one are ended and their queued bytes and entry ring released |
| `--read-timeout SECONDS` | `120` | per-frame read deadline: armed before each frame's header, refreshed at every completed frame (an actively sending peer is never cut off); expiry ends the connection and releases its registry slot |
| `--keepalive SECONDS` | `15` | TCP keepalive probe period for every accepted connection; a half-open connection is reaped by the kernel after unanswered probes |
| `--access-timeout SECONDS` | `5` | how long an accepted connection may take to answer the `--access-token-file` challenge before it is closed and its slot released (audit N-7); an honest client answers immediately, and a socket silent for this long is a scanner |

Ctrl-C (or, on Unix, SIGTERM) stops the listener, closes every connection and
joins every goroutine before the process exits. Same as the node command: one
cancellation channel serves both signals, so Windows' Ctrl-C reaches the same
graceful drain.

### `b10coin version` and `b10coin help`

`version` prints the build identity — the software version, the VCS revision
the binary was built from and whether the tree was modified, e.g.
`0.1.0 rev ded04c891698 (clean)` (audit S-10). That is the SAME token the node
prints on its first line at startup, so two Pis can be compared by diffing one
line; a build that carries no VCS information says `rev unknown (built without
VCS information)` rather than printing an empty field. `version --short` prints
only `0.1.0`, which is what `scripts/build-release.sh` names the artifacts
with. `help`, `-h` and `--help` print the usage text.

## The faucet

M2 adds the faucet — a distribution mechanism — and keeps the promise about
what that mechanism is worth. **This is still a valueless testnet: every coin
the faucet pays is worthless test currency, and there is no sale and no
mainnet.** The faucet itself is governed by the design's no-premine rule: it
is an account derived from the genesis hash, so no private key can spend from
it. Coins enter circulation only through the protocol's claim rule, paid out
of protocol emission.

### The puzzle

A claim transaction carries `(pubkey, epoch, pow_nonce)` and is valid only if
its proof-of-work digest — `Argon2id(pubkey ‖ epoch ‖ pow_nonce)` under the
salt `"b10coin-faucet-pow"`, read big-endian — is strictly below the chain's
32-byte difficulty target. Argon2id is memory-hard, so GPUs and ASICs buy
almost nothing over commodity hardware; the difficulty is chosen so a
Raspberry Pi 4 completes a puzzle in seconds rather than minutes.

**PoW here is a rate limiter, not consensus.** No block is ever produced by
mining: validators (a consensus committee since M3 — one signer in the devnet
fixture, with staked rotation from M5) produce blocks without solving
anything. The puzzle's only job is to throttle how fast one key can drain the
faucet.

The parameters are per-chain genesis parameters, recorded in
`genesis/devnet.json` and `genesis/testnet.json`:

| | Argon2id tuning | Difficulty target |
|---|---|---|
| devnet (fixture) | 64 KiB × 1 iteration × 1 lane | `0x7f` followed by 31 `0xff` bytes — a handful of attempts, so tests and CI stay fast |
| testnet (re-derived) | 8 MiB × 1 iteration × 1 lane | `0x0f` followed by 31 `0xff` bytes — ~16 expected attempts per solve |

The testnet tuning is **derived, not asserted**: the spec's original 64 MiB × 3
pairing was sized for the *claimer*, but validators pay *per claim per block*,
and a block may carry `max_claims_per_block` claims (below), so the worst-case
block costs `8 × per-eval` time. On the spec's Raspberry Pi 4 reference
(≈3 s for 64 MiB × 3 ≈ 15.6 ms per MiB·pass), 8 MiB × 1 lands at ≈0.125 s per
eval: a claimer solves in ≈2.0 s and the worst-case block verifies in ≈1.0 s —
half the 2,000 ms block interval. The trade-off is stated rather than hidden:
8 MiB buys less GPU asymmetry than the spec's 64 MiB would have, but the
puzzle's job here is a per-key rate limit (with the per-epoch marker and the
per-block bound behind it), not mining resistance. The full arithmetic is
recorded in the
`Testnet` constructor's comment, and the tuning, target and bound must be
re-measured together on real hardware before any public testnet opens.

### The emission schedule

- The base unit is the **spark**; `1 b10 = 10⁸ sparks`.
- The reward starts at **0.5 b10 per block** (50,000,000 sparks), paid into
  the faucet account — height 0's genesis mint comes from the same formula.
- It **halves every 21,000,000 blocks** (≈1.33 years at 2 s blocks) and
  reaches zero at halving 26 — emission ends after ≈34.6 years of 2 s blocks.
  A transfer must then pay the chain's minimum **fee**, a signed field of the
  transaction body (`params.min_fee_sparks`, 1 spark on both shipped chains);
  the fee is **burned** today, because the protocol has no proposer-reward
  rule yet, so "runs on fees only" describes the schedule, not a distribution
  rule the code already implements.
- The **supply cap is 21,000,000 b10** (2.1 × 10¹⁵ sparks).
  The cap governs the real chain's EMISSION; it is not enforced against a
  premine, and the devnet fixture deliberately exceeds it: `genesis.Devnet`
  funds 1,000,000 b10 of test accounts on top of the realized series, and
  `Validate` has no premine-plus-emission rule (audit S-16). Testnet has no
  premine, and a committee file cannot mint a **spendable** spark: its seats'
  powers are unfunded genesis bonds, and unbonding one destroys the power
  instead of releasing it (audit ST-3).
- The **realized series lands at 20,999,997.48 b10** (2,099,999,748,000,000
  sparks): each halving's shift truncates, losing 252,000,000 sparks (2.52 b10)
  in total. The series therefore falls **2.52 b10 short of the cap** — and it
  can **never exceed the cap**. The cap is a maximum, never a target; the
  shortfall is integer truncation by design, not a bug, and no code path mints
  the difference.

### The anti-farming rule

**One claim per key per epoch.** A paid claim commits an epoch marker
(`ClaimedEpoch`) into the claimant's account as consensus state — it is part
of the state root — and the rule refuses any claim whose marker is not
strictly older than the claim's epoch. A second claim from the same key in the
same epoch is refused even when it is solved and signed exactly like the
first (the default `devnet` run proves this live; see the acceptance output
above). Epochs are 1-based and last 1,000 blocks on devnet and 10,000 on
testnet.

The claim amount is a genesis parameter: the devnet fixture claims **1 b10**
so a short devnet run can fund a claim from emission, and testnet keeps the
spec's **100 b10** (see [Genesis configurations](#genesis-configurations)).
The honest trade-off stands: a determined attacker with many keys is
rate-limited by the puzzle, not prevented — that is what the spec accepted
when it chose a faucet over a premine.

### The per-block claim bound

**A block may carry at most `max_claims_per_block` faucet claims (8 on both
shipped chains). Carrying more makes the block invalid — not merely slow.**
This is a consensus rule, enforced by `state.ApplyBlock` **before any puzzle
is verified**, because of two facts it cannot escape:

- **Validating a claim is expensive per claim.** Every claim in a block costs
  every validator one full Argon2id evaluation — the puzzle's worst case is
  what a validator pays for every block it checks.
- **A block is attacker-chosen input.** `types.MaxTxsPerBlock` allows 10,000
  transactions in a block, and each claim's puzzle must be evaluated before
  that claim can be accepted *or rejected*, so without a bound one malicious
  proposer could pack a block with claims and set every validator's cost by
  the claim count alone — ~10,000 full Argon2id evaluations, about 21 minutes
  of Argon2id work at the testnet tuning, to decide one block. That block
  cannot exist: carrying more than 8 claims makes it invalid, and
  `state.ApplyBlock` rejects it on the count before the first puzzle is
  evaluated, so every validator pays at most 8 evaluations for any block,
  whatever a proposer packs into its bytes.

The bound and the testnet puzzle tuning are derived together so the
worst-case block fits inside a small multiple of the 2,000 ms block interval
(see the table above and the `Testnet` constructor's comment). One scope
note so the two layers are never confused: the mempool's own
`MaxFaucetClaimsPerBlock` — equal to the genesis bound by a pinning test —
protects **the local node only**. It stops this node's pool from assembling
a block the chain would have to reject; it does not protect the chain,
because the pool is local policy. The genesis parameter is what makes the
count a rule every validator enforces, identically.

## Consensus

M3 ships the consensus the design picked from the start: a Tendermint-style
BFT round, run by every validator for every height over the real chain
machinery — proposals, prevotes and precommits are signed, verified and
tallied messages, and a block is committed exactly when the tally says so.
**This is still a valueless testnet: consensus makes the toy chain correct,
not valuable, and there is no sale and no mainnet.**

A round has four phases — **propose → prevote → precommit → commit**. The
proposer for each (height, round) is drawn weighted by voting power and seeded
by `(height, round, parent hash)`, so every validator computes the same
proposer without communication; a round that produces no decision times out
into the next round, with slightly longer timeouts.

**The timeout ladder is unbounded, and an operator should understand the
cost.** A round that cannot decide is given `base + round × step` — one step
longer per round, with no cap. Removing the cap is what lets a *round
divergence* close at all: a capped ladder is flat past the cap, so every
validator leaves one round per timeout and the gap between two validators'
rounds becomes invariant — a permanent park, not merely a slow recovery. The
price is that recovery scales with how far apart the live rounds are. At the
default 200 ms base and 100 ms step, a one-round gap closes in about 2 s,
three rounds in about 150 s and five rounds in about 8 min (ten rounds is
about 42 min; a hundred, about 26 days). On three Raspberry Pis, then, a long
outage that leaves one live seat a round ahead can hold the chain effectively
down for many minutes, and a deep divergence for days — this is a **liveness**
limit worth knowing, not a safety one (two conflicting blocks still cannot
commit at one height, and a validator that has fallen behind in *height*
rather than in round still catches up through BLOCK_SYNC). The measured
numbers and the choice of the linear ladder over the slower sub-linear
alternatives are recorded in `internal/consensus/driver.go`.

**A majority attestation closes that gap in one step (v0.1.9).** Waiting for the
ladder is the fallback, not the only closer. Every timeout also consults the
signed rounds this validator has already seen: when members holding **strictly
more than half the total power** have signed at a later round, no round this
validator can reach holds a completable quorum, so waiting cannot help and the
engine jumps — the whole gap, in one timeout. Anything weaker keeps the old
bounded stride (16 rounds per timeout, and since each step's deadline grows
with the round, catch-up was quadratic in the gap): a sub-majority coalition,
or one buggy member, still cannot move a validator to a round the committee
might not be in. A `MaxUint32` target is clamped to `MaxUint32-1`, because the
wrap guard returns silently there and a jump to it would eject the validator
from the height rather than resync it.

The case that produced the change: on 2026-11-28 a seat restarted at round 0
while two survivors ran on at round ~378 — 16 rounds per timeout, eight
minutes, no catch-up, chain halted until the seat was restarted by hand. On
0.1.9 that state resolves in one timeout. The three-seat fixture is the shape
where this matters most: with quorum equal to the whole committee, one member's
attestation already clears the jump bar, so the difference between "bounded
stride" and "jump the gap" is the difference between an outage and a resync.

**A rolling restart is the everyday way to meet that limit.** Restarting a
committee's validators one at a time leaves their rounds apart, and only the
ladder closes the gap. In the 2026-10-30 Docker re-run a four-seat chain with
one seat without a node sat at one head for 4 to 6.5 minutes after a rolling
restart — twice — and recovered only once the nodes were restarted together.
Recovery depends on the round the divergence reaches, not only on the gap:
measured on the constructed three-of-four state (one live seat ahead), a
one-round gap starting at round 40 commits after about 13 s and a five-round
gap after about 27 minutes, both slower than the same gaps starting near round
16. The gap comes from the restart itself: a restarted node resumes at the
round it had reached before it stopped, behind a committee that kept climbing,
and the jump that would pull it forward needs 2 of the 4 seats ahead — if the
next node is already stopping, only one is. So restart the members within one
block time of each other, or one at a time **waiting for the chain to advance
before stopping the next**, or expect the wait; [`scripts/deploy/README.md`](scripts/deploy/README.md#6-the-systemd-units-what-runs-after-the-first-contact-test)
has the operator's version. The same divergence explains a slow **first**
start: a ten-validator committee brought up one container at a time, a few
seconds apart, sat at height 0 for about 53 s (rounds 16–34) in the 2026-11-06
Docker run before the ladder closed it — no block was lost, because none had
been produced yet. Start the members together, or wait for the chain to
advance before starting the next. A node now says so, once per height, when a
height has been undecided for **eight rounds *and* 30 seconds** of its own
clock — two shapes, because they mean different things and have different
fixes:

- **while the seats it can reach hold a quorum:** `b10coin: no block for N
  rounds at height H (round R, step S): quorum reachable with P of T power
  (quorum Q), yet nothing commits; peers=…; tallies …` — the per-round vote
  tallies and the peers it sees;
- **when they do not:** `… and the quorum is UNREACHABLE: this node can reach P
  of T power and the quorum is Q … the committee for height H+1 DOES derive (S
  seats), so the cause is not a missing derivation: it is seats with no node
  behind them … the K seat(s) it hears nothing from are K[seatN power=X, …]` —
  the seats an operator has to go and start, named with the power they hold.

The second line is what makes a **permanent** halt diagnosable: two bonded keys
with no nodes behind them (above) leave a state that no round, restart or wait
can clear, because the `Unbond` that would free a seat can only travel in a
block this height refuses. It is also distinct from the third shape, a height
whose next committee cannot be derived at all: that one prints the derivation
failure and **no** quorum, because a power figure measured against any other set
would be wrong.

Thirty seconds is the point of the time threshold: eight rounds alone pass in
about 4 s at the shipped ladder (200 ms base + 100 ms step), so the line used to
fire on seconds-long hiccups — 40 lines in four bursts during normal ten-seat
running and 20 during the documented one-at-a-time restart, whose longest gap was
8.4 s — while a stall that matters holds for minutes. It also does not fire on a
node that is **merely catching up**: a fresh peer announcing a height above ours
means there are certified blocks still to fetch, which is not a stall. Peers are
named by their **genesis seat** (`seat0`, `seat1`, … — the `--index` name and the
transport's `vN`), not by their position in the committee at that height: the
stake-then-key derivation reorders that committee at every boundary, so an
index-based list renames the same node at every epoch.

**That stall and the 3-seat stall are two different faults, and the difference
is worth keeping straight.** The 3-seat one (fixed by `5af2174`, pinned in
`internal/consensus/future_proposal_test.go`) was an ENGINE fault: a proposal
for a round the engine had not entered yet arrived one round early and was
dropped, so a restarted validator could never prevote the block the survivors
were locked on; buffering the early proposal closed it, and 50 Docker cycles
afterwards saw zero stalls. The 4-seat one is not that and does not involve a
lost frame at all: it is **round divergence among exactly-quorum live seats** —
every live seat is in a different round, so no round can gather a quorum, and
nothing is dropped. Two closers exist and only one can act: the round-resync
jump requires `total − quorum + 1` of the power to be ahead (2 on a four-seat
committee), which one ahead seat cannot supply, so the **timeout ladder** is
the whole recovery — which is why the wait grows with the round the divergence
starts at. The networked Docker evidence is the re-run report; the mechanism is
covered deterministically by
`internal/simnet/round_divergence_test.go`, which constructs 4, 5 and 6 seats
with one seat powered off (live power exactly the quorum), sets one live seat a
few rounds ahead through the durable round record, and asserts the chain
finalises again on one history. It is not a wall-clock reproduction of the
4-to-6-minute stall and does not claim to be: an in-process restart is instant.

Three rules carry the safety, and all three are about the arithmetic of
distrust:

- **A quorum is two thirds of TOTAL voting power — not of online power.**
  Committing (and every unlock, below) needs strictly more than two thirds of
  the power the committee held at genesis. Taking validators offline therefore
  makes committing *harder*, never easier: with four equal validators, three
  must agree, and two cannot. An attacker who silences a third of the set
  lowers nothing — the bar stays pinned to the full committee, offline
  members included.
- **A validator that precommits is locked — and the lock survives a restart.**
  Precommitting block B at height h is a promise: from then on the validator
  prevotes only B (or nothing) at that height. It will not — cannot, within
  the protocol — help commit a conflicting block at the same height, which is
  why two conflicting blocks cannot each collect a quorum unless more than a
  third of the power breaks its promise. The promise is not just memory: it is
  written to the crash-tolerant store the moment the lock moves (before the
  precommit that records it is signed or shipped), and a validator that
  crashes mid-height and restarts re-enters that height still locked, refusing
  a conflicting block exactly as before. A corrupt lock record fails the node
  loudly at startup rather than degrading to "unlocked" — silently re-entering
  unlocked is precisely the unsafe direction. This is what makes the promise
  unconditional: a locked validator stays locked whether or not it restarts.
- **A locked validator unlocks only on evidence.** The one way out is a
  proposal for a conflicting block at a strictly later round that CARRIES its
  proof: a justification of quorum prevotes — verified signatures, counted
  once per validator — showing that block in fact reached two thirds at an
  earlier round. A bare claim that "we moved on" is not evidence; a proposal
  whose claimed justification has no prevotes behind it is refused outright,
  not even nil-prevoted.

Since M5 the committee is **derived from stake**, not fixed at genesis: the top
`committee_size` bonds by bonded stake, ties broken by public-key bytes, with
each seat's power capped at one quarter of the seated total (applied in fixed
point passes; committees below four seats run under a 1/1 cap, because no
quarter share is satisfiable there). The set changes **only at an epoch
boundary**: consensus for height `h` uses the committee of epoch
`h/epoch_blocks`, derived from the state committed at `e*epoch_blocks − 1`, so
a bond applied mid-epoch cannot move the set judging that epoch. Genesis seats
are bonded by the genesis hash — a committee file's `power` *is* the seat's
bond, not a balance — which is why height 0 carries stake no account funded.
See [Staking](#staking) for the admission path and its funding limit.

**How this is verified.** The `devnet --validators 4 --blocks 100` acceptance
command above is the milestone's own check — four validators, one history, or
the run fails. Behind it sit eight seeded scenarios in `internal/simnet` (the
design's verification plan named six; the harness adds a precommit-equivocation
arm and a loss-and-reorder run), every one driven from a fixed seed over a
clock-free simulated network, so a failure replays exactly: the 1,000-block
happy path; one validator powered off while the chain advances at exactly the
two-thirds bar; two offline — below two thirds — so the chain stalls without
forking; a partition healed with the isolated validator PULLING the missed
certified blocks (BLOCK_SYNC), rejoining the committee and holding the
majority's exact history at every height; a Byzantine validator equivocating on
prevotes, and another on precommits, while the committee still agrees; a
mid-epoch restart whose replayed state root matches its peers'; and a lossy,
reordering network that recovers through catch-up. Since M4 a validator that
falls behind can catch up, so a lost proposal is recoverable rather than a
permanent park — which is exactly what lets the loss/reorder scenario assert
liveness. The persisted lock's own limits are recorded here rather than hidden:
the restart-time refusal is exercised with in-order delivery; the justification
gate's unlock path is unreachable from any shipped driver — honest proposals
never carry a polka for a conflicting block, so in production the gate is
refusal-only and the unlock-on-evidence half is exercised by tests alone; and
the seeded scenarios submit no transactions, so the claim bound's motivating
threat (a proposer stuffing a block with heavy faucet claims) is not exercised
through consensus. None of these are defects in what the milestones built; they
are the boundary of what they claim.

## Staking

**Stake is locked state, not a balance.** A bond is a record
`(validator, amount, height)` in committed state, separate from the account's
spendable balance. `Unbond` moves the amount into an unbonding record with
`release_height` = **the epoch boundary at or after**
`height + unbonding_epochs × epoch_blocks`; between those heights the coins are
**neither spendable nor counted in the committee**, which is what makes the
cooldown an economic delay rather than a formality. Rounding up is what binds the
record count: an epoch's unbonds share one record, and records that have already
matured are collapsed, so an address holds at most `unbonding_epochs + 2` records
however many unbonds it sends, instead of one per block. The cost is stated
plainly: a release is never earlier than the cooldown, and it can be later by up
to one epoch minus a block (the time from a mid-epoch unbond to the next
boundary). An unbond whose cooldown ends exactly on a boundary does not move.
`Withdraw` releases every record at or below the current height, exactly once.
The stake transitions move value between the three terms; the only value that
leaves is a `Bond`'s fee, burned exactly as a transfer's is, and emission and
faucet claims are chain-level. One exception, and it is the genesis seat: an
`Unbond` of a genesis bond destroys that bond's unfunded part rather than
recording it (`Bond.Unfunded`, audit ST-3), so a genesis grant never becomes
spendable and the sum falls by exactly what the genesis created. **The operator's
own coins leave first** (audit C-1): an exit consumes the funded part of the bond
before it reaches the grant, so a genesis seat that was topped up with `stake`
returns those sparks through an ordinary partial exit — and keeps its seat if the
remainder clears `MIN_STAKE` — while the grant is destroyed only once the exit
goes past them. The total a bond can ever return is still exactly the funded
sparks bonded into it; what changed is whose coins leave first, so an operator
does not lose their money because they also received a grant. **The order is a
consensus rule, not a presentation detail**: it changes the post-state of any
exit from a bond holding both a grant and a top-up, so C-1 is a hard fork with
no in-band marker (no header carries a rule version). A chain that applied such
an exit under the old order diverges on replay, and `Chain.Open` now names the
C-1 rule change instead of reporting the log as corrupt; the deploy README's
hard-fork callout carries the same warning. The fixtures cannot see this
because their genesis seats are pure grants.

**A bond is a seat, and the seat changes only at a boundary.** The committee is
the top `committee_size` bonds by stake, ties broken by public-key bytes, with
the one-quarter power cap applied after selection. Consensus for height `h`
uses the committee of epoch `h/epoch_blocks`, derived from the state committed
at `e*epoch_blocks − 1`, so a bond applied at height `h` is considered at the
next boundary and never mid-epoch. Genesis seats are bonded by the genesis
hash: a committee file's `power` **is** that seat's bond — an unfunded one, so
it seats a vote and cannot be withdrawn (see the funding section below).

**A bond is at least `MIN_STAKE` or it is not a bond.** Both transitions enforce
the floor: `Bond` judges the *resulting* bond, and `Unbond` accepts a remainder
of exactly zero or at least `MIN_STAKE` — a partial exit that would leave a
positive bond under the floor is refused. That rule is a state invariant, not
CLI politeness: any positive bond is a committee candidate, and the cap's fixed
point equalises small seats with large ones, so a one-spark bond would be a
one-spark **seat** carrying a full seat's power. Bond `MIN_STAKE`, unbond all but
one spark, and three such seats hold three quarters of a four-seat committee —
the vector is pinned in `internal/state/committee_test.go`. The carve-out is for
a bond **already** below the floor, which a genesis seat on the devnet and
simnet fixtures is (their validators carry `power: 1`): such a seat may exit,
and only in full — exactly what the M5 rotation fixture does. The operator-facing
path cannot create one: a committee file's `power` must be at least `MIN_STAKE`.

**The cap is per key, not per operator.** Each seated key's power is capped at a
quarter of the seated total, so on a committee of four or more seats no single
key can hold more than 25% — and bonding far above the floor on one key buys no
larger share than the cap allows. The cap does not merge keys: `k` keys that
each hold the floor buy `k` seats, and on `N` equal-stake seats each holds `1/N`,
so `k` colluding keys hold `k/N` of the committee's power. A seat therefore
costs `MIN_STAKE` per key, and the count of keys — not only the stake behind
each — is what the committee measures.

That has a second consequence the whale side does not show. Because the cap is a
FIXED POINT over the seated total, a dominant seat is not merely capped at 25%:
it is dragged DOWN toward the others' power — on a four-seat committee all the
way to it. One 10,000 b10 seat and three 1,000 b10 seats converge to four seats
of one quarter each, so the three floor seats outvote the whale 3/4 to 1/4 and
can commit alone; a seat costs `MIN_STAKE` flat, and on a small or unfilled
committee a handful of floor seats is the cheapest route to a supermajority. The
Nakamoto series the acceptance run prints is computed from these CAPPED powers,
so it describes the committee's composition — how many keys must collude — and
it overstates how distributed the stake is. This is §6.3's rule implemented
exactly, documented here rather than changed: capping against the uncapped total
stake, or a minimum power-per-seat ratio, would be a protocol change (see the
plan's proposal).

**There is no slashing, and a leaving seat keeps its seat until the boundary.**
No code path confiscates or reduces a bond. A validator that equivocates, signs
conflicting blocks, or simply goes offline loses **no stake**: the certificate
gate and the tally refuse its blocks and votes, so it stops contributing, and
that is the whole penalty. The only economic cost of leaving is the two-epoch
cooldown, during which the coins are neither spendable nor counted. This is a
documented scope decision, not an omission — slashing needs fault evidence every
node can verify, a proof format, and a rule for what a proven fault forfeits,
which is a protocol change — and it is also stated in `SECURITY.md`. The same
fixed-boundary rule has a second consequence: the committee for epoch `e` is
derived from the state committed at `e × epoch_blocks − 1` and **memoised**, so a
validator that submits `Unbond` mid-epoch remains a seated voter, with the power
it held at that boundary and with **nothing bonded behind it**, until the next
boundary. It cannot be punished for the epoch it is still serving, and it cannot
be replaced early; it simply leaves at the boundary, where the liveness rules
above decide whether the remaining reachable seats can still commit.

**The verbs** are `stake`, `unstake` and `withdraw` (see
[The CLI](#the-cli)). They are ordinary signed transactions — same signature,
same genesis-hash binding, same fee rule, same `/tx` admission as a transfer.
The state machine, not the verb, is the authority: the verb only refuses early,
with a readable reason, what the node would refuse at execution.

**Where `MIN_STAKE` comes from — the honest answer.** `MIN_STAKE` is 1,000 b10
(10^11 sparks), and the only in-protocol funding path is the faucet: **one claim
per key per epoch**, at most **8 claims per block**, funded by emission at
**0.5 b10 per block**. The binding constraint is the faucet's balance, not the
per-key rule:

- **2,002 blocks of emission** produce 1,001 b10 (2,002 × 0.5), which pays
  1,001 claims of 1 b10 each; the extra b10 over the 1,000-b10 floor covers the
  transfer fees;
- the claims themselves are cheap: 1,001 claims at 8 per block is **126 blocks**
  (⌈1,001 ÷ 8⌉), and on the testnet parameters 11 claims of 100 b10 is
  **2 blocks**;
- each of the 1,001 claimed balances must then be transferred to one address,
  and every transfer burns a 1-spark fee: 1,001 × (10^8 − 1) =
  **100,099,998,999 sparks**, which clears 10^11. A block carries up to 10,000
  transactions, so the transfers fit in **one block** and can be interleaved
  with the claims.

| Chain parameters | Claim | Claims + transfers to net 1,000 b10 | Faucet emission | At 2 s blocks |
|---|---|---|---|---|
| devnet, **and any operator committee file** (the file keeps the devnet fixture parameters) | 1 b10 | 1,001 claims + 1,001 transfers (1,001 claimant keys) | 2,002 blocks | ~67 min |
| testnet (compiled in, but it names no validators — no chain runs on it) | 100 b10 | 11 claims + 11 transfers (11 claimant keys) | 2,200 blocks | ~73 min |

The wall-clock column is an illustration at 2 s blocks, the single-node
producer's default. **A consensus committee is not paced by
`block_time_ms`**: that parameter is the spec's target and the basis of the
Argon2 budget, while the driver's cadence is the round protocol's (a timeout is
the failure path, not the rhythm). Measure it on the chain you care about —
two `/status` readings a minute apart give blocks/second — and divide the block
count by it. A faster committee shortens the wait; it does not loosen
the one-claim-per-key-per-epoch rule.

> **Correction (audit RT-2).** This table used to divide 1,000 claims by the
> one-claim-per-key rule and report 1,000 epochs = 1,000,000 blocks ≈ 23 days.
> That was wrong by a factor of about 500 on the fee-adjusted path in this
> section. The rule is per **key** per epoch, so a thousand-odd distinct keys
> claim inside one epoch, and the 8-per-block bound plus the faucet's
> 0.5 b10/block emission — not the epoch length — set the real floor. The shipped CLI can now walk this path
> with `claim --key` and `send`; the numbers above are what the *protocol*
> allows, which is what a reader sizing a deployment needs.

The figures are the protocol's arithmetic, and since M6 the shipped CLI can
walk it: `claim --key PATH` signs a claim for a key file the operator holds, and
`send` transfers the balance to one address. It is **1,001 claims and 1,001
transfers** — about **2,002 blocks of emission, roughly 67 minutes** at 2 s
blocks — and the walkthrough deliberately takes one claim and one send instead.
M6 makes the path exist; it does not make it short. What also exists, stated so
it is not mistaken for the path:

- The **devnet fixture** premines one account — `b10coin-devnet-faucet-tester`,
  returned by `genesis.DevAccountKey(0)` — with 1,000,000 b10 (1,000×
  `MIN_STAKE`). Its private key is public by design (`deterministicKey`), no
  CLI verb turns it into a key file, and it must never be used on a shared
  chain. It is what the M5 end-to-end run below used, with a hand-built key
  file, and that is **verification, not a shipped funding path**.
- A **genesis bond**: a committee file's `power` is its seat's bond and must be
  at least `MIN_STAKE` (the loader refuses less), so a genesis seat holds voting
  power without any balance. It is **unfunded and not withdrawable** (audit
  ST-3): no account paid for it, `unstake` leaves the committee and **destroys**
  the power rather than recording it, and `withdraw` pays nothing for it.
  `unstake` and `withdraw` are still exercisable with a zero balance (an exit is
  free by consensus rule) — there is simply no money to release. A seat is a
  grant of a vote in the federated era, not a premine: what a genesis operator
  can withdraw is only what it funds itself through `stake`, which is recorded
  as a funded bond and released like any other after one cooldown. A chain
  therefore starts with `power` sparks of voting power outside
  `TotalSupplySparks` and **zero withdrawable sparks** from genesis.

**The operational consequence, for anyone deploying the recipe.** Genesis seats
are at least `MIN_STAKE` each, and a newcomer that bonds at least the floor is
ranked against them by stake, ties by key bytes — so with
`committee_size == len(validators)` (the default) admission means eviction of
one genesis seat. Give the file a spare seat (`committee_size` above the list,
as the shipped example does) and a newcomer is seated beside them instead.

If the key that bonds is **not** the key a running validator signs with, the new
seat has no node behind it. What that costs depends on the committee size, and
the honest answer is not "the chain stops" (audit M-3): the power cap and the
quorum threshold decide it.

- **Three seats: the chain stops at the boundary.** Below four seats the power
  cap is 1/1 — no cap — so one seat may hold almost all of the power, and quorum
  is *strictly more* than two thirds of the total. Two live seats out of three
  therefore hold at most 2/3, which is exactly one spark short of quorum when all
  three bonds are `MIN_STAKE` (`quorumFor(3·MIN_STAKE) = 2·MIN_STAKE + 1`), and
  far less when the dead seat is a whale bond against one-spark fixture seats.
  Nothing can commit; the chain halts at the epoch boundary.
- **Four or more seats, ONE silent seat: the chain keeps committing.** At four
  seats the one-quarter cap applies, so no seat holds more than 1/4 of the total
  power: dropping the one seat that has no signer leaves **at least 3/4 of the
  power**, which is above the 2/3 threshold whatever the seat sizes are. At four
  equal seats that is exactly 3 of 4 power (`quorumFor(4) = 3`, and three seats
  hold 3/4 > 2/3). Only the node that lost its seat stops voting: it keeps its
  links and can still adopt certified blocks, but it can no longer propose or
  vote, and nothing waits for it.
- **TWO silent seats are NOT safe, and the old rule here was wrong.** It said
  two silent seats are tolerated from `N >= 7`, which counts *seats* as if they
  carried equal power: `(N-2)/N > 2/3` needs `N >= 7` only when every seat holds
  the same share. **The cap makes seats unequal by construction** — it clamps a
  large bond down to a quarter of the seated total — so the power test, not the
  seat count, is the one that decides: the live share must exceed two thirds of
  the total, and two seats pinned at the cap hold half of it between them. That
  half is below two thirds at **every** N. The 2026-11-06 Docker run measured it:
  on a ten-seat fixture chain, two keys bonded 10^11 each with no node behind
  either. The cap's fixed point is 4 + 4 of a 16 total against the eight power-1
  fixture seats (`quorumFor(16) = 11`), so eight of sixteen power stayed live
  and the chain halted at the boundary — for over nine minutes, with no
transaction able to free the seats. With ONE such bond the same chain runs at
**exactly** quorum: the fixed point is 3 + 9 of 12, `quorumFor(12) = 9`, and
  nine live seats supply 9 — one further failure anywhere below is fatal. A
  chain in that state now says so in its own log line (see
  [Consensus](#consensus)); it does not fix it.

Either way the seat is wasted, and the deployment is one further failure from a
stall — so stake only with the key whose node will run as that validator, and
keep every genesis key's node running. The three-seat recipe halts; a
four-or-more-seat recipe loses one seat's worth of safety margin and keeps
finalising, and loses finality outright if a second seat goes silent while both
of them sit at the cap.

**The end-to-end run behind these claims** (one process, a devnet-parameter
chain, the fixture key file described above): `stake --amount 1000` submitted a
`Bond` that a block applied (bonded 10^11 sparks, nonce 1, balance down by the
bond and the 1-spark fee); the seat changed at the epoch boundary; `unstake`
submitted an `Unbond` (fee 0) of a **funded** bond, which created an unbonding
record with a **release height** two epochs later, rounded up to the epoch
boundary (audit ST-4); coins were unspendable until that height;
`withdraw` submitted a `Withdraw` (fee 0) that returned them to the spendable
balance. Every one of the three was admitted through `POST /tx` and appears in
a block as an ordinary transaction, with the same signature binding a transfer
has; a bond signed for another chain's genesis hash is refused there.

## Post-quantum accounts (SHRINCS)

b10coin's original accounts, addresses, validator seats and consensus
signatures are Ed25519, which a sufficiently large quantum computer can break.
The linked note [`anthropics/crypto-notes`](https://github.com/anthropics/crypto-notes),
note 000011 *Notes on a design for a Bitcoin cryptography upgrade*, argues that
protection against that future has to be an ordinary, spendable output from the
first day — a backup that only exists after a migration is announced is too
late, and a backup leaf must be usable without anyone's help. It builds that
leaf from SHRINCS, a SHA-256-only signature scheme, and lists the pitfalls of
its stateful signing mode (chapter 13) and the value of independent test
vectors (chapter 14).

This implementation adapts those ideas into an **opt-in post-quantum account**
for b10coin. It is new account functionality, not a change to Ed25519 accounts:
every existing key, transaction, address and state root is untouched.

```text
$ b10coin keygen --scheme shrincs --out pq.key
key file     pq.key (owner-only 0600; regenerate elsewhere, never over this one)
scheme       shrincs (SHRINCS 0.2.0, stateless; signature size 5777 bytes)
public key   396047137d5c70c669521038fe0ed8a0c218798a0ea05f438e0103f2e170dc0559de1aa7e655ee0ed8d7cfd32ffc3616
account      b10r7gebpfivmtq2eiymkeozio3sa4zexiebuzcjky

$ b10coin claim --node http://127.0.0.1:8645 --key pq.key --yes   # or receive from any account
$ b10coin send  --node http://127.0.0.1:8645 --key pq.key --to <b10 address> --amount 0.5 --yes
```

### What an account is

- **Key and address format.** A SHRINCS public key is 48 bytes: `pk_seed |
  sl_root | sf_root`, where `sl_root` is the stateless (SLH-DSA-style) root and
  `sf_root` is the stateful FXMSS root. The parameters target a 128-bit
  security level (`n = 16`, `d = 5`, `h' = 9`, `a = 13`, `k = 10`, `w = 16`).
  The address is still the 20-byte
  `BLAKE3("b10coin-address" || public_key)` used everywhere, so it renders as
  an ordinary checksummed `b10…` address and can receive from any wallet.
- **Wire format.** There is no new transaction type. `Tx.PubKey` carries the 48
  bytes and `Tx.Sig` carries a 5,777-byte stateless SHRINCS signature (first
  byte `0xff`, the stateless tree height). The encoding already uses
  variable-length byte strings, so `Tx.Encode`/`DecodeTx` and the 1 MiB block
  budget carry it unchanged.
- **Which verifier runs.** `Tx.VerifySignature` selects the scheme by public
  key length: 32 bytes is Ed25519 exactly as before; 48 bytes is SHRINCS. Any
  other length is `ErrBadSignature` before cryptographic work. A SHRINCS
  transaction is signed over the same `SigningHash(genesisHash)` as Ed25519
  (so it is bound to the transaction body, type, fee, nonce and chain), under
  the SHRINCS context string `b10coin-shrincs-tx-v1`. Signatures are
  deterministic (stateless `opt_rand = pk_seed`), so one body still has one
  transaction ID, as `Tx.ID`'s deduplication argument requires.
- **Only the stateless mode is valid on chain.** `VerifyStateless` rejects a
  stateful SHRINCS signature even though `shrincs.Verify` accepts it. A
  stateful leaf is safe only while its signer never reuses its counter;
  nothing in a transaction can prove that, and a few signatures under one leaf
  reveal enough WOTS links to forge. Account keys therefore never use the
  stateful tree; the key file's `sf_root` exists because the public-key format
  commits to it. The library exposes the stateful mode only for the published
  vectors and research use.
- **Key-file checks.** A SHRINCS key file holds an 82-byte secret key (`seed |
  sl_root | structure | sf_root`). `LoadAny` recomputes all 82 bytes from the
  48-byte seed and the smallest balanced depth-1 tree, and compares both the
  secret and recorded public keys. A supplied root that does not derive from
  the seed is refused ([the note's "half a key" pitfall](https://github.com/anthropics/crypto-notes/tree/main/notes/000011-bitcoin-upgrade)),
  and a post-quantum key handed to the validator-only `keystore.Load` fails
  with `ErrWrongScheme`.
- **The same `submit` envelope.** `send`, `balance`, `history` and `claim
  --key` work with either key scheme. `submit` prints the transaction first,
  enforces the fee ceiling and confirmation before signing, and signs the same
  decoded bytes with `keystore.Key.SignTxHash`; for SHRINCS that is a
  deterministic stateless signature, for Ed25519 it is byte-identical to
  before. `POST /tx`'s body limit moved from 4 KiB to 64 KiB so the ~11.8 KiB
  hex body of a SHRINCS transfer is not refused with 413 (audit O-8's
  one-request bound still applies, far below the old 1 MiB).

### Limits, stated plainly

- **A post-quantum account cannot bond or be a validator seat in this
  version.** `TxBond` seats `tx.PubKey` in the committee, and votes,
  proposals, checkpoints and peer exchange are fixed Ed25519 structures. The
  state machine refuses such a bond with `ErrValidatorKeyNotEd25519`, and the
  mempool and `stake` verb refuse it earlier with the same reason. A PQ key can
  hold, receive, transfer and claim sparks; `stake` with one signs nothing.
- **No hybrid key and no on-chain disabling/tripwire rule.** The linked note
  describes a Merkle tree of ECC and PQC leaves and a later rule that disables
  ECC leaves. b10coin's addresses are hashes of one public key, not scripts;
  adding leaves and a disabling rule would be a much larger consensus change.
  A PQ account is simply an account whose every spend is authorised by
  SHRINCS. To move existing Ed25519 coins to safety, generate a PQ key and
  transfer to its address *before* Ed25519 is broken; that is the "spendable
  from the first day" property in its simplest form.
- **This build does not make the existing validator path post-quantum.** A
  quantum adversary could still forge Ed25519 votes or keys. PQ accounts
  protect only the coins held at their own addresses.
- **Cost.** A stateless SHRINCS signature is 5,777 bytes (the encoded
  transaction is ~5.9 KiB) against 64 bytes for Ed25519; a 1 MiB block holds
  roughly 170 such transfers. Verification is a few thousand SHA-256 calls;
  signing builds FORS and hypertree authentication paths and is far heavier
  (benchmarks in `internal/crypto/shrincs`). This is a key for savings and
  backup-sized transfers, not for high-frequency spending on a Raspberry Pi.
- **Scope of the implementation.** `internal/crypto/shrincs` is written to be
  read and is not constant-time and does not zeroize secret buffers; it is a
  port of the note's reference Python, with no new external dependency (only
  the standard library's SHA-256 and HMAC). The browser WASM wallet and
  `internal/wallet` remain Ed25519-only. This is still a testnet.

### How it is checked

`internal/crypto/shrincs` runs all **166** published verifier vectors (68
valid, 98 invalid, including wrong-length fields and the ten long rows) and
reproduces the reference implementation byte for byte on key generation,
deterministic and randomized stateless signing, and stateful signing for both
tree shapes. `internal/types` checks the 48-byte/5,777-byte transaction path,
canonical round-trip, chain binding, tamper refusal and the rejection of a
stateful signature; `internal/keystore` checks generation, round-trip,
owner-only permissions, tamper checks and the signer; `internal/state` and
`internal/mempool` check that a PQ account can transfer but cannot bond; and
`cmd/b10coin` drives `keygen --scheme shrincs`, `send` and the `stake` refusal.
The live devnet run during development claimed faucet coins to a PQ address
with `claim --key`, then sent 0.5 b10 from it to an Ed25519 address; the
recipient was credited 50,000,000 sparks and the sender paid the 1-spark fee.

The feature is a consensus extension: validators must run a build that
contains it before they will accept PQ transactions. Blocks and state
consisting only of Ed25519 transactions replay to the same roots as before.

## Architecture

Twenty-three Go packages under `internal/` (including the nested
`internal/crypto/shrincs` and the simulated transport `internal/transport/sim`),
and the CLI in `cmd/b10coin`. Import direction is
`cmd → devnet → {chain, node, simnet, consensus, transport, transport/tcp,
relay, wire}` — the RPC layer is brought in by `cmd` alone, not by `devnet` —
and
`chain → {store, state, genesis, types, crypto, faucet}`; `types` never imports
`state`, `state` never imports `chain`, `chain` never imports `rpc`, and
`internal/faucet` (the puzzle and emission arithmetic) sits under `state` and
`chain` — it is imported by them and by `devnet` and `cmd`, never the reverse.
The M4 networking layer runs the other way: `devnet` dials through
`transport/tcp`, which depends on `relay` and `wire`, and `wire` depends only
on `types`; `internal/keystore` (the `keygen`/`--key` file format) is imported
by `cmd` alone.

| Package | Responsibility |
|---|---|
| `internal/crypto` | BLAKE3 over length-prefixed, domain-separated parts (`HashParts`); order-sensitive binary Merkle root; Ed25519 key generation, signing, verification. `internal/crypto/shrincs` adds the pure-Go SHRINCS 0.2.0 stateless/stateful signer and verifier for post-quantum accounts, checked against the 166 published vectors and the note's reference signer |
| `internal/types` | Consensus structures (`Address`, `Tx`, `Header`, `Block`) and the canonical binary codec; the decoder rejects short buffers, trailing bytes, and non-minimal varints. A transaction's signed body carries its **fee** and is bound to a **chain identifier** (the genesis hash), so one transaction is not valid on two chains |
| `internal/state` | Address → account state map; the transfer transition (chain-binding signature, nonce, minimum fee, balance rules, amount+fee overflow) applied atomically per block on a clone; the fee is burned; sorted-leaf Merkle state root; zero-value accounts pruned. M5 adds locked stake as separate state — bonds and unbonding records, the `Bond`/`Unbond`/`Withdraw` transitions with their cooldown, and `Committee()`: the top `CommitteeSize` bonds, ties by public-key bytes, power capped at a quarter in fixed-point passes |
| `internal/genesis` | Protocol parameters, genesis hash and validation, the devnet and testnet configurations, deterministic public dev fixtures, and the keyless faucet address. M5 adds `ParseB10`/`FormatB10`, the exact integer b10↔sparks conversion the staking verbs use (never a float), and the staking parameters in `Params` |
| `internal/faucet` | The M2 faucet machinery: the Argon2id claim puzzle (`Solve`, digest construction, target comparison), the cheap BLAKE3 **outer puzzle** (`PreDigest`, `SolveClaim`) a node's mempool checks before paying for Argon2id, and the emission schedule (`Reward`, `SeriesTotal`) |
| `internal/store` | Append-only block segment files (1,000 blocks per segment). EVERY log file (segments, lock log, round log, certificate log) begins with a **segment header**: the `b10coin-seg` magic and a big-endian format version, checked before a single record is framed, so a directory written by an older layout is refused as an unrecognised format — never as corruption with truncation advice, which would delete an intact chain. After the header each record is framed by a **checksummed fixed-width header** (length plus its CRC32C) and a trailing CRC32C over the length and payload; a torn trailing record is truncated on open, and a complete record whose checksum fails stops the scan and fails open, never silently dropped |
| `internal/chain` | Owns the canonical chain: validates and appends blocks, replays them on startup — requiring each stored block to claim its stored position and link its predecessor — and verifies the recomputed state root against each committed header; internal state is mutex-guarded for RPC concurrency. M5 adds `CommitteeAt(h)`: the one per-height committee (an epoch's seats, memoised when its deciding state is committed), read by consensus, the certificate gate and the vote router |
| `internal/mempool` | Bounded, deduplicated set of pending signed transactions, safe for concurrent use, one validation error per transaction. Admission is **stateful** against the head state a block would execute now (audit R-1): a faucet claim is refused for a wrong epoch, an already-spent claim marker, a wrong nonce or a missing cheap outer puzzle before any Argon2id evaluation; claims are capped in a sub-pool separate from transfers and per sender, and a claim `Take` keeps skipping ages out. A full pool refuses a new transaction rather than evicting an older one |
| `internal/node` | Wires chain and mempool into block production; in M1 one node appends exactly one block per tick, evicting only unapplicable transactions |
| `internal/rpc` | HTTP JSON API: `GET /status` (chain ID, height, head hash, state root, mempool size, and since M5 `genesis_hash`, `min_fee_sparks`, `min_stake_sparks`, `epoch_blocks`, `unbonding_epochs`, `committee_size` — fields are added, never renamed), `GET /block/{height}`, `GET /account/{address}` (balance, nonce, bonded, `bond_unfunded`, and each unbonding record's `amount` and `release_height`; the unbonding list takes `?limit=`/`?offset=` and reports `unbonding_total`, and no reply carries more than 256 records), and `POST /tx` (hex-encoded canonical transaction bytes; since the 2026-11-06 test run the reply also carries `seated` and, on an unseated node, `warning` — see [Where a transaction has to be posted](#where-a-transaction-has-to-be-posted)). M6 adds `GET /history?address=…&blocks=…` (the bounded backward scan the wallet reads; `address` is optional for the explorer's feed), the server-rendered `GET /faucet`, `GET /explorer` and `GET /wallet/{address}` pages on the same listener (no second listener, no JavaScript), and `claim_amount_sparks` on `/status`. `/wallet/{address}` is the one account view on the node: balance in b10 and sparks, bond, unbonding records with blocks-to-release, and the transactions the `/history` scan can still read — it signs nothing and holds no key |
| `internal/consensus` | The M3 BFT engine: the four-phase round (propose, prevote, precommit, commit), signed vote tallies with one vote per validator, the two-thirds-of-TOTAL-power quorum, precommit locking unlockable only by a verified justification, and the power-cap, proposer-selection and escalation-timeout parameters. M4 adds BLOCK_SYNC catch-up and a certificate log: a commit certificate is persisted to the data directory, so a restarted validator still serves the evidence for blocks it adopted before it restarted |
| `internal/transport` | The Transport boundary (Broadcast/OnMessage/Peers) the engine speaks over, so the simulated network and M4's real one are interchangeable |
| `internal/transport/sim` | The deterministic simulated network: seeded latency, jitter, loss, reordering and partitions over a virtual clock |
| `internal/transport/tcp` | The real TCP transport: a framed reader/writer with socket deadlines, direct dial/listen, a relay-aware dial mode registered under `relay:<addr>`, and reconnect backoff. Its per-connection frame-rate bucket (audit N-6, the bound that stops one flooder monopolising the single dispatch callback) is applied to DIRECT connections only: on a relay connection the connection is the shared link, not the sender, so the bucket would drop honest members' votes for a stranger's flood — the relay's own per-sender share is the bound that replaces it there. The per-connection challenge that binds a HELLO is exchanged **commit-then-reveal**: each side sends `H(challenge)` before it may learn the peer's, so a challenge cannot be substituted after the peer has seen it. What that does **not** stop (audit A-2) is a member holding sockets to two honest nodes and relaying each node's commitment and reveal to the other, which leaves both nodes with the same pair and makes one node's signed HELLO admissible on the member's socket at the other; no value exchanged over plaintext TCP between unauthenticated parties can prevent that. The harm it could do to catch-up is closed in the node's attestation table instead: a pull that goes unanswered demotes the **socket** it went down, never the member, so the member's genuine path keeps serving (`internal/devnet`, `demotePeer`). A gated HELLO whose binding has the OLD one-challenge width logs the two widths **once per connection** (`BindingVintages`), so a mixed-version deployment fails loudly instead of only incrementing `GatedFrames` (audit N-3) |
| `internal/relay` | The dumb frame forwarder (`cmd/b10coin-relay`): a peer registry, per-receiver byte- and frame-bounded queues, per-source-prefix connection caps, socket deadlines and an optional pre-shared access-token HMAC challenge-response gate; it decodes nothing beyond the length prefix |
| `internal/wire` | The wire envelopes shared with the transport and the consensus syncer: HELLO and BLOCK_SYNC request/response codecs with their own signed hashes, and (M5) `PEER_EXCHANGE` — a bounded, canonical list of listening addresses inside a signed envelope (the advertising member's key, its height, and a signature over chain id, height and list; audit PX-1) |
| `internal/simnet` | N validators over one simulated network, with recording taps, offline and equivocation helpers, catch-up and prefix-agreement assertions — the harness the eight seeded scenarios drive, and the multi-validator devnet with it; M5 adds the rotation fixture's `Unbond` submission through a committee's mempool and per-height committee access |
| `internal/devnet` | The in-process devnet driver used by both the CLI acceptance commands and the tests: the single-node transfer, claim and double-claim-refusal scenario with replay verification, the multi-validator committee run reporting per-validator heights and agreement, the M5 rotation fixture and the committed-state Nakamoto series (`nakamoto.go`), and the real-TCP node (`tcpnode.go`) the `node` command's committee mode runs |
| `internal/keystore` | The versioned JSON key file `keygen` writes and `--key` loads: owner-only permissions, public key re-derived and checked against the file, refusing a group- or world-readable key. `Generate`/`Load` remain Ed25519 validator keys; `GeneratePQ`/`LoadAny` add `"scheme": "shrincs"` account keys and re-derive every SHRINCS root from its seed |
| `internal/version` | The semantic version constant (`0.1.0`) and `Build()`/`Identity`: the running binary's own VCS revision and modification state, read from `debug.ReadBuildInfo` (no second constant to bump). Rendered identically by `b10coin version` and the node startup banner |
| `cmd/b10coin` | CLI entrypoint: `devnet`, `node`, `keygen`, `claim`, `balance`, `history`, `send`, `stake`, `unstake`, `withdraw`, `version`, `help` |

## Key design decisions

1. **Canonical binary encoding, everywhere that gets hashed.** All fixed-width
   integers are big-endian; lengths are minimally-encoded LEB128 varints;
   byte slices are varint-length-prefixed. The decoder rejects short buffers,
   trailing bytes, and padded (non-minimal) varints, so every value has
   exactly one encoding. Nothing hashed or signed ever uses JSON or `gob`,
   and no Go map is ever encoded directly: state leaves are emitted from
   byte-sorted addresses. This is the anti-fork rule from the design's §6.
2. **A block's identity is the hash of its header.** The header commits to
   parent hash, state root, ordered transaction root, timestamp and proposer,
   and the body travels separately — so re-sending a body can never change a
   block's ID (a property pinned by a test).
3. **Ed25519 signatures, BLAKE3 hashing.** Every hashed construction goes
   through `crypto.HashParts`, which length-prefixes each part before hashing
   so different part boundaries can never collide, with separate domain labels
   for transactions, tx IDs, headers, blocks, accounts, genesis and the
   faucet. There are two direct external dependencies: BLAKE3
   (`lukechampine.com/blake3`) and Argon2id (`golang.org/x/crypto`).
4. **A protocol faucet that has no private key.** The faucet address is
   derived as `BLAKE3("b10coin-faucet" ‖ genesis hash)[:20]`: its preimage is
   a chain-wide constant, not a public key, so no Ed25519 signature can ever
   be produced for it. Coins leave it only through the protocol's claim rule
   (M2). A test asserts it is not the address of any nameable public key —
   including the genesis hash reinterpreted as one.
5. **Capped emission whose realized total can never exceed the cap.** The
   base unit is the spark; `1 b10 = 10^8 sparks`. Supply caps at
   21,000,000 b10; the block reward starts at 0.5 b10 and halves every
   21,000,000 blocks, after which the chain's income is transaction fees — a
   signed field of the transaction body, floored by `params.min_fee_sparks`
   and burned for now, because no proposer-reward rule exists yet.
   `Genesis.Validate` requires the idealized identity
   `InitialRewardSparks × HalvingIntervalBlocks × 2 == TotalSupplySparks`
   (2.1 × 10¹⁵ sparks, comfortably inside `uint64`); the realized series —
   what the shift-truncated rewards actually sum to — totals
   20,999,997.48 b10, 2.52 b10 below the cap, and
   `TestEmissionNeverExceedsTheCap` keeps the cap a maximum, never a target.
6. **Crash-tolerant, append-only block storage.** Every log file begins with a
   **segment header** — the `b10coin-seg` magic and a format version — so the
   directory states its layout before a record is framed. A directory written
   before this marker existed (a build before the fourth review round) is
   refused as an **unrecognised format**, with a hint that says so and warns
   against truncation; it is never reported as bit rot, which would have
   advised truncating at offset 0 and deleting the chain. **Upgrading from such
   a build has no in-place migration: point `--dir` at a new, empty directory
   and re-sync from a peer, or keep the older build.** Blocks are written to
   segment files as records with a fixed-width, checksummed header — the
   payload length and the CRC32C of that length — followed by the payload and
   a CRC32C over both. The length's own checksum is what lets the scanner
   trust a length *before* using it to find the record's end; without it a
   single flipped bit in a length prefix was indistinguishable from a crash,
   and "repairing" the file truncated committed blocks. Opening the store
   truncates only what a crash can leave (the file ending inside a record) and
   otherwise stops at the first damaged record and fails loudly, never
   dropping it silently. On restart the chain replays all blocks from genesis
   and fails loudly if the recomputed state root diverges from a committed
   header; a replay test closes this loop. The lock log and the
   commit-certificate log use the same framing, so a lock promise and a
   certificate survive a restart the same way a block does.

## Genesis configurations

Two configurations ship in `genesis/`, mirroring the design's devnet and
testnet chains. The Go constructors in `internal/genesis` (`genesis.Devnet`,
`genesis.Testnet`) are the source of truth the node runs from: the node never
reads these two JSON files at runtime, so their text never enters a hashed
path. (An operator's `--genesis` **committee file** is JSON and *is* parsed at
runtime by `genesis.LoadCommitteeJSON`; its values are re-encoded canonically
before hashing, so the file's bytes do not.) The JSON files are
**checked records**: `TestGenesisJSONRecordsMatchTheGoConstructors` unmarshals
each one and requires it to agree field-for-field with the corresponding
constructor (`chain_id`, validator and dev-account counts, every `params`
value including the faucet puzzle parameters and difficulty target), so either
copy drifting from the other fails the suite. Both chains share the same
monetary protocol constants: 2,000 ms block time, 21,000,000 b10 supply cap,
50,000,000 sparks (0.5 b10) initial reward, 21,000,000-block halving interval,
1,000 b10 minimum stake, and 2 unbonding epochs. They also share the
**per-block faucet-claim bound of 8 claims** (`max_claims_per_block`), the
consensus rule from [the per-block claim bound](#the-per-block-claim-bound),
and the **minimum transfer fee of 1 spark** (`min_fee_sparks`), which makes a
zero-fee transfer invalid on both chains.
The chains differ in these
parameters: epoch length is **1,000-block epochs on devnet, 10,000-block
epochs on testnet**, per the design's §6.3; the faucet claim amount is
deliberately **1 b10 on devnet** (a fixture claim a short devnet run can fund)
and **the spec's 100 b10 on testnet**; and the faucet puzzle is tuned per
chain (trivial on devnet, the re-derived 8 MiB × 1 on testnet — its
derivation is recorded in the `Testnet` constructor's comment). The other
differences are in the table below.

| | `genesis/devnet.json` | `genesis/testnet.json` |
|---|---|---|
| `chain_id` | `b10coin-devnet-1` | `b10coin-testnet-1` |
| Validators | 1, from a deterministic public test key | 0 — the compiled-in testnet chain names no validator; a real committee comes from a shared `--genesis` committee file of held public keys (M4, see [The CLI](#the-cli)) |
| Dev accounts | 1 funded account plus 1 zero-balance recipient, for transfers before the M2 faucet exists | **none** |
| Committee size | 1 | 21 |
| Faucet claim amount | 1 b10 (100,000,000 sparks) | 100 b10 (10,000,000,000 sparks) |
| Max claims per block | 8 | 8 |
| Min fee per transfer | 1 spark | 1 spark |
| Faucet puzzle | Argon2id 64 KiB × 1 iteration × 1 lane, target `0x7f` + 31 × `0xff` | Argon2id 8 MiB × 1 iteration × 1 lane, target `0x0f` + 31 × `0xff` (re-derived with the claim bound; arithmetic in `Testnet`) |

The devnet fixture exists to exercise transfers and the CLI; the testnet
configuration is where the no-premine promise lives:

| Promise | How the code enforces it |
|---|---|
| No premine on testnet | `TestTestnetGenesisHasNoPremine` rejects any funded account in the `genesis.Testnet` constructor — the Go source of truth the node runs from — and `TestGenesisJSONRecordsMatchTheGoConstructors` requires `genesis/testnet.json` to agree field-for-field with it, so a funded entry in the JSON record fails the suite too |
| No key can spend from the faucet | the faucet address is hash-of-genesis, not hash-of-pubkey; the derivation is pinned by a test |
| Emission never exceeds the cap (it lands 2.52 b10 short of it) | `Genesis.Validate` enforces the idealized identity `InitialRewardSparks × HalvingIntervalBlocks × 2 == TotalSupplySparks`, which pins the parameters; the realized truncated series — 20,999,997.48 b10 — is kept under the cap by `TestEmissionNeverExceedsTheCap`, and `TestSupplyCapIsPinned` pins the absolute monetary values, so a proportional "renegotiation" cannot pass |

## Deploying to Raspberry Pis

M4's acceptance is real hardware, and the linux/arm64 release is where the
full matrix meets it: `make release` produces the six targets above, of which
`b10coin-*-linux-arm64` is the pair a 64-bit Raspberry Pi OS runs — and
`scripts/deploy/build.sh` is the deployment-facing wrapper for exactly that
pair: it runs the same release script with `--only linux/arm64` and copies
the result into `bin/` under the names the recipe's scp lines use, so a
version bump never breaks the recipe (and
`scripts/deploy/build.sh linux/amd64` produces the relay an amd64 VPS wants —
see its §2). **A wrapper run replaces `dist/`:** `scripts/build-release.sh`
starts every run by wiping it (its header says so, and the wrapper's does
too), so copy a full six-target release out before running the wrapper if you
want to keep it — `dist/` then holds only the one target that run built. CI
(`.github/workflows/ci.yml`) runs the release build for every
target and asserts every artifact on every push, so the Pi binary cannot rot
silently. The version the binaries print comes from `internal/version`; no
build-flag override adds a second source of truth. The Pi is the *acceptance*
target of this milestone — the other five targets build, vet and release
alongside it, per [Platforms and releases](#platforms-and-releases).

The full recipe — three Pis on separate home networks plus one relay VPS,
build → copy → shared genesis → first contact → systemd units → what output
means success, then the three likeliest failures and how to tell them apart —
lives in [`scripts/deploy/README.md`](scripts/deploy/README.md).

One operational limit to know before the Pi run: the timeout ladder is
unbounded, so an outage that leaves one live seat a round ahead can hold the
chain effectively down for minutes (or, for a deep divergence, days) while the
round gap closes. It is a liveness limit, not a safety one — see
[Consensus](#consensus). The everyday case is a **rolling restart**: restart
the three Pis within one block time of each other (back-to-back `systemctl
restart`, or reboot them together), because a one-at-a-time restart leaves
their rounds apart and can keep the chain at one head for minutes — the
2026-10-30 Docker re-run measured 4 to 6.5 minutes. If you must restart one
at a time, wait for the chain to advance after each restart before stopping
the next. A node now logs the stall once per height (`b10coin: no block for N
rounds at height …`, after eight rounds **and** 30 s at that height) and, at
startup, the round it resumes at (`consensus resuming height H at round R …`),
and
[`scripts/deploy/README.md`](scripts/deploy/README.md#6-the-systemd-units-what-runs-after-the-first-contact-test)
has the operator's procedure.

**A restart costs more than the seconds it takes to type.** Measured on
2026-11-28: a Pi's systemd unit reports `active (running)` immediately, but the
node spends roughly **three minutes** reopening its data directory and
replaying the retained window before it prints `listening on … height …` and
starts voting. The committee is short a seat for that entire period, and with
3-of-3 quorum that is a guaranteed stall. So the order is: stop the Pis, start
them, **wait for each to print its startup banner**, then restart the Mac seat
(or whichever host the third seat is on) — not three commands fired at once.

**Supervision, so an absent seat is not a permanent one.** A seat that simply
is not running is the commonest way this chain stops, so every host should make
its seat self-healing:

- **macOS (the Mac seat):** a LaunchAgent, `~/Library/LaunchAgents/com.b10coin.node.plist`,
  with `RunAtLoad` + `KeepAlive` + `ThrottleInterval 15`, running a **stable
  symlink** (`~/b10coin-node/b10coin`) rather than a versioned path. A reboot,
  a crash or a `kill -9` brings the seat back; a version upgrade is
  `ln -sfn <new binary> ~/b10coin-node/b10coin` followed by
  `launchctl kickstart -k gui/$(id -u)/com.b10coin.node`, and the plist never
  changes.
- **Pis:** the shipped unit is enabled at boot; check what it does on a crash
  with `systemctl cat b10coin | grep -i restart`, and add `Restart=always` if
  the unit is bare.
- **Every host: the stall watchdog** (`scripts/deploy/stall-watchdog.sh`). It
  watches the local node over `/status` and, when the height has not moved,
  **reads its peers before deciding** (audit 2026-11-30, F-6). The rule is:

  | what `/status` says | when it restarts |
  | --- | --- |
  | this seat is **behind** a peer | 15 min — it is the stuck one |
  | this seat **hears no peers** | 30 min — a relay link can wedge silently, and only a restart re-dials it |
  | peers are **level** with this seat | 30 min — a healthy seat is not restarted; a level committee is stuck *together*, and restarting one member of it re-pays the round ladder (the audit measured 104 s against 90 s) |

  When it does act it stops the seat, moves `rounds.log` aside to
  `rounds.log.stall-<epoch>`, and starts it again — `locks.log`, the
  double-vote safety record, is never touched, and a dead or starting RPC is
  left alone because that is the supervisor's job. Every decision is one line
  in `stall-watchdog.log`, naming the reason. Install it once:

```sh
# on a Pi, from nothing but the network
curl -fsSL https://raw.githubusercontent.com/cti97/b10coincom/main/scripts/deploy/install-watchdog.sh | sudo sh
# on macOS, from a checkout
sh scripts/deploy/install-watchdog.sh
```

Its decisions are tested without a node — `sh scripts/deploy/test-stall-watchdog.sh`
runs nine cases against fabricated `/status` answers, including "peers level"
and "no consensus block at all" (a pre-v0.1.11 node reads as *alone*, never as
*level*). The tests earned their keep immediately: the parser that finds the
chain's height was greedy, and once `/status` grew a height per peer it
returned a **peer's** height as this node's.

Its interesting property is that it needs no coordination, and the committee
rule is what makes that safe: a stall is a global event, so every host's stall
clock starts within seconds of the same moment, and the seat that is *behind*
is the only one that acts first. The others, being level, wait — which is the
opposite of the old behaviour, where all three restarted together and the two
healthy seats paid for it. What it cannot fix is a seat that is *not running at
all* on another host; that is what the supervisors above are for.

After the Pis are running, the acceptance run itself becomes one command:

```sh
scripts/deploy/acceptance.sh --pis pi-a.local,pi-b.example.net,pi-c.example.net --relay relay.example.net
```

It reads each validator's loopback RPC over SSH, takes two `/status` readings
15 s apart, and prints one pastable verdict with exit code. It fails — for a
different, named reason and a different exit code — when a validator is
**UNREACHABLE** (exit 1), when all are reachable but no height moved
(**STALLED**, exit 2: relay down or no quorum), when they are advancing on
**different chains or different blocks** (**DISAGREE**, exit 3: the chain-ID
or shared-`--index` failures, never reported as a pass), or when the relay's
TCP port alone is unreachable (**RELAY**, exit 4 — named as its own failure,
with the caveat that the probe runs from the machine invoking the script).
The rule it enforces: agreeing-by-hash while stalled proves nothing, so a
PASS requires every height to have *increased* **and** all validators to name
the identical block at one height. See `scripts/deploy/README.md` §7.

## License

MIT — see [LICENSE](LICENSE). **This license is a decision still open for
review**: it was chosen as the most permissive reasonable option among the
audit's suggestions (MIT, Apache-2.0, BSD-3) so the multi-platform
participation goal — anyone may legally run, copy and redistribute a node —
holds by default, and because a from-scratch educational codebase gains
little from Apache-2.0's patent-grant machinery at this stage. If the
maintainers want the explicit patent grant for a public crypto codebase,
switching to Apache-2.0 is a one-file change; the point is that it is a
decision to make deliberately, not a default to be buried in a commit.

## Reporting a vulnerability

See [SECURITY.md](SECURITY.md): GitHub private security advisories, scope and
non-goals. In particular: the fixture keys are public by design, and this is
a valueless testnet.

## Checks

`go test -count=1 ./...` and `go test -race -count=1 ./...` are green across the test
suite, and `go vet ./...`, `gofmt`, `staticcheck` and `govulncheck` are clean
on this repository as committed. CI (`.github/workflows/ci.yml`) runs all
four devnet acceptance commands and the M6 walkthrough on every push and pull
request as well, on the toolchain go.mod pins: currently Go 1.27.3 over
language version 1.26.0.

| Check | Command |
|---|---|
| Static analysis | `go vet ./...` |
| Lint gate (the `lint` job) | `gofmt -l cmd internal` (must print nothing); `go mod tidy` (must leave no diff); `staticcheck` pinned to module version v0.8.1 (release 2026.2.1); `govulncheck` pinned to v1.8.0 — both run via `go run tool@version` so they never enter go.mod |
| Test suite | `go test ./...` |
| Build | `go build ./...` |
| Cross-platform, per target | `GOOS=<os> GOARCH=<arch> go build ./...` and `go vet ./...` for each of the six targets (the matrix job) |
| Release, all six targets | `make release` (12 identifiable, reproducible artifacts + `SHA256SUMS` + `BUILD-INFO` with the flags and the VCS revision read back out of the artifacts, all asserted; `SHA256SUMS.minisig` when `B10COIN_RELEASE_SIGN_KEY` names a minisign key) |
| Acceptance check, default run | `go run ./cmd/b10coin devnet --blocks 100` |
| Acceptance check, claim variant | `go run ./cmd/b10coin devnet --blocks 100 --claims 1` |
| Acceptance check, consensus committee | `go run ./cmd/b10coin devnet --validators 4 --blocks 100` |
| Acceptance check, M5 rotation + Nakamoto | `go run ./cmd/b10coin devnet --validators 6 --epoch-blocks 40 --blocks 105 --rotate-demo --plot-nakamoto` |
| Acceptance check, M6 walkthrough | `./scripts/acceptance-walkthrough.sh` (extracts and runs the one shell fence in `docs/2026-11-01-m6-walkthrough.md`; CI runs it on every push) |
| Fuzz discovery (the `fuzz` job) | each `Fuzz*` target in `internal/consensus`, `internal/types` and `internal/wire` runs `-fuzztime 60s` with `-run '^$'`; scheduled twice a week and on `workflow_dispatch`, never on a push. A crasher is written to `testdata/fuzz/<Target>/<hash>`: commit it and fix the decoder — the corpus entry is the regression, and the `fuzz` job is reported like any other failed scheduled job |

Actions in CI are pinned to commit SHAs, not mutable tags. The workflow defaults
the token to `contents: read`; two jobs narrow that further and grant exactly
one extra permission each: `lint` has `issues: write` (the scheduled
toolchain-chore step) and the scheduled `report` job has `issues: write` (it
files the issue for any failed job). `test`, `release`, `cross` and `fuzz`
remain read-only (`.github/workflows/ci.yml`); Dependabot watches Go modules and GitHub
Actions weekly (`.github/dependabot.yml`).

Makefile targets: `make test`, `make race`, `make build` (produces
`bin/b10coin`), `make release` (both binaries for all six targets into
`dist/` with `SHA256SUMS` and `BUILD-INFO`, signed when
`B10COIN_RELEASE_SIGN_KEY` is set — [platforms](#platforms-and-releases)), `make
vet`, `make fmt`, and `make devnet` (build followed by the acceptance
check).

## Status and roadmap

Implemented — modules M0 through M8:

- **M0** — repository skeleton, canonical encoding, crypto wrappers, CI.
- **M1** — single-node chain: account state machine, block production,
  durable persistence and replay, HTTP RPC, and the devnet acceptance check.
- **M2** — faucet: claimable coins from the keyless protocol faucet, paid
  from the capped emission schedule and rate-limited by the Argon2id puzzle
  (one claim per key per epoch). At M2 the consensus path was untouched; M3
  closed the last gap by making the per-block claim count a consensus rule.
- **M3** — Tendermint-style BFT consensus: the four-phase round,
  two-thirds-of-total-power quorum, weighted proposer selection and precommit
  locking unlockable only on evidence, over a deterministic in-process
  simulated network; a block over `max_claims_per_block` faucet claims is
  invalid before any puzzle is verified (the per-block claim bound, derived
  together with the testnet tuning); verified by the eight seeded scenarios in
  `internal/simnet` — safety under partition, outage and equivocation, plus
  liveness under loss and reordering through catch-up — and by the
  four-validator `devnet --validators 4 --blocks 100` acceptance command.
- **M4** — real networking: the real TCP transport, a small outbound relay so
  home validators need no port forwarding (with an optional pre-shared access
  token for CGNAT hosts), BLOCK_SYNC catch-up backed by a persisted
  commit-certificate log so a validator that fell behind pulls its peers'
  certified blocks and rejoins the committee, durable validator keys and a
  shared committee file (`keygen` / `--key` / `--genesis`), and reproducible
  release builds for all six OS/arch targets. The three-Pi deployment recipe
  is [`scripts/deploy/README.md`](scripts/deploy/README.md).
- **M5** — staking, committee rotation, admission and `PEER_EXCHANGE`:
  `Bond`/`Unbond`/`Withdraw` as ordinary signed transactions with a real
  cooldown; a committee derived from bonded stake, re-derived only at an epoch
  boundary (top `committee_size` by stake, ties by public-key bytes, 1/4 power
  cap); genesis seats bonded by the genesis hash; `PEER_EXCHANGE` turning the
  relay star into a mesh among reachable nodes; the Nakamoto coefficient
  computed from committed state and plotted at each epoch boundary plus the
  head (`--plot-nakamoto`; a step series, not one row per height);
  `stake`/`unstake`/`withdraw` clients; and the deployment recipe's staking
  section. Acceptance: the rotation run above (6 seats / k=3 → 5 seats / k=2 at
  height 40) and the single-node root, which moved once inside M5 to
  `98e5cf46…` when the bond leaf began committing the bond's unfunded amount
  (audit ST-3). **The funding limit is stated in [Staking](#staking): no
  shipped genesis gives an operator's key `MIN_STAKE` in spendable funds, and
  the faucet path to it is ~2,000 commands long.**
- **M6** — wallet CLI, minimal explorer and faucet page: `balance` and
  `history` read-only over the node's `/status`, `/account/{address}` and
  `/history`, `send` as an ordinary transfer through the same envelope as
  `stake`, and `claim --key` so a claim lands on a key the operator holds; the
  server-rendered `GET /faucet` and `GET /explorer` pages on the node's `--http`
  address (default `http://127.0.0.1:8645` — no second listener, no JavaScript,
  no key over HTTP), and `claim_amount_sparks` on `/status`; no new
  dependencies. Acceptance: the [walkthrough](docs/2026-11-01-m6-walkthrough.md)
  — two keys, one claim and one send — is executed by
  [`scripts/acceptance-walkthrough.sh`](scripts/acceptance-walkthrough.sh),
  which extracts the doc's single shell fence and runs it against a fresh node;
  CI runs it on every push. The state root did not move — M6 is CLI, HTTP pages
  and documentation.
- **M7** — bounded history with verifiable recovery: `--retain-blocks` drops whole
  block and certificate segments below an epoch-aligned horizon, `--checkpoint`
  writes the quorum certificate at that horizon into a checkpoint, and an import
  into an empty `--dir` recomputes every stored root before adopting it (see
  *Bounded history and recovery (M7)* below).
- **M8** — rotation-aware checkpoints as an explicit trust decision: a default
  import refuses a checkpoint whose committee is not the genesis committee,
  because a file that carries its own committee verifies against itself; the
  rotation-aware import is opt-in and documented as the downgrade it is (see
  *Rotated committees … (M8)* below).
- **Post-quantum accounts (after M8)** — opt-in SHRINCS 0.2.0 accounts with
  48-byte hash-based public keys and 5,777-byte stateless signatures, created
  and used with `b10coin keygen --scheme shrincs`, `send`, `balance` and
  `claim --key`. Existing Ed25519 accounts and consensus are unchanged; PQ
  accounts cannot bond ([details](#post-quantum-accounts-shrincs)).

Live three-seat testnet — the M4/M5 acceptance on real hardware, and what it
found:

- **2026-11-14** — first multi-host finality: two Raspberry Pis on separate home
  networks plus a Mac on a third, all behind NAT, one relay
  ([report](docs/testrun-2026-11-14-three-host-live.md)). ~15 blocks/s, relay
  `dropped=0`.
- **2026-11-16** — the chain stopped permanently at height 5797 with all three
  seats agreeing. `kill -QUIT` showed the transport deadlock (dispatch mutex held
  across `OnMessage → flush → maybePrune → v.mu`, readers parked behind it).
  Full analysis in the
  [bug doc](docs/bug-2026-11-16-round-divergence-ratchet.md) and
  [post-mortem](docs/postmortem-2026-11-16-three-seat-chain-stall.md); fixed in
  v0.1.8 (prune off the dispatch path, readers exit on a finished connection).
- **2026-11-20 → 2026-11-22** — 43.4 h on v0.1.8: 2,083,972 blocks (~13.3
  blocks/s including stalls), relay forwarding 110 M frames with 3,073 dropped,
  and 18 transient round-divergence stalls that closed on their own
  ([test run](docs/testrun-2026-11-21-transfers-and-staking.md) §6).
- **2026-11-27 → 2026-11-28 — the failures that produced v0.1.9's changes.** A
  laptop restart removed the third seat for two hours (the seat was a manual
  process), and when it returned the chain did **not** recover: the two
  survivors had climbed to round ~378 while the returning seat sat at round 0,
  and the bounded 16-round jump took eight minutes without closing the gap.
  Stall frequency that day was roughly hourly (15 stalls), each costing the
  ladder's tail. Two fixes came out of it: the round jump now goes the whole
  gap on a majority attestation, and every host can run the stall watchdog.
- **State of the live chain (2026-11-28, v0.1.9 on all three seats)** — height
  **14.2 M** and committing at 15–17 blocks/s, relay `conns=3` with ~8.8 M
  frames forwarded this run and 1,026 dropped, page snapshot 3–8 s fresh. The
  residual is unchanged and stated plainly: a 3-of-3 committee has no liveness
  margin, so a seat that is absent — rebooted, upgraded, suspended, or simply
  not started — halts the chain until it returns.
- **Money paths exercised live** — `send`, `stake`, `unstake`, `withdraw` driven
  through the CLI against the public relay, including refusals (below-minimum
  bond, over-unbond, early withdraw, self-transfer, overspend) and the staking
  invariants: fee 0 on exits, cooldown rounded up to an epoch boundary, records
  at one release height merged
  ([test run](docs/testrun-2026-11-21-transfers-and-staking.md)).

Open, and not a documentation gap:

- **Transient stalls are the known residual.** Three seats with 3-of-3 quorum
  has no liveness margin: a round divergence costs minutes of the ladder tail and
  happens roughly once per two hours on the live committee. The deadlock behind
  the permanent 2026-11-16 stop is fixed; the divergence itself is a consensus
  question (quorum shape, ladder tail) still open.
- **No external audit, no real committee.** Every key in the fixture derives from
  a public seed and the premine is spendable fixture money. The testnet is
  plumbing evidence, never value.

## Documentation

- `docs/2026-10-02-b10coin-design.md` — the full specification: ledger model,
  consensus design, issuance, networking strategy, verification plan,
  non-goals, risks and the legal note.
- `docs/plans/2026-10-02-m0-m1-foundation-single-node.md` — the M0–M1
  implementation plan: tasks, exact interfaces and the acceptance gate.
- `docs/plans/2026-10-02-m2-faucet.md` — the M2 faucet implementation plan:
  the puzzle, the emission schedule, the claim rule and this milestone's
  acceptance gate.
- `docs/plans/2026-10-03-m3-bft-consensus.md` — the M3 consensus
  implementation plan: the engine and its locking rule, the simulated network,
  the six verification scenarios and this milestone's acceptance gate.
- `docs/plans/2026-10-04-m4-real-networking.md` — the M4 real-networking
  implementation plan: the TCP transport and relay, BLOCK_SYNC catch-up, the
  committee/key files and this milestone's acceptance gate.
- `docs/plans/2026-10-11-m5-staking-rotation.md` — the M5 staking, committee
  rotation, admission and `PEER_EXCHANGE` implementation plan: the staking
  transaction types and state, the committee derivation and rotation, the
  Nakamoto series, and this milestone's acceptance gate.
- `docs/plans/2026-11-01-m6-wallet-explorer-faucet.md` — the M6 wallet,
  explorer and faucet implementation plan: the read surface, the transfer
  envelope, the pages and this milestone's acceptance gate.
- `docs/2026-11-01-m6-walkthrough.md` — the claim-and-send walkthrough a
  stranger follows; its single shell fence is executed by
  `scripts/acceptance-walkthrough.sh` on every push.
- `scripts/deploy/README.md` — the three-Pi plus relay deployment recipe, and
  `scripts/deploy/acceptance.sh` — the end-to-end verdict it is checked with.
