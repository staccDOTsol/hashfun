"""Per-human forks: deterministic version 4 descriptors secured by Qwencoin merge mining.

Each commitment (32 bytes) names one fork. The descriptor is a pure function of the commitment:
its meta field is the commitment, its name/ticker/hrp are derived from it, and its merge-mining
parent is Qwencoin (aux_parent = "qwencoin"), so after graduation one Qwencoin proof of work can
secure every fork in one aux merkle tree.

Graduation is made as small as the consensus rules allow: V0 = 1 and G = 1 base unit give
W_g = ceil(G*V0/(T0-G)) = 1, while the first block's work at Qwencoin's pow limit
(0x2000ffff) is 256 hashes.  Block 1 therefore graduates the launch.  Because a Qwencoin-parent
fork may be merge-mined before graduation as well, block 1 itself can be carried by a Qwencoin
parent (one parent tree carries every per-human fork); from block 2 on the post-graduation rule
requires every block to be merge-mined.

Can a pre-graduation block owe zero BTC and zero QWEN?  Yes.  The obligation of a curve block is
launchyield::Owed(work, num, shift) = (work * num) >> shift, with num >= 1 and shift <= 128
required by the descriptor parser.  With num = 1 and shift = 128, and a block whose work is below
2^128, the result is zero.  With W_g = 1 the only pre-graduation block is height 1, whose nBits
are the launch's pow limit bits 0x2000ffff (LWMA's first block starts at the floor), so its work
is 256 < 2^128: it owes 0 sats and 0 qwen.  No consensus check is bypassed: sats_num/qwen_num are
nonzero and the shifts are within their parser range.  The block's share of the curve (1 base
unit, since G = 1) is minted normally, and ComputeDraw with owed 0 settles it immediately.

Fair scheduling
---------------
Before graduation a fork can still be mined standalone, so the scheduler keeps a round-robin
of standalone slots (equal share of hash/time each).  With one parent block committing to every
fork in a single aux merkle tree, a launch chain ID is derived from the launch id and for a
version 4 Qwencoin-parent fork lives in the widened safe range 1..0x1FFF and 0x4000..0x7FFF
(24,575 candidates, 24,572 after skipping live 1, 98 and 4096; 0x2000..0x3FFF is skipped because a BIP9/version-rolled parent can have a chain
id there).  Even that range is finite, so with many forks
collisions are still inevitable: two forks with the same chain ID cannot both occupy the
deterministic chain-index slot in one aux tree.  The scheduler takes all non-colliding forks in
every parent, and rotates the members of each colliding group across parent blocks so each
member gets the same share (1/group_size) of parents.  Distinct chain IDs below 2^15 are always
separated by AuxTree growing its tree height (at most 15, well under the branch limit of 30).
Shares per fork are reported by share_report()/shares().
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

from . import descriptor as D
from .crypto import sha256
from .ser import work_from_bits

COIN = D.COIN

# Public chain anchors: Bitcoin's and Qwencoin's genesis blocks (both at height 0, so their period
# starts are their own times). They need no node to fill in, so a descriptor is a pure function of
# its commitment.
BTC_GENESIS_TIME = 1231006505
QWEN_GENESIS_TIME = 1794460000
QWEN_GENESIS_HEADER = bytes.fromhex(
    "010000000000000000000000000000000000000000000000000000000000000000000000"
    "a880e070be1f43a1abdb0036db29e4c58de3e8646c97890ab882199cf99bdc23"
    "6049f56affff002006000000")
GENESIS_TIME = 1_700_000_000
# Qwencoin's own proof-of-work limit: a pass through the weights is hundreds of times dearer
# than a SHA-256d hash, so a Bitcoin-style pow limit would make a fork block unreachable.
POW_LIMIT_BITS = D.QWEN_POW_LIMIT_BITS
# Smallest valid graduation: W_g = ceil(G*V0/(T0-G)) = 1 for any large T0, V0 = 1, G = 1.
VIRTUAL_WORK = 1
GRADUATION_TOKENS = 1
# num = 1, shift = 128: (work * 1) >> 128 is zero for the only pre-graduation block (work 256).
ZERO_OWED_NUM = 1
ZERO_OWED_SHIFT = 128


def _commitment(value: Union[bytes, bytearray, str]) -> bytes:
    if isinstance(value, str):
        try:
            value = bytes.fromhex(value)
        except ValueError as exc:
            raise ValueError("a commitment is 32 bytes (64 hex characters)") from exc
    value = bytes(value)
    if len(value) != 32:
        raise ValueError(f"a commitment is 32 bytes, got {len(value)}")
    return value


def _label_digest(commitment: bytes) -> bytes:
    return sha256(b"hashfun-humanfork-label\x00" + _commitment(commitment))


def fork_name(commitment: bytes) -> str:
    """A neutral, deterministic name derived from the commitment (no person's name in it)."""
    return "Human Fork " + _label_digest(commitment).hex()[:12]


def fork_ticker(commitment: bytes) -> str:
    """A deterministic 2..10 char [A-Z0-9] ticker derived from the commitment."""
    return "HF" + _label_digest(commitment).hex()[:8].upper()


def fork_hrp(commitment: bytes) -> str:
    return fork_ticker(commitment).lower()


def _creator_script(commitment: bytes, role: bytes) -> bytes:
    """A deterministic P2WPKH script (a form the parser accepts as earning)."""
    h = sha256(b"hashfun-humanfork-" + role + b"\x00" + commitment)
    return b"\x00\x14" + h[:20]


def descriptor_from_commitment(commitment: Union[bytes, bytearray, str]) -> D.Launch:
    """Build the deterministic version 4 Qwencoin-parent descriptor for one commitment."""
    c = _commitment(commitment)
    ticker = fork_ticker(c)
    d = D.Launch(
        version=4,
        name=fork_name(c),
        ticker=ticker,
        hrp=fork_hrp(c),
        genesis_time=GENESIS_TIME,
        pow_limit_bits=POW_LIMIT_BITS,
        target_spacing=5,
        lwma_window=90,
        ftl=D.default_ftl(5, 90),
        virtual_work=VIRTUAL_WORK,
        virtual_tokens=D.DEFAULT_SUPPLY_COINS * COIN,
        graduation_tokens=GRADUATION_TOKENS,
        tail_reward=0,
        tail_halving_interval=0,
        creator_script=b"",
        creator_fee_bps=0,
        test=False,
        btc_anchor_height=0,
        btc_anchor_header=D.MAINNET_GENESIS_HEADER,
        btc_anchor_period_time=BTC_GENESIS_TIME,
        sats_num=ZERO_OWED_NUM,
        sats_shift=ZERO_OWED_SHIFT,
        sats_min_payment=546,
        settle_deadline=720,
        btc_confs=1,
        creator_btc_script=_creator_script(c, b"btc"),
        btc_regtest=False,
        qwen_anchor_height=0,
        qwen_anchor_header=QWEN_GENESIS_HEADER,
        qwen_anchor_period_time=QWEN_GENESIS_TIME,
        qwen_num=ZERO_OWED_NUM,
        qwen_shift=ZERO_OWED_SHIFT,
        qwen_min_payment=546,
        qwen_confs=1,
        creator_qwen_script=_creator_script(c, b"qwen"),
        qwen_regtest=False,
        aux_parent="qwencoin",
        meta=c,
    )
    D.validate(d)
    # Deterministic genesis grind: every node of this descriptor starts with the same genesis.
    d.grind_genesis()
    return d


def build_descriptors(commitments: Iterable[Union[bytes, bytearray, str]]) -> List[D.Launch]:
    """One deterministic version 4 descriptor per 32-byte commitment, in input order."""
    return [descriptor_from_commitment(c) for c in commitments]


# Common aliases.
from_commitment = descriptor_from_commitment
descriptors_from_commitments = build_descriptors


def pre_graduation_owed(d: D.Launch) -> Tuple[int, int]:
    """(sats, qwen) owed by the first (and only) pre-graduation block of a humanfork descriptor."""
    work = work_from_bits(d.pow_limit_bits)
    return d.owed(work, "btc"), d.owed(work, "qwen")


def _fork_key(fork, index: int) -> str:
    for attr in ("ticker", "id_hex", "name"):
        v = getattr(fork, attr, None)
        if isinstance(v, str) and v:
            return v
    if isinstance(fork, dict):
        for k in ("ticker", "id_hex", "id", "name"):
            if isinstance(fork.get(k), str) and fork[k]:
                return fork[k]
    return f"fork{index}"


def chain_id_allowed(cid: int, qwencoin: bool = True) -> bool:
    """Whether cid is in the encodable chain-ID range for a launch of that parent type."""
    if not isinstance(cid, int) or isinstance(cid, bool) or not 1 <= cid <= D.CHAIN_ID_MAX:
        return False
    if cid in D.CHAIN_ID_RESERVED:
        return False
    if not qwencoin:
        return cid <= D.CHAIN_ID_BITCOIN_MAX
    return cid <= D.CHAIN_ID_QWEN_LOW_MAX or D.CHAIN_ID_QWEN_HIGH_MIN <= cid <= D.CHAIN_ID_MAX


def _fork_chain_id(fork) -> int:
    if isinstance(fork, int):
        return fork
    if isinstance(fork, dict):
        return int(fork["chain_id"])
    cid = getattr(fork, "chain_id")
    return int(cid() if callable(cid) else cid)


@dataclass(frozen=True)
class Share:
    key: str
    chain_id: int
    pre_graduation: float
    post_graduation: float
    collision_group: int
    colliding_with: Tuple[str, ...]


class ForkScheduler:
    """Equal-share scheduler over a set of human forks.

    Before graduation: round-robin, one fork per slot, so every fork gets 1/N of standalone slots
    (and a Qwencoin parent may already carry them merge-mined).
    Every parent carries one aux merkle tree. Non-colliding forks in the widened chain-ID space
    are in every tree; a group of forks sharing the same chain ID (the only collision AuxTree
    cannot separate by growing its height, since all ids are below 2^15) rotates across parents,
    one member per tree, so each member is carried in 1/group_size of parent blocks.
    """

    def __init__(self, forks: Sequence):
        self.forks = list(forks)
        if not self.forks:
            raise ValueError("no forks")
        raw_keys = [_fork_key(f, i) for i, f in enumerate(self.forks)]
        used: Dict[str, int] = {}
        self.keys: List[str] = []
        for i, k in enumerate(raw_keys):
            if k in used:
                used[k] += 1
                self.keys.append(f"{k}#{used[k]}")
            else:
                used[k] = 0
                self.keys.append(k)
        self.chain_ids = [_fork_chain_id(f) for f in self.forks]
        for cid in self.chain_ids:
            if not 1 <= cid <= D.CHAIN_ID_MAX:
                raise ValueError(f"chain_id {cid}: outside the encodable range 1..{D.CHAIN_ID_MAX}")
        self.groups: Dict[int, List[int]] = {}
        for i, cid in enumerate(self.chain_ids):
            self.groups.setdefault(cid, []).append(i)
        self._pre_cursor = 0
        self._parent_index = 0

    # ---- lookups
    def key_of(self, index: int) -> str:
        return self.keys[index]

    def index_of(self, key: str) -> int:
        return self.keys.index(key)

    def collision_groups(self) -> Dict[int, List[str]]:
        """chain_id -> keys of all forks sharing it, in input order."""
        return {cid: [self.keys[i] for i in idxs] for cid, idxs in sorted(self.groups.items())}

    # ---- before graduation: round-robin of standalone slots
    def round_robin_before_graduation(self, slots: Optional[int] = None, forks=None) -> List:
        """Return `slots` (default one full round) fork objects round-robin, advancing the cursor."""
        pool = list(self.forks if forks is None else forks)
        if not pool:
            return []
        count = len(pool) if slots is None else int(slots)
        out = [pool[(self._pre_cursor + i) % len(pool)] for i in range(count)]
        self._pre_cursor = (self._pre_cursor + count) % len(pool)
        return out

    def pre_graduation_share(self) -> Dict[str, float]:
        n = len(self.forks)
        return {k: 1.0 / n for k in self.keys}

    # ---- after graduation: one parent, one aux merkle tree
    def selection_for_parent(self, parent_index: int) -> List:
        """Forks whose aux hash goes into parent `parent_index`'s single aux merkle tree."""
        chosen: List[int] = []
        for cid in sorted(self.groups):
            members = self.groups[cid]
            if len(members) == 1:
                chosen.append(members[0])
            else:
                chosen.append(members[parent_index % len(members)])
        chosen.sort()
        return [self.forks[i] for i in chosen]

    def next_parent_selection(self) -> List:
        sel = self.selection_for_parent(self._parent_index)
        self._parent_index += 1
        return sel

    def aux_tree_leaves(self, aux_hashes: Dict[str, bytes], parent_index: int) -> Dict[int, bytes]:
        """chain_id -> aux block hash for one parent's single aux tree. aux_hashes: fork key -> hash."""
        leaves: Dict[int, bytes] = {}
        for fork in self.selection_for_parent(parent_index):
            i = self.forks.index(fork)
            leaves[self.chain_ids[i]] = aux_hashes[self.keys[i]]
        return leaves

    def aux_tree(self, aux_hashes: Dict[str, bytes], parent_index: int):
        """Build the AuxTree (hashfun.auxpow.AuxTree) one parent commits to."""
        from .auxpow import AuxTree
        return AuxTree(self.aux_tree_leaves(aux_hashes, parent_index))

    def post_graduation_share(self) -> Dict[str, float]:
        out: Dict[str, float] = {}
        for i, cid in enumerate(self.chain_ids):
            out[self.keys[i]] = 1.0 / len(self.groups[cid])
        return out

    # ---- reporting
    def shares(self, graduated: bool = False) -> Dict[str, float]:
        return self.post_graduation_share() if graduated else self.pre_graduation_share()

    def share_report(self) -> Dict[str, Share]:
        pre = self.pre_graduation_share()
        post = self.post_graduation_share()
        report: Dict[str, Share] = {}
        for i, cid in enumerate(self.chain_ids):
            key = self.keys[i]
            group = self.groups[cid]
            report[key] = Share(
                key=key,
                chain_id=cid,
                pre_graduation=pre[key],
                post_graduation=post[key],
                collision_group=len(group),
                colliding_with=tuple(self.keys[j] for j in group if j != i),
            )
        return report


# Friendly alias for callers that describe the policy by its rule.
EqualShareScheduler = ForkScheduler


def round_robin_before_graduation(forks: Sequence, slots: Optional[int] = None) -> List:
    """Stateless helper: the round-robin order of standalone slots before graduation."""
    return ForkScheduler(forks).round_robin_before_graduation(slots)


def collision_groups(forks: Sequence) -> Dict[int, List[str]]:
    return ForkScheduler(forks).collision_groups()
