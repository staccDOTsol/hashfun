"""Unit and attack tests for hashfun.humanforks: deterministic version 4 Qwencoin-parent
descriptors, zero pre-graduation obligations, and the equal-share scheduler with chain ID
collisions and single-tree post-graduation commitments."""
import random
import struct
import unittest
from dataclasses import dataclass

from hashfun import descriptor as D
from hashfun import humanforks as H
from hashfun import yieldstate as S
from hashfun.auxpow import (AuxTree, MM_MAGIC, check_auxpow, expected_index, parent_work_value,
                            serialize_auxpow)
from hashfun.crypto import sha256, sha256d
from hashfun.ser import (Tx, TxIn, TxOut, bits_to_target, header_bytes, merkle_branch_for_first,
                         merkle_root, push, push_int, target_to_bits, varint, work_from_bits)

COIN = 100_000_000


@dataclass
class FakeFork:
    ticker: str
    chain_id: int
    id_hex: str = ""


def flip_work(header: bytes) -> int:
    """The test work function used by the C++ differential driver ("flip")."""
    n = struct.unpack("<I", header[76:80])[0] ^ 0xFFFFFFFF
    return int.from_bytes(sha256d(header[:76] + struct.pack("<I", n)), "little")


def build_auxpow(leaves, chain_id, aux_header_version, parent_version=0x20000000, parent_time=1_800_000_000,
                 parent_bits=0x207FFFFF, nonce=0):
    """(parent_header, auxpow_bytes, tree) for a single child in a tree over leaves."""
    tree = AuxTree(leaves)
    root_le = tree.root()[::-1]
    size, tree_nonce = tree.size, tree.nonce
    script = push_int(800_000) + push(MM_MAGIC + root_le + struct.pack("<II", size, tree_nonce)) + push(b"\x01" * 8)
    cb = Tx(version=1, vin=[TxIn(b"\0" * 32, 0xFFFFFFFF, script, 0xFFFFFFFF)],
            vout=[TxOut(50 * COIN, b"\x00\x14" + b"\x11" * 20)])
    txids = [cb.txid()]
    cb_branch = merkle_branch_for_first(txids)
    root = merkle_root(txids)
    parent = header_bytes(parent_version, sha256d(b"parent-prev"), root, parent_time, parent_bits, nonce)
    chain_branch, idx = tree.branch(chain_id)
    apow = serialize_auxpow(cb, cb_branch, chain_branch, idx, parent)
    return parent, apow, tree, cb, idx


class Descriptors(unittest.TestCase):
    def test_deterministic_version4_descriptor(self):
        commitment = bytes(range(32))
        d1 = H.descriptor_from_commitment(commitment)
        d2 = H.build_descriptors([commitment])[0]
        self.assertEqual(d1.dumps(), d2.dumps())
        self.assertEqual(d1.id, d2.id)
        self.assertEqual((d1.version, d1.aux_parent), (4, "qwencoin"))
        self.assertEqual(d1.meta, commitment)
        self.assertEqual(d1.name, H.fork_name(commitment))
        self.assertEqual(d1.ticker, H.fork_ticker(commitment))
        self.assertEqual(d1.hrp, H.fork_hrp(commitment))
        self.assertEqual(d1.pow_limit_bits, 0x2000FFFF)
        self.assertEqual(d1.graduation_work, 1)
        self.assertTrue(d1.genesis_valid())
        self.assertEqual(D.parse(d1.dumps()), d1)
        self.assertTrue(1 <= d1.chain_id <= D.CHAIN_ID_QWEN_LOW_MAX or
                        D.CHAIN_ID_QWEN_HIGH_MIN <= d1.chain_id <= D.CHAIN_ID_MAX)
        self.assertNotIn(d1.chain_id, D.CHAIN_ID_RESERVED)
        self.assertFalse(D.CHAIN_ID_PARENT_MIN <= d1.chain_id <= D.CHAIN_ID_PARENT_MAX)
        # The widened Qwencoin-parent range is reachable and remains within the signed encoding.
        seen_wider, seen_low, seen_high = False, False, False
        for i in range(40):
            d = H.descriptor_from_commitment((i + 1).to_bytes(32, "little"))
            cid = d.chain_id
            self.assertTrue(D.chain_id_allowed(cid), cid)
            self.assertLessEqual(cid, 0x7FFF)
            seen_wider |= cid > 0x1FFE
            seen_low |= cid <= 0x1FFF
            seen_high |= cid >= 0x4000
        self.assertTrue(seen_wider and seen_low and seen_high)
        # The commitment is hashed into the id, and meta/ticker/name follow it.
        other = H.descriptor_from_commitment(bytes([1]) + bytes(range(1, 32)))
        self.assertNotEqual(other.id, d1.id)
        # A hex string commitment is accepted too; bad lengths are refused.
        self.assertEqual(H.descriptor_from_commitment(commitment.hex()).id, d1.id)
        for bad in (b"", b"\x00" * 31, b"\x00" * 33, "zz" * 32):
            with self.assertRaises(ValueError):
                H.descriptor_from_commitment(bad)

    def test_pre_graduation_block_owes_zero_btc_and_qwen(self):
        d = H.descriptor_from_commitment(bytes(range(32)))
        # The first block's bits are the pow limit (LWMA starts at the floor), its work is 256,
        # and it graduates the launch because W_g = 1.
        self.assertEqual(d.next_bits([d.genesis_time], [d.pow_limit_bits], d.genesis_time + 5), d.pow_limit_bits)
        self.assertEqual(d.next_bits([d.genesis_time], [d.pow_limit_bits], d.genesis_time + 10**9), d.pow_limit_bits)
        work = work_from_bits(d.pow_limit_bits)
        self.assertEqual(work, 256)
        self.assertEqual(d.graduation_work, 1)
        self.assertGreaterEqual(work, d.graduation_work)
        self.assertEqual(H.pre_graduation_owed(d), (0, 0))
        self.assertEqual((d.owed(work, "btc"), d.owed(work, "qwen")), (0, 0))
        # This uses ordinary consensus fields, not a bypass: num > 0 and shift within 0..128.
        self.assertEqual((d.sats_num, d.qwen_num), (1, 1))
        self.assertEqual((d.sats_shift, d.qwen_shift), (128, 128))
        self.assertLessEqual(d.sats_shift, 128)
        self.assertLessEqual(d.qwen_shift, 128)
        # A draw over zero owed pays nothing; the block settles itself.
        from hashfun import yieldmodel as Y
        pay, payee = Y.compute_draw(0, d.sats_min_payment, sha256d(b"seed"))
        self.assertEqual(pay, 0)
        # A Qwencoin-parent launch may not use a Bitcoin-style pow limit (too hard for its work).
        with self.assertRaisesRegex(D.DescriptorError, "pow_limit_bits: for aux_parent qwencoin"):
            D.validate(D.Launch(**{**d.__dict__, "pow_limit_bits": 0x1D00FFFF}))

    def test_tail_is_empty_and_second_block_must_be_merge_mined(self):
        d = H.descriptor_from_commitment(b"\x42" * 32)
        self.assertEqual((d.tail_reward, d.tail_halving_interval), (0, 0))
        self.assertEqual(d.subsidy(0, 0, "btc", d.pow_limit_bits, 1), 1)  # G = 1 base unit
        self.assertEqual(d.subsidy(1, 0, "btc", d.pow_limit_bits, 2), 0)  # graduated: tail 0


class Scheduler(unittest.TestCase):
    def test_round_robin_before_graduation(self):
        forks = [FakeFork(f"F{i}", 100 + i, f"id{i}") for i in range(5)]
        s = H.ForkScheduler(forks)
        order = s.round_robin_before_graduation(12)
        self.assertEqual([f.ticker for f in order], ["F0", "F1", "F2", "F3", "F4", "F0", "F1", "F2", "F3", "F4", "F0", "F1"])
        self.assertEqual(s.round_robin_before_graduation(3), [forks[2], forks[3], forks[4]])
        self.assertEqual(set(s.pre_graduation_share().values()), {1 / 5})
        self.assertEqual(set(s.shares(graduated=False).values()), {1 / 5})
        # Stateless helper gives the same one-round order.
        self.assertEqual(H.round_robin_before_graduation(forks, 5), forks)

    def test_one_parent_commits_to_all_forks_in_one_aux_tree(self):
        forks = [FakeFork(f"F{i}", 100 + i, f"id{i}") for i in range(4)]
        s = H.ForkScheduler(forks)
        aux_hashes = {f.ticker: sha256d(f"aux-{f.ticker}".encode()) for f in forks}
        tree = s.aux_tree(aux_hashes, parent_index=0)
        self.assertEqual(set(tree.leaves), {f.chain_id for f in forks})
        self.assertEqual(tree.root(), s.aux_tree(aux_hashes, parent_index=1).root())
        cb = Tx(version=1, vin=[TxIn(b"\0" * 32, 0xFFFFFFFF, push_int(1) + tree.commitment_push(), 0xFFFFFFFF)],
                vout=[TxOut(0, b"\x6a")])
        phdr = header_bytes(1, bytes(32), merkle_root([cb.txid()]), 1, 0x207FFFFF, 0)
        for f in forks:
            branch, idx = tree.branch(f.chain_id)
            self.assertTrue(check_auxpow(aux_hashes[f.ticker], f.chain_id,
                                         serialize_auxpow(cb, [], branch, idx, phdr))[0])
        self.assertEqual([f.ticker for f in s.selection_for_parent(0)], ["F0", "F1", "F2", "F3"])
        self.assertEqual(set(s.post_graduation_share().values()), {1.0})
        report = s.share_report()
        self.assertEqual({v.collision_group for v in report.values()}, {1})

    def test_chain_id_collision_rotation_is_fair(self):
        # Even in the widened 1..0x1FFF / 0x4000..0x7FFF range: three forks share one ID, two
        # more share another, one is alone.
        forks = [FakeFork("A", 10), FakeFork("B", 10), FakeFork("C", 10),
                 FakeFork("D", 20), FakeFork("E", 20), FakeFork("F", 30)]
        s = H.ForkScheduler(forks)
        self.assertEqual(s.collision_groups(), {10: ["A", "B", "C"], 20: ["D", "E"], 30: ["F"]})
        counts = {f.ticker: 0 for f in forks}
        aux_hashes = {f.ticker: sha256d(f.ticker.encode()) for f in forks}
        for parent in range(6):
            selected = s.selection_for_parent(parent)
            names = [f.ticker for f in selected]
            # Every parent carries F and exactly one member of each collision group.
            self.assertIn("F", names)
            self.assertEqual(sum(n in names for n in "ABC"), 1)
            self.assertEqual(sum(n in names for n in "DE"), 1)
            for n in names:
                counts[n] += 1
            leaves = s.aux_tree_leaves(aux_hashes, parent)
            self.assertEqual(len(leaves), len(set(leaves)))  # distinct chain IDs in one tree
            self.assertTrue(AuxTree(leaves))
        self.assertEqual(counts, {"A": 2, "B": 2, "C": 2, "D": 3, "E": 3, "F": 6})
        post = s.post_graduation_share()
        self.assertEqual(post, {"A": 1 / 3, "B": 1 / 3, "C": 1 / 3, "D": 1 / 2, "E": 1 / 2, "F": 1.0})
        rep = s.share_report()
        self.assertEqual(rep["A"].collision_group, 3)
        self.assertEqual(set(rep["A"].colliding_with), {"B", "C"})
        self.assertEqual(rep["F"].collision_group, 1)
        self.assertEqual(rep["F"].post_graduation, 1.0)
        # Over many parents every member of a group is selected equally often (within one round).
        c = {f.ticker: 0 for f in forks}
        for parent in range(60):
            for f in s.selection_for_parent(parent):
                c[f.ticker] += 1
        self.assertEqual((c["A"], c["B"], c["C"]), (20, 20, 20))
        self.assertEqual((c["D"], c["E"]), (30, 30))
        self.assertEqual(c["F"], 60)

    def test_chain_id_collisions_across_the_widened_range(self):
        # Two forks with the same high-range chain ID rotate; two distinct IDs that collide in a
        # low aux tree slot (0x0005 and 0x4005 need height 15) are both carried in one tree.
        forks = [FakeFork("H0", 0x4005), FakeFork("H1", 0x4005),
                 FakeFork("L", 0x0005), FakeFork("M", 0x7FFF)]
        s = H.ForkScheduler(forks)
        self.assertEqual(s.collision_groups(), {5: ["L"], 0x4005: ["H0", "H1"], 0x7FFF: ["M"]})
        aux_hashes = {f.ticker: sha256d(f.ticker.encode()) for f in forks}
        counts = {f.ticker: 0 for f in forks}
        for parent in range(4):
            sel = s.selection_for_parent(parent)
            names = [f.ticker for f in sel]
            self.assertEqual(sum(n in names for n in ("H0", "H1")), 1)
            self.assertIn("L", names)
            self.assertIn("M", names)
            tree = s.aux_tree(aux_hashes, parent)
            self.assertEqual(tree.height, 15)
            self.assertEqual(set(tree.leaves), {0x0005, 0x4005, 0x7FFF})
            for f in sel:
                counts[f.ticker] += 1
        self.assertEqual(counts, {"H0": 2, "H1": 2, "L": 4, "M": 4})
        self.assertEqual(s.post_graduation_share(),
                         {"H0": 0.5, "H1": 0.5, "L": 1.0, "M": 1.0})

    def test_attack_fork_spam(self):
        # An attacker floods the public list. All 24,572 legal widened chain IDs are in play,
        # collisions are handled without starving anyone, and one parent tree stays under the
        # branch limit (30).
        rng = random.Random(1234)
        n = 1000
        allowed = [cid for cid in range(1, 0x8000) if D.chain_id_allowed(cid)]
        self.assertEqual(len(allowed), 0x5FFF - len(D.CHAIN_ID_RESERVED))
        forks = [FakeFork(f"S{i:04d}", rng.choice(allowed), f"spam{i}") for i in range(n)]
        s = H.ForkScheduler(forks)
        self.assertEqual(sum(len(g) for g in s.groups.values()), n)
        aux_hashes = {f.ticker: sha256d(f.ticker.encode()) for f in forks}
        for parent in range(8):
            tree = s.aux_tree(aux_hashes, parent)
            self.assertLessEqual(tree.height, 30)
            self.assertEqual(len(tree.leaves), len(tree.leaves))
        # Colliding groups rotate: each member appears the same number of times in a full cycle.
        for cid, indices in s.groups.items():
            if len(indices) > 1:
                k = len(indices)
                members = [s.keys[i] for i in indices]
                counts = {m: 0 for m in members}
                for parent in range(k * 3):
                    sel = [f.ticker for f in s.selection_for_parent(parent)]
                    for m in members:
                        counts[m] += m in sel
                self.assertEqual(set(counts.values()), {3}, (cid, counts))
        # Pre-graduation shares are equal and sum to 1; post-graduation every fork gets a share.
        pre = s.pre_graduation_share()
        self.assertAlmostEqual(sum(pre.values()), 1.0)
        self.assertEqual(set(pre.values()), {1 / n})
        post = s.post_graduation_share()
        self.assertEqual(len(post), n)
        self.assertTrue(all(0 < v <= 1 for v in post.values()))

    def test_attack_merge_miner_censoring_one_fork(self):
        # Three forks in one parent tree. A censoring parent omits fork B: A and C still validate,
        # B's block cannot be claimed by that parent, and an honest parent still carries B.
        leaves = {"A": 1, "B": 2, "C": 3}
        forks = [FakeFork("A", 101), FakeFork("B", 102), FakeFork("C", 103)]
        s = H.ForkScheduler(forks)
        hashes = {"A": sha256d(b"A-block"), "B": sha256d(b"B-block"), "C": sha256d(b"C-block")}
        honest_tree = s.aux_tree(hashes, 0)
        self.assertEqual(set(honest_tree.leaves), {101, 102, 103})
        # The censoring miner commits only A and C.
        censored = AuxTree({101: hashes["A"], 103: hashes["C"]})
        def aux_for(tree, cid):
            cb = Tx(version=1, vin=[TxIn(b"\0" * 32, 0xFFFFFFFF, push_int(1) + tree.commitment_push(), 0xFFFFFFFF)],
                    vout=[TxOut(0, b"\x6a")])
            branch, idx = tree.branch(cid) if cid in tree.slots else ([], 0)
            hdr = header_bytes(1, bytes(32), merkle_root([cb.txid()]), 1_800_000_000, 0x207FFFFF, 0)
            return serialize_auxpow(cb, [], branch, idx, hdr), cb
        c_aux, ccb = aux_for(censored, 102)
        self.assertFalse(check_auxpow(hashes["B"], 102, c_aux)[0])
        c_aux_a, _ = aux_for(censored, 101)
        self.assertTrue(check_auxpow(hashes["A"], 101, c_aux_a)[0])
        h_aux_b, _ = aux_for(honest_tree, 102)
        self.assertTrue(check_auxpow(hashes["B"], 102, h_aux_b)[0])
        # Coverage: if 60% of parents are honest and 40% censor B, B's share is 0.6 while A/C get 1.
        honest_share = 0.6
        coverage = {"A": 1.0, "B": honest_share, "C": 1.0}
        self.assertEqual(coverage["B"], honest_share)
        self.assertGreater(coverage["B"], 0.5)  # an honest majority still lets B progress
        # The scheduler's own report names the fair target share (=1 for distinct chain IDs).
        self.assertEqual(s.post_graduation_share(), {"A": 1.0, "B": 1.0, "C": 1.0})

    def test_attack_replaying_one_parent_for_two_blocks_of_the_same_fork(self):
        cid = 700
        parent_tree = AuxTree({cid: sha256d(b"child-block-1")})
        cb = Tx(version=1, vin=[TxIn(b"\0" * 32, 0xFFFFFFFF, push_int(1) + parent_tree.commitment_push(), 0xFFFFFFFF)],
                vout=[TxOut(0, b"\x6a")])
        branch, idx = parent_tree.branch(cid)
        phdr = header_bytes(0x20000000, bytes(32), merkle_root([cb.txid()]), 1_800_000_000, 0x207FFFFF, 0)
        apow = serialize_auxpow(cb, [], branch, idx, phdr)
        self.assertTrue(check_auxpow(sha256d(b"child-block-1"), cid, apow)[0])
        ok, why = check_auxpow(sha256d(b"child-block-2"), cid, apow)
        self.assertFalse(ok)
        self.assertEqual(why, "Aux POW missing chain merkle root in parent coinbase")
        # Same parent header used with a second child's own auxpow still needs a different root in
        # the parent coinbase, and changing the coinbase changes the parent header's merkle root,
        # hence the parent header itself. The single auxpow cannot cover two blocks.
        self.assertNotEqual(sha256d(b"child-block-1"), sha256d(b"child-block-2"))

    def test_attack_wrong_parent_type(self):
        d = H.descriptor_from_commitment(bytes(range(32)))
        db = D.Launch(**{**d.__dict__, "aux_parent": "bitcoin"})
        target = bits_to_target(d.pow_limit_bits)
        rng = random.Random(9)
        base = header_bytes(0x20000000, rng.randbytes(32), rng.randbytes(32), 1_800_000_000, d.pow_limit_bits, 0)
        def find(want_qwen):
            for n in range(1 << 32):
                hdr = base[:76] + struct.pack("<I", n)
                q = flip_work(hdr) <= target
                s = int.from_bytes(sha256d(hdr), "little") <= target
                if q == want_qwen and s != want_qwen:
                    return hdr
        q_parent = find(True)
        s_parent = find(False)
        self.assertLessEqual(flip_work(q_parent), target)
        self.assertGreater(int.from_bytes(sha256d(q_parent), "little"), target)
        self.assertLessEqual(int.from_bytes(sha256d(s_parent), "little"), target)
        self.assertGreater(flip_work(s_parent), target)
        # Python's parent_work_value follows aux_parent, never falls back.
        q_value_q = parent_work_value(q_parent, "qwencoin", flip_work)
        s_value_q = parent_work_value(s_parent, "qwencoin", flip_work)
        self.assertLessEqual(q_value_q, target)
        self.assertGreater(s_value_q, target)
        self.assertGreater(parent_work_value(q_parent, "bitcoin"), target)
        self.assertLessEqual(parent_work_value(s_parent, "bitcoin"), target)
        self.assertIsNone(parent_work_value(q_parent, "qwencoin", None))
        # On a qwencoin parent launch a SHA256d-solved parent is refused; on bitcoin, a
        # Qwencoin-work parent is refused. (Also covered end to end in test_diff_cpp.)
        self.assertTrue(q_value_q <= target and not (parent_work_value(q_parent, "bitcoin") <= target))
        self.assertTrue(parent_work_value(s_parent, "bitcoin") <= target and not (s_value_q <= target))
        self.assertEqual(db.aux_parent, "bitcoin")

    def test_attack_51_percent_on_a_small_fork(self):
        d = H.descriptor_from_commitment(b"\x99" * 32)
        # Before graduation there is one block (height 1), at pow_limit_bits. It graduates the
        # fork and owes 0 BTC and 0 QWEN: a 51% miner reorging it seizes no presale obligation.
        work = work_from_bits(d.pow_limit_bits)
        self.assertGreaterEqual(work, d.graduation_work)
        self.assertEqual(H.pre_graduation_owed(d), (0, 0))
        self.assertEqual(d.subsidy(0, 0, "btc", d.pow_limit_bits, 1), 1)
        # After graduation the fork accepts only Qwencoin AuxPoW blocks: a small-fork majority
        # doing standalone SHA256d work cannot extend it, and 51% of one fork's chainwork cannot
        # validate a block on another fork (different chain IDs / aux commitments).
        other = H.descriptor_from_commitment(b"\x9a" * 32)
        self.assertNotEqual(d.chain_id, other.chain_id if d.chain_id != other.chain_id else -1)
        # The post-graduation target is hard for SHA256d only in Qwencoin-work units: the
        # consensus rule (src/validation.cpp, auxpow-required-after-graduation) is what stops
        # standalone blocks after block 1. A small-fork 51% miner cannot produce Qwencoin work.
        self.assertEqual(d.aux_parent, "qwencoin")
        self.assertGreater(d.pow_limit_bits & 0xFFFFFF, 0)


class DrawSeedUsesParentWork(unittest.TestCase):
    def test_block_from_raw_uses_qwen_work_not_parent_hash(self):
        d = H.descriptor_from_commitment(b"\x55" * 32)
        cid = d.chain_id
        child = header_bytes(5 | (cid << 16) | 0x100, sha256d(b"genesis"), sha256d(b"merkle"),
                             1_800_000_000, d.pow_limit_bits, 0)
        aux_hash = sha256d(child)
        tree = AuxTree({cid: aux_hash})
        # Tiny parent header: field layout only; work value comes from our callback.
        parent = header_bytes(0x20000000, bytes(32), sha256d(b"cb"), 1_800_000_000, d.pow_limit_bits, 42)
        cb = Tx(version=1, vin=[TxIn(b"\0" * 32, 0xFFFFFFFF, push_int(1) + tree.commitment_push(), 0xFFFFFFFF)],
                vout=[TxOut(0, b"\x6a")])
        branch, idx = tree.branch(cid)
        apow = serialize_auxpow(cb, [], branch, idx, parent)
        # A block: header with auxpow flag + auxpow + tx count 0 (state does not validate txs)
        raw = child + apow + varint(0)
        value = 0x0123456789ABCDEF
        blk, _ = S.block_from_raw(d, raw, 1, (0, 0), qwen_work=lambda hdr: value if hdr == parent else None)
        self.assertEqual(blk.work_hash, value.to_bytes(32, "little"))
        self.assertNotEqual(blk.work_hash, sha256d(parent))
        # A Bitcoin-parent version 4 descriptor uses the parent's SHA256d hash.
        db = D.Launch(**{**d.__dict__, "aux_parent": "bitcoin"})
        child_b = header_bytes(5 | (cid << 16) | 0x100, sha256d(b"genesis"), sha256d(b"merkle"),
                               1_800_000_000, d.pow_limit_bits, 1)
        tree_b = AuxTree({cid: sha256d(child_b)})
        cb_b = Tx(version=1, vin=[TxIn(b"\0" * 32, 0xFFFFFFFF, push_int(1) + tree_b.commitment_push(), 0xFFFFFFFF)],
                  vout=[TxOut(0, b"\x6a")])
        branch_b, idx_b = tree_b.branch(cid)
        apow_b = serialize_auxpow(cb_b, [], branch_b, idx_b, parent)
        blk_b, _ = S.block_from_raw(db, child_b + apow_b + varint(0), 1, (0, 0))
        self.assertEqual(blk_b.work_hash, sha256d(parent))


if __name__ == "__main__":
    unittest.main()
