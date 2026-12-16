// Copyright (c) 2014-2025 Daniel Kraft
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <auxpow.h>
#include <kernel/launch.h>
#include <launchcurve.h>
#include <launchyield.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <node/block_template_manager.h>
#include <validation.h>
#include <pow.h>
#include <primitives/block.h>
#include <rpc/auxpow_miner.h>
#include <script/script.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <uint256.h>
#include <univalue.h>

#include <test/util/setup_common.h>
#include <test/util/txmempool.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <vector>

/* No space between BOOST_AUTO_TEST_SUITE and '(', so that extraction of
   the test-suite name works with grep as done in the Makefile.  */
BOOST_AUTO_TEST_SUITE(auxpow_tests)

/* ************************************************************************** */

/**
 * Tamper with a uint256 (modify it).
 * @param num The number to modify.
 */
static void
tamperWith (uint256& num)
{
  arith_uint256 modifiable = UintToArith256 (num);
  modifiable += 1;
  num = ArithToUint256 (modifiable);
}

/**
 * Helper class that is friend to CAuxPow and makes the internals accessible
 * to the test code.
 */
class CAuxPowForTest : public CAuxPow
{

public:

  explicit inline CAuxPowForTest (CTransactionRef txIn)
    : CAuxPow (std::move (txIn))
  {}

  using CAuxPow::coinbaseTx;
  using CAuxPow::vMerkleBranch;
  using CAuxPow::vChainMerkleBranch;
  using CAuxPow::nChainIndex;
  using CAuxPow::parentBlock;

  using CAuxPow::CheckMerkleBranch;

};

/**
 * Utility class to construct auxpow's and manipulate them.  This is used
 * to simulate various scenarios.
 */
class CAuxpowBuilder
{
public:

  /** The parent block (with coinbase, not just header).  */
  CBlock parentBlock;

  /** The auxpow's merkle branch (connecting it to the coinbase).  */
  std::vector<uint256> auxpowChainMerkleBranch;
  /** The auxpow's merkle tree index.  */
  int auxpowChainIndex;

  /**
   * Initialise everything.
   * @param baseVersion The parent block's base version to use.
   * @param chainId The parent block's chain ID to use.
   */
  CAuxpowBuilder (int baseVersion, int chainId);

  /**
   * Set the coinbase's script.
   * @param scr Set it to this script.
   */
  void setCoinbase (const CScript& scr);

  /**
   * Build the auxpow merkle branch.  The member variables will be
   * set accordingly.  This has to be done before constructing the coinbase
   * itself (which must contain the root merkle hash).  When we have the
   * coinbase afterwards, the member variables can be used to initialise
   * the CAuxPow object from it.
   * @param hashAux The merge-mined chain's block hash.
   * @param h Height of the merkle tree to build.
   * @param index Index to use in the merkle tree.
   * @return The root hash, with reversed endian.
   */
  valtype buildAuxpowChain (const uint256& hashAux, unsigned h, int index);

  /**
   * Build the finished CAuxPow object.  We assume that the auxpowChain
   * member variables are already set.  We use the passed in transaction
   * as the base.  It should (probably) be the parent block's coinbase.
   * @param tx The base tx to use.
   * @return The constructed CAuxPow object.
   */
  CAuxPow get (const CTransactionRef tx) const;

  /**
   * Build the finished CAuxPow object from the parent block's coinbase.
   * @return The constructed CAuxPow object.
   */
  inline CAuxPow
  get () const
  {
    assert (!parentBlock.vtx.empty ());
    return get (parentBlock.vtx[0]);
  }

  /**
   * Returns the finished CAuxPow object and returns it as std::unique_ptr.
   */
  inline std::unique_ptr<CAuxPow>
  getUnique () const
  {
    return std::unique_ptr<CAuxPow>(new CAuxPow (get ()));
  }

  /**
   * Build a data vector to be included in the coinbase.  It consists
   * of the aux hash, the merkle tree size and the nonce.  Optionally,
   * the header can be added as well.
   * @param header Add the header?
   * @param hashAux The aux merkle root hash.
   * @param h Height of the merkle tree.
   * @param nonce The nonce value to use.
   * @return The constructed data.
   */
  static valtype buildCoinbaseData (bool header, const valtype& auxRoot,
                                    unsigned h, int nonce);

};

CAuxpowBuilder::CAuxpowBuilder (int baseVersion, int chainId)
  : auxpowChainIndex(-1)
{
  parentBlock.SetBaseVersion(baseVersion, chainId);
}

void
CAuxpowBuilder::setCoinbase (const CScript& scr)
{
  CMutableTransaction mtx;
  mtx.vin.resize (1);
  mtx.vin[0].prevout.SetNull ();
  mtx.vin[0].scriptSig = scr;

  parentBlock.vtx.clear ();
  parentBlock.vtx.push_back (MakeTransactionRef (std::move (mtx)));
  parentBlock.hashMerkleRoot = BlockMerkleRoot (parentBlock);
}

valtype
CAuxpowBuilder::buildAuxpowChain (const uint256& hashAux, unsigned h, int index)
{
  auxpowChainIndex = index;

  /* Just use "something" for the branch.  Doesn't really matter.  */
  auxpowChainMerkleBranch.clear ();
  for (unsigned i = 0; i < h; ++i)
    auxpowChainMerkleBranch.push_back (ArithToUint256 (arith_uint256 (i)));

  const uint256 hash
    = CAuxPowForTest::CheckMerkleBranch (hashAux, auxpowChainMerkleBranch,
                                         index);

  valtype res = ToByteVector (hash);
  std::reverse (res.begin (), res.end ());

  return res;
}

CAuxPow
CAuxpowBuilder::get (const CTransactionRef tx) const
{
  LOCK(cs_main);

  CAuxPowForTest res(tx);
  res.vMerkleBranch = TransactionMerklePath (parentBlock, 0);

  res.vChainMerkleBranch = auxpowChainMerkleBranch;
  res.nChainIndex = auxpowChainIndex;
  res.parentBlock = parentBlock;

  return res;
}

valtype
CAuxpowBuilder::buildCoinbaseData (bool header, const valtype& auxRoot,
                                   unsigned h, int nonce)
{
  valtype res;

  if (header)
    res.insert (res.end (),
                pchMergedMiningHeader,
                pchMergedMiningHeader + sizeof (pchMergedMiningHeader));
  res.insert (res.end (), auxRoot.begin (), auxRoot.end ());

  int size = (1 << h);
  for (int i = 0; i < 4; ++i)
    {
      res.insert (res.end (), size & 0xFF);
      size >>= 8;
    }
  for (int i = 0; i < 4; ++i)
    {
      res.insert (res.end (), nonce & 0xFF);
      nonce >>= 8;
    }

  return res;
}

/* ************************************************************************** */

BOOST_FIXTURE_TEST_CASE (check_auxpow, BasicTestingSetup)
{
  const Consensus::Params& params = Params ().GetConsensus ();
  CAuxpowBuilder builder(5, 42);
  CAuxPow auxpow;

  const uint256 hashAux = ArithToUint256 (arith_uint256(12345));
  const int32_t ourChainId = params.nAuxpowChainId;
  const unsigned height = 30;
  const int nonce = 7;
  int index;

  valtype auxRoot, data;
  CScript scr;

  /* Build a correct auxpow.  The height is the maximally allowed one.  */
  index = CAuxPow::getExpectedIndex (nonce, ourChainId, height);
  auxRoot = builder.buildAuxpowChain (hashAux, height, index);
  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  scr = (CScript () << 2809 << 2013);
  scr = (scr << OP_2 << data);
  builder.setCoinbase (scr);
  BOOST_CHECK (builder.get ().check (hashAux, ourChainId, params));

  /* An auxpow without any inputs in the parent coinbase tx should be
     handled gracefully (and be considered invalid).  */
  CMutableTransaction mtx(*builder.parentBlock.vtx[0]);
  mtx.vin.clear ();
  builder.parentBlock.vtx.clear ();
  builder.parentBlock.vtx.push_back (MakeTransactionRef (std::move (mtx)));
  builder.parentBlock.hashMerkleRoot = BlockMerkleRoot (builder.parentBlock);
  BOOST_CHECK (!builder.get ().check (hashAux, ourChainId, params));

  /* Check that the auxpow is invalid if we change either the aux block's
     hash or the chain ID.  */
  uint256 modifiedAux(hashAux);
  tamperWith (modifiedAux);
  BOOST_CHECK (!builder.get ().check (modifiedAux, ourChainId, params));
  BOOST_CHECK (!builder.get ().check (hashAux, ourChainId + 1, params));

  /* Non-coinbase parent tx should fail.  Note that we can't just copy
     the coinbase literally, as we have to get a tx with different hash.  */
  const CTransactionRef oldCoinbase = builder.parentBlock.vtx[0];
  builder.setCoinbase (scr << 5);
  builder.parentBlock.vtx.push_back (oldCoinbase);
  builder.parentBlock.hashMerkleRoot = BlockMerkleRoot (builder.parentBlock);
  auxpow = builder.get (builder.parentBlock.vtx[0]);
  BOOST_CHECK (auxpow.check (hashAux, ourChainId, params));
  auxpow = builder.get (builder.parentBlock.vtx[1]);
  BOOST_CHECK (!auxpow.check (hashAux, ourChainId, params));

  /* The parent chain can't have the same chain ID.  */
  CAuxpowBuilder builder2(builder);
  builder2.parentBlock.SetChainId (100);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));
  builder2.parentBlock.SetChainId (ourChainId);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  /* Disallow too long merkle branches.  */
  builder2 = builder;
  index = CAuxPow::getExpectedIndex (nonce, ourChainId, height + 1);
  auxRoot = builder2.buildAuxpowChain (hashAux, height + 1, index);
  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height + 1, nonce);
  scr = (CScript () << 2809 << 2013);
  scr = (scr << OP_2 << data);
  builder2.setCoinbase (scr);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  /* Verify that we compare correctly to the parent block's merkle root.  */
  builder2 = builder;
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));
  tamperWith (builder2.parentBlock.hashMerkleRoot);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  /* Build a non-header legacy version and check that it is also accepted.  */
  builder2 = builder;
  index = CAuxPow::getExpectedIndex (nonce, ourChainId, height);
  auxRoot = builder2.buildAuxpowChain (hashAux, height, index);
  data = CAuxpowBuilder::buildCoinbaseData (false, auxRoot, height, nonce);
  scr = (CScript () << 2809 << 2013);
  scr = (scr << OP_2 << data);
  builder2.setCoinbase (scr);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));

  /* However, various attempts at smuggling two roots in should be detected.  */

  const valtype wrongAuxRoot
    = builder2.buildAuxpowChain (modifiedAux, height, index);
  valtype data2
    = CAuxpowBuilder::buildCoinbaseData (false, wrongAuxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data << data2);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));
  builder2.setCoinbase (CScript () << data2 << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  data2 = CAuxpowBuilder::buildCoinbaseData (true, wrongAuxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data << data2);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));
  builder2.setCoinbase (CScript () << data2 << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data << data2);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));
  builder2.setCoinbase (CScript () << data2 << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  data2 = CAuxpowBuilder::buildCoinbaseData (false, wrongAuxRoot,
                                             height, nonce);
  builder2.setCoinbase (CScript () << data << data2);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));
  builder2.setCoinbase (CScript () << data2 << data);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));

  /* Verify that the appended nonce/size values are checked correctly.  */

  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));

  data.pop_back ();
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height - 1, nonce);
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce + 3);
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  /* Put the aux hash in an invalid merkle tree position.  */

  auxRoot = builder.buildAuxpowChain (hashAux, height, index + 1);
  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (!builder2.get ().check (hashAux, ourChainId, params));

  auxRoot = builder.buildAuxpowChain (hashAux, height, index);
  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  builder2.setCoinbase (CScript () << data);
  BOOST_CHECK (builder2.get ().check (hashAux, ourChainId, params));
}

/* ************************************************************************** */

/**
 * Mine a block (assuming minimal difficulty) that either matches
 * or doesn't match the difficulty target specified in the block header.
 * @param block The block to mine (by updating nonce).
 * @param ok Whether the block should be ok for PoW.
 * @param nBits Use this as difficulty if specified.
 */
static void
mineBlock (CBlockHeader& block, bool ok, int nBits = -1)
{
  if (nBits == -1)
    nBits = block.nBits;

  arith_uint256 target;
  target.SetCompact (nBits);

  block.nNonce = 0;
  while (true)
    {
      const bool nowOk = (UintToArith256 (block.GetHash ()) <= target);
      if ((ok && nowOk) || (!ok && !nowOk))
        break;

      ++block.nNonce;
    }

  if (ok)
    BOOST_CHECK (CheckProofOfWork (block.GetHash (), nBits, Params().GetConsensus()));
  else
    BOOST_CHECK (!CheckProofOfWork (block.GetHash (), nBits, Params().GetConsensus()));
}

BOOST_FIXTURE_TEST_CASE (auxpow_pow, BasicTestingSetup)
{
  /* Use regtest parameters to allow mining with easy difficulty.  */
  SelectParams (ChainType::REGTEST);
  const Consensus::Params& params = Params ().GetConsensus ();

  const arith_uint256 target = (~arith_uint256 (0) >> 1);
  CBlockHeader block;
  block.nBits = target.GetCompact ();

  /* Verify the block version checks.  */

  block.nVersion = 1;
  mineBlock (block, true);
  BOOST_CHECK (CheckProofOfWork (block, params));

  block.nVersion = 2;
  mineBlock (block, true);
  BOOST_CHECK (!CheckProofOfWork (block, params));

  block.SetBaseVersion (2, params.nAuxpowChainId);
  mineBlock (block, true);
  BOOST_CHECK (CheckProofOfWork (block, params));

  block.SetChainId (params.nAuxpowChainId + 1);
  mineBlock (block, true);
  BOOST_CHECK (!CheckProofOfWork (block, params));

  /* Check the case when the block does not have auxpow (this is true
     right now).  */

  block.SetChainId (params.nAuxpowChainId);
  block.SetAuxpowVersion (true);
  mineBlock (block, true);
  BOOST_CHECK (!CheckProofOfWork (block, params));

  block.SetAuxpowVersion (false);
  mineBlock (block, true);
  BOOST_CHECK (CheckProofOfWork (block, params));
  mineBlock (block, false);
  BOOST_CHECK (!CheckProofOfWork (block, params));

  /* ****************************************** */
  /* Check the case that the block has auxpow.  */

  CAuxpowBuilder builder(5, 42);
  CAuxPow auxpow;
  const int32_t ourChainId = params.nAuxpowChainId;
  const unsigned height = 3;
  const int nonce = 7;
  const int index = CAuxPow::getExpectedIndex (nonce, ourChainId, height);
  valtype auxRoot, data;

  /* Valid auxpow, PoW check of parent block.  */
  block.SetAuxpowVersion (true);
  auxRoot = builder.buildAuxpowChain (block.GetHash (), height, index);
  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  builder.setCoinbase (CScript () << data);
  mineBlock (builder.parentBlock, false, block.nBits);
  block.SetAuxpow (builder.getUnique ());
  BOOST_CHECK (!CheckProofOfWork (block, params));
  mineBlock (builder.parentBlock, true, block.nBits);
  block.SetAuxpow (builder.getUnique ());
  BOOST_CHECK (CheckProofOfWork (block, params));

  /* Mismatch between auxpow being present and block.nVersion.  Note that
     block.SetAuxpow sets also the version and that we want to ensure
     that the block hash itself doesn't change due to version changes.
     This requires some work arounds.  */
  block.SetAuxpowVersion (false);
  const uint256 hashAux = block.GetHash ();
  auxRoot = builder.buildAuxpowChain (hashAux, height, index);
  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  builder.setCoinbase (CScript () << data);
  mineBlock (builder.parentBlock, true, block.nBits);
  block.SetAuxpow (builder.getUnique ());
  BOOST_CHECK (hashAux != block.GetHash ());
  block.SetAuxpowVersion (false);
  BOOST_CHECK (hashAux == block.GetHash ());
  BOOST_CHECK (!CheckProofOfWork (block, params));

  /* Modifying the block invalidates the PoW.  */
  block.SetAuxpowVersion (true);
  auxRoot = builder.buildAuxpowChain (block.GetHash (), height, index);
  data = CAuxpowBuilder::buildCoinbaseData (true, auxRoot, height, nonce);
  builder.setCoinbase (CScript () << data);
  mineBlock (builder.parentBlock, true, block.nBits);
  block.SetAuxpow (builder.getUnique ());
  BOOST_CHECK (CheckProofOfWork (block, params));
  tamperWith (block.hashMerkleRoot);
  BOOST_CHECK (!CheckProofOfWork (block, params));
}

/* ************************************************************************** */

namespace {

int g_qwen_work_calls = 0;

/** A test work function for Qwencoin parents, deliberately different from SHA256d. */
uint256 FlipQwenWork(const CPureBlockHeader& header)
{
    CPureBlockHeader flipped = header;
    flipped.nNonce ^= 0xffffffffu;
    return flipped.GetHash();
}

uint256 CountingFlipQwenWork(const CPureBlockHeader& header)
{
    ++g_qwen_work_calls;
    return FlipQwenWork(header);
}

} // namespace

BOOST_FIXTURE_TEST_CASE(auxpow_qwencoin_parent, BasicTestingSetup)
{
    SelectParams(ChainType::REGTEST);
    Consensus::Params qparams = Params().GetConsensus();
    qparams.launch_enabled = true;
    qparams.launch_aux_qwencoin = true;
    arith_uint256 pow_limit;
    pow_limit.SetCompact(0x207fffff);
    qparams.powLimit = ArithToUint256(pow_limit);
    const uint32_t aux_bits = 0x2000ffff;
    const arith_uint256 target = *DeriveTarget(aux_bits, qparams.powLimit);

    auto make_child = [&](CBlockHeader& child) {
        child.SetNull();
        child.nVersion = 5;
        child.nTime = 1'800'000'000;
        child.nBits = aux_bits;
        child.hashPrevBlock = uint256::ONE;
        child.hashMerkleRoot = uint256::ONE;
        child.SetBaseVersion(5, qparams.nAuxpowChainId);
        child.SetAuxpowVersion(true);
    };

    auto build_aux = [&](CBlockHeader& child, CAuxpowBuilder& builder, CBlock& parent, bool qwen_work) {
        const unsigned height = 3;
        const int nonce = 7;
        const int index = CAuxPow::getExpectedIndex(nonce, qparams.nAuxpowChainId, height);
        const valtype aux_root = builder.buildAuxpowChain(child.GetHash(), height, index);
        const valtype data = CAuxpowBuilder::buildCoinbaseData(true, aux_root, height, nonce);
        builder.setCoinbase(CScript() << data);
        parent.nBits = aux_bits;
        parent.nNonce = 0;
        for (;;) {
            const uint256 value = qwen_work ? FlipQwenWork(parent) : parent.GetHash();
            if (UintToArith256(value) <= target) break;
            ++parent.nNonce;
        }
        child.SetAuxpow(builder.getUnique());
    };

    // A parent mined for Qwencoin's work is accepted; the same parent header's SHA256d hash is not.
    CBlockHeader qchild;
    make_child(qchild);
    CAuxpowBuilder qbuilder(5, 42);
    build_aux(qchild, qbuilder, qbuilder.parentBlock, true);
    launchyield::UnloadQworkTable();
    launchyield::SetQwenWorkForTests(&FlipQwenWork);
    BOOST_CHECK(launchyield::QworkLoaded());
    BOOST_CHECK(CheckProofOfWork(qchild, qparams));

    // On a Bitcoin-parent launch, a Qwencoin parent is refused.
    Consensus::Params bparams = qparams;
    bparams.launch_aux_qwencoin = false;
    BOOST_CHECK(!CheckProofOfWork(qchild, bparams));

    // A parent mined for SHA256d is refused on a Qwencoin-parent launch.
    CBlockHeader schild;
    make_child(schild);
    CAuxpowBuilder sbuilder(5, 42);
    CBlock& sparent = sbuilder.parentBlock;
    {
        const unsigned height = 3;
        const int nonce = 7;
        const int index = CAuxPow::getExpectedIndex(nonce, qparams.nAuxpowChainId, height);
        const valtype aux_root = sbuilder.buildAuxpowChain(schild.GetHash(), height, index);
        const valtype data = CAuxpowBuilder::buildCoinbaseData(true, aux_root, height, nonce);
        sbuilder.setCoinbase(CScript() << data);
        sparent.nBits = aux_bits;
        sparent.nNonce = 0;
        for (;;) {
            const uint256 hash = sparent.GetHash();
            if (UintToArith256(hash) <= target && UintToArith256(FlipQwenWork(sparent)) > target) break;
            ++sparent.nNonce;
            // Avoid wasting time on the rare nonce where both work functions pass.
        }
        schild.SetAuxpow(sbuilder.getUnique());
    }
    launchyield::UnloadQworkTable();
    BOOST_CHECK(CheckProofOfWork(schild, bparams));
    BOOST_CHECK(!CheckProofOfWork(schild, qparams));

    // The cheap structural auxpow check runs before any expensive Qwencoin work pass, and a
    // per-message budget bounds those passes.
    {
        CBlockHeader bad = qchild;
        tamperWith(bad.hashMerkleRoot);
        launchyield::UnloadQworkTable();
        g_qwen_work_calls = 0;
        launchyield::SetQwenWorkForTests(&CountingFlipQwenWork);
        BOOST_CHECK(!CheckProofOfWork(bad, qparams));
        BOOST_CHECK_EQUAL(g_qwen_work_calls, 0);

        launchyield::UnloadQworkTable();
        g_qwen_work_calls = 0;
        int budget = 0;
        bool over = false;
        BOOST_CHECK(!CheckProofOfWork(qchild, qparams, &budget, &over));
        BOOST_CHECK(over);
        BOOST_CHECK_EQUAL(budget, 0);
        BOOST_CHECK_EQUAL(g_qwen_work_calls, 0);

        budget = 1;
        over = false;
        launchyield::UnloadQworkTable();
        BOOST_CHECK(CheckProofOfWork(qchild, qparams, &budget, &over));
        BOOST_CHECK(!over);
        BOOST_CHECK_EQUAL(budget, 0);
        BOOST_CHECK_EQUAL(g_qwen_work_calls, 1);

        // Without the work table, a Qwencoin parent is never accepted unverified.
        launchyield::SetQwenWorkForTests(nullptr);
        launchyield::UnloadQworkTable();
        BOOST_CHECK(!launchyield::QworkLoaded());
        BOOST_CHECK(!CheckProofOfWork(qchild, qparams));
    }

    // The widened Qwencoin-parent chain-id range reaches 0x7FFF and fits a positive signed
    // nVersion with the auxpow flag and the curve bit; the strict chain-id check still refuses a
    // parent whose nVersion has the child's chain id.
    {
        Consensus::Params hparams = qparams;
        hparams.nAuxpowChainId = LAUNCH_CHAIN_ID_MAX;
        CBlockHeader hchild;
        hchild.SetNull();
        hchild.nTime = 1'800'000'000;
        hchild.nBits = aux_bits;
        hchild.hashPrevBlock = uint256::ONE;
        hchild.hashMerkleRoot = uint256::ONE;
        hchild.SetBaseVersion(4, hparams.nAuxpowChainId);
        hchild.nVersion |= LAUNCH_VERSION_QWEN;
        hchild.SetAuxpowVersion(true);
        BOOST_CHECK_GT(hchild.nVersion, 0);
        BOOST_CHECK_EQUAL(hchild.GetChainId(), LAUNCH_CHAIN_ID_MAX);
        BOOST_CHECK_EQUAL(hchild.GetBaseVersion(), 4);
        BOOST_CHECK(hchild.IsAuxpow());
        BOOST_CHECK((hchild.nVersion & LAUNCH_VERSION_QWEN) != 0);

        CAuxpowBuilder hbuilder(5, 42);
        const unsigned height = 3;
        const int nonce = 7;
        const int index = CAuxPow::getExpectedIndex(nonce, hparams.nAuxpowChainId, height);
        const valtype aux_root = hbuilder.buildAuxpowChain(hchild.GetHash(), height, index);
        const valtype data = CAuxpowBuilder::buildCoinbaseData(true, aux_root, height, nonce);
        hbuilder.setCoinbase(CScript() << data);
        CBlock& hparent = hbuilder.parentBlock;
        hparent.nBits = aux_bits;
        hparent.nNonce = 0;
        while (UintToArith256(FlipQwenWork(hparent)) > target) ++hparent.nNonce;
        hchild.SetAuxpow(hbuilder.getUnique());
        launchyield::UnloadQworkTable();
        launchyield::SetQwenWorkForTests(&FlipQwenWork);
        BOOST_CHECK(CheckProofOfWork(hchild, hparams));

        // A parent with the same huge chain id is refused by CAuxPow::check (strict chain id).
        Consensus::Params same = hparams;
        CBlockHeader hchild2;
        hchild2.SetNull();
        hchild2.nTime = 1'800'000'000;
        hchild2.nBits = aux_bits;
        hchild2.hashPrevBlock = uint256::ONE;
        hchild2.hashMerkleRoot = uint256::ONE;
        hchild2.SetBaseVersion(4, same.nAuxpowChainId);
        hchild2.nVersion |= LAUNCH_VERSION_QWEN;
        hchild2.SetAuxpowVersion(true);
        CAuxpowBuilder sames(4, LAUNCH_CHAIN_ID_MAX);
        const int same_index = CAuxPow::getExpectedIndex(nonce, same.nAuxpowChainId, height);
        const valtype same_root = sames.buildAuxpowChain(hchild2.GetHash(), height, same_index);
        const valtype same_data = CAuxpowBuilder::buildCoinbaseData(true, same_root, height, nonce);
        sames.setCoinbase(CScript() << same_data);
        CBlock& same_parent = sames.parentBlock;
        same_parent.nBits = aux_bits;
        same_parent.nNonce = 0;
        while (UintToArith256(FlipQwenWork(same_parent)) > target) ++same_parent.nNonce;
        hchild2.SetAuxpow(sames.getUnique());
        BOOST_CHECK_EQUAL(same_parent.GetChainId(), LAUNCH_CHAIN_ID_MAX);
        BOOST_CHECK(!hchild2.auxpow->check(hchild2.GetHash(), hchild2.GetChainId(), same));
        BOOST_CHECK(!CheckProofOfWork(hchild2, same));
    }
    launchyield::SetQwenWorkForTests(nullptr);
    launchyield::UnloadQworkTable();
}

BOOST_FIXTURE_TEST_CASE(auxpow_chain_id_encoding_and_pre_graduation_policy, BasicTestingSetup)
{
    // Max encodable chain id and low flag bits.
    CPureBlockHeader maxhdr;
    maxhdr.SetBaseVersion(4, LAUNCH_CHAIN_ID_MAX);
    maxhdr.SetAuxpowVersion(true);
    maxhdr.nVersion |= LAUNCH_VERSION_QWEN;
    BOOST_CHECK_GT(maxhdr.nVersion, 0);
    BOOST_CHECK_EQUAL(maxhdr.GetChainId(), LAUNCH_CHAIN_ID_MAX);
    BOOST_CHECK_EQUAL(maxhdr.GetBaseVersion(), 4);
    BOOST_CHECK(maxhdr.IsAuxpow());
    BOOST_CHECK_EQUAL(CPureBlockHeader::GetBaseVersion(maxhdr.nVersion), 4);
    CPureBlockHeader parent;
    parent.nVersion = 0x20000000; // a BIP9 Qwencoin/Bitcoin parent header
    BOOST_CHECK_EQUAL(parent.GetChainId(), LAUNCH_CHAIN_ID_PARENT_MIN);
    BOOST_CHECK(LAUNCH_CHAIN_ID_PARENT_MIN <= parent.GetChainId() && parent.GetChainId() <= LAUNCH_CHAIN_ID_PARENT_MAX);

    SelectParams(ChainType::REGTEST);
    Consensus::Params params = Params().GetConsensus();
    params.launch_enabled = true;
    params.launch_aux_qwencoin = false;
    BOOST_CHECK(!LaunchAuxpowBeforeGraduationAllowed(params));
    params.launch_aux_qwencoin = true;
    BOOST_CHECK(LaunchAuxpowBeforeGraduationAllowed(params));
    params.launch_enabled = false;
    BOOST_CHECK(!LaunchAuxpowBeforeGraduationAllowed(params));
}

/* ************************************************************************** */

/**
 * Helper class that is friend to AuxpowMiner and makes the tested methods
 * accessible to the test code.
 */
class AuxpowMinerForTest : public AuxpowMiner
{

private:

  /** Node (with chainman and mempool) used for the test.  */
  const node::NodeContext& node;

public:

  explicit AuxpowMinerForTest (const node::NodeContext& n)
    : node(n)
  {}

  using AuxpowMiner::cs;
  using AuxpowMiner::lookupSavedBlock;

  const CBlock*
  getCurrentBlock (const CScript& scriptPubKey, uint256& target)
  {
    return AuxpowMiner::getCurrentBlock (*node.chainman,
                                         *Assert (node.block_template_manager),
                                         *node.mempool,
                                         scriptPubKey, target);
  }

};

BOOST_FIXTURE_TEST_CASE (auxpow_miner_blockRegeneration, TestChain100Setup)
{
  AuxpowMinerForTest miner(m_node);
  LOCK (miner.cs);

  /* Construct a first block.  */
  CScript scriptPubKey;
  uint256 target;
  const CBlock* pblock1 = miner.getCurrentBlock (scriptPubKey, target);
  BOOST_CHECK (pblock1 != nullptr);
  const uint256 hash1 = pblock1->GetHash ();

  /* Verify target computation.  */
  arith_uint256 expected;
  expected.SetCompact (pblock1->nBits);
  BOOST_CHECK (target == ArithToUint256 (expected));

  /* Calling the method again should return the same, cached block a second
     time (even if we advance the clock, since there are no new
     transactions).  */
  m_clock += std::chrono::seconds (100);
  const CBlock* pblock = miner.getCurrentBlock (scriptPubKey, target);
  BOOST_CHECK (pblock == pblock1 && pblock->GetHash () == hash1);

  /* Mine a block, then we should get a new auxpow block constructed.  Note that
     it can be the same *pointer* if the memory was reused after clearing it,
     so we can only verify that the hash is different.  */
  CreateAndProcessBlock ({}, scriptPubKey);
  const CBlock* pblock2 = miner.getCurrentBlock (scriptPubKey, target);
  BOOST_CHECK (pblock2 != nullptr);
  const uint256 hash2 = pblock2->GetHash ();
  BOOST_CHECK (hash2 != hash1);

  /* Add a new transaction to the mempool.  */
  TestMemPoolEntryHelper entry;
  CMutableTransaction mtx;
  mtx.vout.emplace_back (1234, scriptPubKey);
  {
    LOCK2 (cs_main, m_node.mempool->cs);
    TryAddToMempool (*m_node.mempool, entry.FromTx (mtx));
  }

  /* We should still get back the cached block, for now.  */
  m_clock += std::chrono::seconds (60);
  pblock = miner.getCurrentBlock (scriptPubKey, target);
  BOOST_CHECK (pblock == pblock2 && pblock->GetHash () == hash2);

  /* With time advanced too far, we get a new block.  This time, we should also
     definitely get a different pointer, as there is no clearing.  The old
     blocks are freed only after a new tip is found.  */
  m_clock += std::chrono::seconds (1);
  const CBlock* pblock3 = miner.getCurrentBlock (scriptPubKey, target);
  BOOST_CHECK (pblock3 != pblock2 && pblock3->GetHash () != hash2);
}

BOOST_FIXTURE_TEST_CASE (auxpow_miner_createAndLookupBlock, TestChain100Setup)
{
  AuxpowMinerForTest miner(m_node);
  LOCK (miner.cs);

  CScript scriptPubKey;
  uint256 target;
  const CBlock* pblock = miner.getCurrentBlock (scriptPubKey, target);
  BOOST_CHECK (pblock != nullptr);

  BOOST_CHECK (miner.lookupSavedBlock (pblock->GetHash ().GetHex ()) == pblock);
  BOOST_CHECK_THROW (miner.lookupSavedBlock ("foobar"), UniValue);
}

/* ************************************************************************** */

BOOST_AUTO_TEST_SUITE_END ()
