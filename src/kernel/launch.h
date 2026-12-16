// Copyright (c) 2026 The hashfun developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KERNEL_LAUNCH_H
#define BITCOIN_KERNEL_LAUNCH_H

#include <uint256.h>

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

//! The descriptor format this node reads. It is hashed into the launch id and names the rule
//! set the launch runs under, so a file made for one rule set is never read under another:
//! 1 = the pre-release rules: the first sats leg, whose holder draw has been replaced, read by
//!     a parser that took anchors, payout scripts and time limits it should have refused;
//! 2 = the sats leg drawn over live coins, and the stricter parser below: one curve, quoted in
//!     BTC only;
//! 3 = two curves per launch, one quoted in BTC and one in QWEN (contrib/hashfun/TWIN.md);
//! 4 = version 3 plus aux_parent (the merge-mining parent chain: "bitcoin" or "qwencoin").
inline constexpr uint32_t LAUNCH_DESCRIPTOR_VERSION = 4;
inline constexpr uint32_t LAUNCH_DESCRIPTOR_VERSION_MIN = 3;

/** Which chain merge-mined blocks of this launch take their proof of work from. */
enum class AuxParent : uint8_t { BITCOIN = 0, QWENCOIN = 1 };
inline const char* LaunchAuxParentName(AuxParent p) { return p == AuxParent::QWENCOIN ? "qwencoin" : "bitcoin"; }

//! The future-time limit (ftl: how far past a node's clock a block may be stamped) of a launch
//! that is not a test launch must be at least LAUNCH_MIN_FTL seconds and less than
//! 6 * target_spacing. The upper side is the difficulty rule's own unit: src/pow.cpp doubles the
//! target for every full 6T a block's stamp sits past its parent's and caps every solvetime at
//! 6T, so a stamp that may run 6T ahead buys a relief step (or a capped solvetime) with no
//! time passing. The lower side is ordinary clock disagreement between honest machines: a few
//! seconds must never make one of them refuse the other's block. 10 is also the largest round
//! floor that leaves every legal spacing a choice (target_spacing >= 2 gives 6T - 1 >= 11).
inline constexpr uint32_t LAUNCH_MIN_FTL = 10;
inline constexpr uint32_t LAUNCH_MAX_FTL = 7200;
/** The ftl of a descriptor that names none: min(6T - 1, 7200, max(10, N * T / 20)). In range for
 *  every legal (target_spacing, lwma_window). hashfun/descriptor.py default_ftl is the same. */
uint32_t LaunchDefaultFtl(uint32_t target_spacing, uint32_t lwma_window);

/**
 * A launch descriptor fully defines a hashfun chain. One universal node
 * binary boots any launch from its descriptor (-launch=<file.json>).
 *
 * The launch id is SHA256d over a canonical binary serialization of every
 * consensus-relevant field (everything except genesis_nonce, ports and
 * seeds). The id is committed in the genesis coinbase, so the genesis hash
 * identifies both the descriptor and the mined genesis.
 */
struct LaunchDescriptor {
    uint32_t version{LAUNCH_DESCRIPTOR_VERSION};
    std::string name;
    std::string ticker;
    std::string hrp;
    uint8_t pubkey_prefix{40};
    uint8_t script_prefix{100};
    uint8_t secret_prefix{168};
    uint32_t genesis_time{0};
    uint32_t genesis_nonce{0};
    uint32_t pow_limit_bits{0x1d00ffff};
    uint32_t target_spacing{5};
    uint32_t lwma_window{90};
    uint32_t ftl{22}; //!< LaunchDefaultFtl(5, 90); the parser computes it from the two above when the file names none
    std::array<unsigned char, 32> virtual_work_be{}; //!< V0, big-endian
    int64_t virtual_tokens{0};                        //!< T0, satoshis
    int64_t graduation_tokens{0};                     //!< G, satoshis
    int64_t tail_reward{0};                           //!< satoshis/block after graduation
    uint32_t tail_halving_interval{0};                //!< blocks, < 2^31 (it becomes an int in the chain parameters)
    std::vector<unsigned char> creator_script;
    uint16_t creator_fee_bps{0};
    bool test{false};
    //! The anchor: a Bitcoin block header that existed when the descriptor was made. It is
    //! hashed into the launch id, so no block of this chain can predate that Bitcoin block, and
    //! it is the checkpoint the in-chain Bitcoin header relay starts from. period_time is the
    //! timestamp of the first block of the anchor's 2016-block difficulty period. Mandatory.
    //! Unless btc_regtest, the parser requires what it can check without a Bitcoin chain: the
    //! header meets its own difficulty, that difficulty is no easier than Bitcoin's minimum, the
    //! period start is set, is not later than the anchor allows, and is the anchor's own time
    //! when the anchor opens a period. Whether the header really is the block at that height is
    //! for a Bitcoin node to say (hashfun/descriptor.py check_anchor). height < 2^31.
    uint32_t btc_anchor_height{0};
    std::array<unsigned char, 80> btc_anchor_header{};
    uint32_t btc_anchor_period_time{0};
    //! Sats leg: a curve block owes (work * sats_num) >> sats_shift satoshis of
    //! real BTC, paid on Bitcoin to a drawn recipient (80% holders, 10% creator,
    //! 10% dev) and proven here before settle_deadline blocks. Mandatory (> 0).
    uint64_t sats_num{0};
    uint32_t sats_shift{0};
    int64_t sats_min_payment{10000};
    uint32_t settle_deadline{720};
    uint32_t btc_confs{1};
    //! Where the creator's share is paid on Bitcoin. Must be a script form that earns
    //! (launchyield::EarnsYield: P2PKH, P2SH or a witness program): every miner whose block
    //! draws the creator has to get a Bitcoin payment to it relayed, or loses the block.
    std::vector<unsigned char> creator_btc_script;
    //! Which Bitcoin the sats leg follows: mainnet rules (false) or regtest (true, for
    //! test fleets). Independent of `test`, which only relaxes mining RPC checks.
    bool btc_regtest{false};
    //! The QWEN leg: the second curve, whose blocks owe qwen on Qwencoin
    //! (https://github.com/staccDOTsol/qwencoin) instead of sats on Bitcoin. Both curves have the
    //! shape virtual_work / virtual_tokens / graduation_tokens describe. The anchor is a Qwencoin
    //! header, with the same meaning as the Bitcoin anchor: the checkpoint the in-chain Qwencoin
    //! header relay starts from. Unless qwen_regtest the parser requires what it can check without
    //! the chain and without the work table: the bits are a target no easier than Qwencoin's
    //! limit, the period start is set, is not later than the anchor allows, and is the anchor's
    //! own time when the anchor opens a period. Whether the header carries the work its bits ask
    //! for takes a pass through Qwencoin's weights: the node checks that at start (init.cpp).
    //! Whether it is the block at that height is for a Qwencoin node to say
    //! (hashfun/descriptor.py check_anchor). height < 2^31.
    uint32_t qwen_anchor_height{0};
    std::array<unsigned char, 80> qwen_anchor_header{};
    uint32_t qwen_anchor_period_time{0};
    //! A QWEN-curve block owes (work * qwen_num) >> qwen_shift base units of qwen. Mandatory (> 0).
    uint64_t qwen_num{0};
    uint32_t qwen_shift{0};
    int64_t qwen_min_payment{10000};
    uint32_t qwen_confs{6};
    //! Where the creator's share is paid on Qwencoin (same script forms as creator_btc_script).
    std::vector<unsigned char> creator_qwen_script;
    //! Which Qwencoin the QWEN leg follows: the main network (false: work is a pass through the
    //! weights, the node needs the work table) or a regtest one (true: Bitcoin's regtest rules,
    //! which qwencoind -regtest keeps).
    bool qwen_regtest{false};
    //! SHA256 of the launch's metadata (image, description, links; see hashfun/meta.py). The
    //! bytes themselves ride in the launch file under "metadata" and are not read by the node.
    //! All zero = none. Appended to the canonical bytes only when set, so a launch without
    //! metadata hashes exactly as it did before this field existed.
    std::array<unsigned char, 32> meta{};
    //! The merge-mining parent chain (descriptor version 4). Version 3 descriptors always use
    //! Bitcoin and hash without this field, so their ids are unchanged.
    AuxParent aux_parent{AuxParent::BITCOIN};

    // Not part of the launch id.
    uint16_t p2p_port{0};
    uint16_t rpc_port{0};
    std::vector<std::string> seeds;

    //! Computed: SHA256d(canonical bytes), raw hash byte order.
    std::array<unsigned char, 32> id{};
};

/** Canonical serialization hashed into the launch id. */
std::vector<unsigned char> LaunchCanonicalBytes(const LaunchDescriptor& d);
std::array<unsigned char, 32> ComputeLaunchId(const LaunchDescriptor& d);
std::string LaunchIdHex(const LaunchDescriptor& d);

/** Parse + validate a descriptor from JSON text. Computes id. */
std::optional<LaunchDescriptor> ParseLaunchDescriptor(const std::string& json, std::string& error);
/** Read + parse a descriptor file. Throws std::runtime_error on failure. */
LaunchDescriptor ReadLaunchDescriptorFile(const std::string& path);
/** Serialize back to JSON text (all fields, incl. computed id). */
std::string LaunchDescriptorToJSON(const LaunchDescriptor& d);

std::array<unsigned char, 4> LaunchMessageStart(const LaunchDescriptor& d);
/**
 * AuxPoW chain-ID encoding: chain id = nVersion / 2^16 in a signed 32-bit nVersion. The low 16
 * bits hold the base version (bits 0..7), the auxpow flag (bit 8) and the curve bit (bit 9), so
 * the largest positive encodable chain id is 0x7FFF (0x8000 sets the sign bit). Bitcoin-parent
 * launches and version 3 launches keep [1, 0x1FFE] bit for bit, below every BIP9/version-rolled
 * parent's chain id (0x2000..0x3FFF). Version 4 aux_parent qwencoin launches may use the wider
 * safe space [1, 0x1FFF] and [0x4000, 0x7FFF]: still skipping 0x2000..0x3FFF, the chain-id range
 * of a BIP9/version-rolled Qwencoin parent. Live merge-mined chain IDs 1, 98 and 4096 are skipped.
 */
inline constexpr int32_t LAUNCH_CHAIN_ID_MAX = 0x7FFF;
inline constexpr int32_t LAUNCH_CHAIN_ID_BITCOIN_MAX = 0x1FFE;
inline constexpr int32_t LAUNCH_CHAIN_ID_QWEN_LOW_MAX = 0x1FFF;
inline constexpr int32_t LAUNCH_CHAIN_ID_QWEN_HIGH_MIN = 0x4000;
inline constexpr int32_t LAUNCH_CHAIN_ID_PARENT_MIN = 0x2000;
inline constexpr int32_t LAUNCH_CHAIN_ID_PARENT_MAX = 0x3FFF;
int32_t LaunchChainId(const LaunchDescriptor& d);
uint16_t LaunchP2PPort(const LaunchDescriptor& d);
uint16_t LaunchRPCPort(const LaunchDescriptor& d);
std::string LaunchDataDirName(const LaunchDescriptor& d);

/** Process-wide descriptor, set once by -launch handling. */
const std::optional<LaunchDescriptor>& GetGlobalLaunch();
void SetGlobalLaunch(const LaunchDescriptor& d);

#endif // BITCOIN_KERNEL_LAUNCH_H
