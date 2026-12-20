// TVS-000072 node lane — TASK-116139. Includes the pinned node source as is
// (shrincsnet/bitcoin-dev d8b78453361927175ce9c3c4465bd9294659f26a, src/crypto/shrincs.cpp
// blob 74d6838f409dd5d9856c448f94de7663683cc78b, hash-verified). Two ops:
//   twindexes   — SOURCE-DERIVED TRANSCRIPTION of the node's inline index computation
//                 (shrincs.cpp:179-189, the wots_tw_message_to_indexes block inside
//                 wots_tw_pubkey_from_sig), copied verbatim and calling the node's own
//                 Nibbles<WOTS_TW_CHAIN_COUNT1>. The node exports no index-map function
//                 (shrincs.h declares only Verify), so this is a callable interface built
//                 around the pinned inline source, as the task allows.
//   twpkfromsig — the node's REAL wots_tw_pubkey_from_sig (shrincs.cpp:174-200), unmodified.
// Output: one line per probe, <id>|<observed>.
#include "src/crypto/shrincs.cpp"
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

static std::vector<unsigned char> unhex(const std::string& s) {
    std::vector<unsigned char> v;
    for (size_t i = 0; i + 1 < s.size(); i += 2) v.push_back((unsigned char)std::stoi(s.substr(i, 2), nullptr, 16));
    return v;
}
static std::string hex(const unsigned char* p, size_t n) {
    static const char* d = "0123456789abcdef"; std::string r;
    for (size_t i = 0; i < n; ++i) { r += d[p[i] >> 4]; r += d[p[i] & 15]; }
    return r;
}
static shrincs::Node to_node(const std::vector<unsigned char>& v) {
    shrincs::Node n{}; std::copy_n(v.begin(), std::min<size_t>(16, v.size()), n.begin()); return n;
}

// Verbatim transcription of shrincs.cpp:179-189 (inline wots_tw_message_to_indexes block).
static std::string tw_indexes_transcribed(const shrincs::Bytes& message) {
    std::array<uint8_t, shrincs::WOTS_TW_CHAIN_COUNT> indexes;
    const auto msg_indexes{shrincs::Nibbles<shrincs::WOTS_TW_CHAIN_COUNT1>(message)};
    unsigned sum{0};
    for (unsigned i = 0; i < shrincs::WOTS_TW_CHAIN_COUNT1; ++i) {
        indexes[i] = msg_indexes[i];
        sum += msg_indexes[i];
    }
    const unsigned checksum{shrincs::WOTS_TW_CHECKSUM_MAX - sum};
    for (unsigned i = 0; i < shrincs::WOTS_TW_CHAIN_COUNT2; ++i) {
        indexes[shrincs::WOTS_TW_CHAIN_COUNT - 1 - i] = (checksum >> (shrincs::WOTS_CHAIN_BITS * i)) & shrincs::WOTS_CHAIN_MAX;
    }
    std::string r;
    for (unsigned i = 0; i < shrincs::WOTS_TW_CHAIN_COUNT; ++i) { if (i) r += ","; r += std::to_string(indexes[i]); }
    return "node-transcribed|" + r;
}

int main() {
    std::ifstream in("probes.txt"); std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        std::vector<std::string> f; size_t a = 0, b;
        while ((b = line.find('|', a)) != std::string::npos) { f.push_back(line.substr(a, b - a)); a = b + 1; }
        f.push_back(line.substr(a));
        const std::string& id = f[0]; const std::string& op = f[1];
        std::string r;
        if (op == "twindexes") {
            auto mv = unhex(f[2]);
            shrincs::Bytes message{mv};
            r = tw_indexes_transcribed(message);
        } else if (op == "twpkfromsig") {
            auto sv = unhex(f[2]); auto mv = unhex(f[3]); auto pv = unhex(f[4]);
            shrincs::Hasher h{shrincs::Bytes{pv}};
            shrincs::Node node = shrincs::wots_tw_pubkey_from_sig(
                h, shrincs::Bytes{sv}, to_node(mv),
                (uint8_t)std::stoul(f[5]), std::stoull(f[6]), (uint32_t)std::stoul(f[7]));
            r = std::string("node|") + hex(node.data(), node.size());
        } else {
            r = "node|unknown op " + op;
        }
        std::cout << id << "|" << r << "\n";
    }
    return 0;
}
