#pragma once
#include "CryptoManager.h"
#include <cstdint>
#include <map>
#include <string>
namespace securehome::protocol {
using crypto::Bytes;
struct Credential {
  std::string pseudonym;
  std::uint64_t serial = 0;
  std::uint64_t expiresAt = 0;
  Bytes devicePublicKeyDer;
  Bytes signature;
};
Bytes canonicalCredential(const Credential& credential);
Credential issueCredential(const crypto::KeyPair& authority, std::string pseudonym,
                           std::uint64_t serial, std::uint64_t expiresAt,
                           const Bytes& devicePublicKeyDer);
bool verifyCredential(const crypto::PKey& authorityPublicKey, const Credential& credential,
                      std::uint64_t now);
Bytes canonicalTranscript(std::uint64_t sessionId, const Bytes& gatewayNonce,
                          const Bytes& deviceNonce, const Bytes& gatewayEphemeralDer,
                          const Bytes& deviceEphemeralDer, const std::string& pseudonym,
                          std::uint64_t credentialSerial);
Bytes deriveSessionKey(const crypto::KeyPair& localEphemeral,
                       const crypto::PKey& peerEphemeral,
                       const Bytes& gatewayNonce, const Bytes& deviceNonce,
                       std::uint64_t sessionId, const Bytes& transcriptHash);
Bytes dataAad(std::uint64_t sessionId, const Bytes& transcriptHash,
              std::uint64_t sequence);
class ReplayWindow {
 public:
  bool accept(std::uint64_t sessionId, std::uint64_t sequence);
  void clear(std::uint64_t sessionId);
 private:
  std::map<std::uint64_t, std::uint64_t> lastSequence_;
};
}
