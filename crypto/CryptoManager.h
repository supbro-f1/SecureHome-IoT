#pragma once
#include <openssl/evp.h>
#include <cstddef>
#include <memory>
#include <string>
#include <vector>
namespace securehome::crypto {
using Bytes = std::vector<unsigned char>;
using PKey = std::shared_ptr<EVP_PKEY>;
struct KeyPair { PKey key; explicit operator bool() const noexcept { return bool(key); } };
struct SealedMessage { Bytes ciphertext, nonce, tag; };
KeyPair generateRsaKeyPair(int bits = 2048);
KeyPair generateEcP256KeyPair();
Bytes publicKeyDer(const KeyPair& pair);
PKey publicKeyFromDer(const Bytes& der);
Bytes rsaPssSign(const KeyPair& signer, const Bytes& message);
bool rsaPssVerify(const PKey& publicKey, const Bytes& message, const Bytes& signature);
Bytes ecdhDerive(const KeyPair& localKey, const PKey& peerPublicKey);
Bytes hkdfSha256(const Bytes& ikm, const Bytes& salt, const Bytes& info, std::size_t outputLength = 16);
Bytes sha256(const Bytes& data);
SealedMessage aes128GcmEncrypt(const Bytes& key, const Bytes& plaintext, const Bytes& aad = {});
bool aes128GcmDecrypt(const Bytes& key, const SealedMessage& sealed, Bytes& plaintext, const Bytes& aad = {});
Bytes randomBytes(std::size_t count);
std::string opensslVersion();
}