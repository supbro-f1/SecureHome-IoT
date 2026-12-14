#include "CryptoManager.h"
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <limits>
#include <stdexcept>
namespace securehome::crypto {
namespace {
[[noreturn]] void fail(const char* op) {
  unsigned long code = ERR_get_error(); char detail[256] = {};
  if (code) ERR_error_string_n(code, detail, sizeof(detail));
  throw std::runtime_error(std::string(op) + (code ? ": " + std::string(detail) : ""));
}
void require(bool ok, const char* op) { if (!ok) fail(op); }
int checked(std::size_t n) {
  if (n > static_cast<std::size_t>(std::numeric_limits<int>::max())) throw std::length_error("OpenSSL input too large");
  return static_cast<int>(n);
}
PKey own(EVP_PKEY* p) { if (!p) fail("OpenSSL key operation"); return PKey(p, EVP_PKEY_free); }
}
KeyPair generateRsaKeyPair(int bits) {
  if (bits < 2048) throw std::invalid_argument("RSA keys below 2048 bits are not allowed");
  EVP_PKEY_CTX* raw = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  if (!raw) fail("RSA context");
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(raw, EVP_PKEY_CTX_free);
  require(EVP_PKEY_keygen_init(ctx.get()) > 0, "RSA keygen init");
  require(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), bits) > 0, "RSA key size");
  EVP_PKEY* key = nullptr; require(EVP_PKEY_keygen(ctx.get(), &key) > 0, "RSA keygen");
  return {own(key)};
}
KeyPair generateEcP256KeyPair() {
  EVP_PKEY_CTX* raw = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  if (!raw) fail("EC context");
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(raw, EVP_PKEY_CTX_free);
  require(EVP_PKEY_keygen_init(ctx.get()) > 0, "EC keygen init");
  require(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), NID_X9_62_prime256v1) > 0, "P-256 curve");
  EVP_PKEY* key = nullptr; require(EVP_PKEY_keygen(ctx.get(), &key) > 0, "P-256 keygen");
  return {own(key)};
}
Bytes publicKeyDer(const KeyPair& pair) {
  if (!pair.key) throw std::invalid_argument("empty key pair");
  int n = i2d_PUBKEY(pair.key.get(), nullptr); if (n <= 0) fail("public key DER size");
  Bytes out(static_cast<std::size_t>(n)); unsigned char* p = out.data();
  require(i2d_PUBKEY(pair.key.get(), &p) == n, "public key DER encode"); return out;
}
PKey publicKeyFromDer(const Bytes& der) {
  if (der.empty()) throw std::invalid_argument("empty public key DER");
  const unsigned char* p = der.data(); EVP_PKEY* key = d2i_PUBKEY(nullptr, &p, checked(der.size()));
  if (!key || p != der.data() + der.size()) fail("public key DER decode");
  return own(key);
}
Bytes rsaPssSign(const KeyPair& signer, const Bytes& message) {
  if (!signer.key || EVP_PKEY_base_id(signer.key.get()) != EVP_PKEY_RSA) throw std::invalid_argument("RSA private key required");
  EVP_MD_CTX* raw = EVP_MD_CTX_new(); if (!raw) fail("digest context");
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> md(raw, EVP_MD_CTX_free);
  EVP_PKEY_CTX* pctx = nullptr;
  require(EVP_DigestSignInit(md.get(), &pctx, EVP_sha256(), nullptr, signer.key.get()) > 0, "PSS sign init");
  require(EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0, "PSS padding");
  require(EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) > 0, "PSS salt length");
  require(EVP_DigestSignUpdate(md.get(), message.data(), message.size()) > 0, "PSS sign update");
  std::size_t n = 0; require(EVP_DigestSignFinal(md.get(), nullptr, &n) > 0, "PSS signature size");
  Bytes sig(n); require(EVP_DigestSignFinal(md.get(), sig.data(), &n) > 0, "PSS sign"); sig.resize(n); return sig;
}
bool rsaPssVerify(const PKey& pub, const Bytes& message, const Bytes& signature) {
  if (!pub || EVP_PKEY_base_id(pub.get()) != EVP_PKEY_RSA) return false;
  EVP_MD_CTX* raw = EVP_MD_CTX_new(); if (!raw) fail("digest context");
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> md(raw, EVP_MD_CTX_free);
  EVP_PKEY_CTX* pctx = nullptr;
  require(EVP_DigestVerifyInit(md.get(), &pctx, EVP_sha256(), nullptr, pub.get()) > 0, "PSS verify init");
  require(EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0, "PSS padding");
  require(EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) > 0, "PSS salt length");
  require(EVP_DigestVerifyUpdate(md.get(), message.data(), message.size()) > 0, "PSS verify update");
  int result = EVP_DigestVerifyFinal(md.get(), signature.data(), signature.size());
  if (result == 1) return true; if (result == 0) { ERR_clear_error(); return false; } fail("PSS verify");
}
Bytes ecdhDerive(const KeyPair& local, const PKey& peer) {
  if (!local.key || !peer) throw std::invalid_argument("ECDH keys required");
  EVP_PKEY_CTX* raw = EVP_PKEY_CTX_new(local.key.get(), nullptr); if (!raw) fail("ECDH context");
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(raw, EVP_PKEY_CTX_free);
  require(EVP_PKEY_derive_init(ctx.get()) > 0, "ECDH init");
  require(EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) > 0, "ECDH peer");
  std::size_t n = 0; require(EVP_PKEY_derive(ctx.get(), nullptr, &n) > 0, "ECDH size");
  Bytes secret(n); require(EVP_PKEY_derive(ctx.get(), secret.data(), &n) > 0, "ECDH derive"); secret.resize(n); return secret;
}
Bytes hkdfSha256(const Bytes& ikm, const Bytes& salt, const Bytes& info, std::size_t outputLength) {
  EVP_PKEY_CTX* raw = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr); if (!raw) fail("HKDF context");
  std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(raw, EVP_PKEY_CTX_free);
  require(EVP_PKEY_derive_init(ctx.get()) > 0, "HKDF init");
  require(EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) > 0, "HKDF SHA-256");
  require(EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), salt.data(), checked(salt.size())) > 0, "HKDF salt");
  require(EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), ikm.data(), checked(ikm.size())) > 0, "HKDF IKM");
  require(EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), info.data(), checked(info.size())) > 0, "HKDF info");
  Bytes out(outputLength); std::size_t n = out.size();
  require(EVP_PKEY_derive(ctx.get(), out.data(), &n) > 0, "HKDF derive"); out.resize(n); return out;
}
Bytes sha256(const Bytes& data) {
  Bytes out(EVP_MAX_MD_SIZE); unsigned int n = 0;
  require(EVP_Digest(data.data(), data.size(), out.data(), &n, EVP_sha256(), nullptr) > 0, "SHA-256");
  out.resize(n); return out;
}
Bytes randomBytes(std::size_t count) {
  Bytes out(count); if (count) require(RAND_bytes(out.data(), checked(count)) == 1, "OpenSSL CSPRNG"); return out;
}
SealedMessage aes128GcmEncrypt(const Bytes& key, const Bytes& plaintext, const Bytes& aad) {
  if (key.size() != 16) throw std::invalid_argument("AES-128-GCM requires a 16-byte key");
  SealedMessage out; out.nonce = randomBytes(12); out.ciphertext.resize(plaintext.size()); out.tag.resize(16);
  EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new(); if (!raw) fail("AES context");
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(raw, EVP_CIPHER_CTX_free);
  require(EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, nullptr, nullptr) > 0, "AES init");
  require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, checked(out.nonce.size()), nullptr) > 0, "AES nonce length");
  require(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), out.nonce.data()) > 0, "AES key/nonce");
  int n = 0; if (!aad.empty()) require(EVP_EncryptUpdate(ctx.get(), nullptr, &n, aad.data(), checked(aad.size())) > 0, "AES AAD");
  int written = 0; if (!plaintext.empty()) require(EVP_EncryptUpdate(ctx.get(), out.ciphertext.data(), &written, plaintext.data(), checked(plaintext.size())) > 0, "AES encrypt");
  int finalN = 0; require(EVP_EncryptFinal_ex(ctx.get(), out.ciphertext.data() + written, &finalN) > 0, "AES final");
  out.ciphertext.resize(static_cast<std::size_t>(written + finalN));
  require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, out.tag.data()) > 0, "AES get tag"); return out;
}
bool aes128GcmDecrypt(const Bytes& key, const SealedMessage& sealed, Bytes& plaintext, const Bytes& aad) {
  if (key.size() != 16 || sealed.nonce.size() != 12 || sealed.tag.size() != 16) return false;
  EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new(); if (!raw) fail("AES context");
  std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(raw, EVP_CIPHER_CTX_free);
  require(EVP_DecryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, nullptr, nullptr) > 0, "AES init");
  require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, checked(sealed.nonce.size()), nullptr) > 0, "AES nonce length");
  require(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), sealed.nonce.data()) > 0, "AES key/nonce");
  int n = 0; if (!aad.empty()) require(EVP_DecryptUpdate(ctx.get(), nullptr, &n, aad.data(), checked(aad.size())) > 0, "AES AAD");
  Bytes candidate(sealed.ciphertext.size()); int written = 0;
  if (!sealed.ciphertext.empty()) require(EVP_DecryptUpdate(ctx.get(), candidate.data(), &written, sealed.ciphertext.data(), checked(sealed.ciphertext.size())) > 0, "AES decrypt");
  Bytes tag = sealed.tag; require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, checked(tag.size()), tag.data()) > 0, "AES set tag");
  int finalN = 0; if (EVP_DecryptFinal_ex(ctx.get(), candidate.data() + written, &finalN) <= 0) { ERR_clear_error(); plaintext.clear(); return false; }
  candidate.resize(static_cast<std::size_t>(written + finalN)); plaintext = std::move(candidate); return true;
}
std::string opensslVersion() { return OpenSSL_version(OPENSSL_VERSION); }
}