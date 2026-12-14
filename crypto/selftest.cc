#include "CryptoManager.h"
#include <iostream>
#include <stdexcept>
using namespace securehome::crypto;

static void check(bool ok, const char* why) {
  if (!ok) throw std::runtime_error(why);
}

int main() {
  try {
    const Bytes message{'S','e','c','u','r','e','H','o','m','e'};
    const Bytes aad{'s','i','d','=','4','2'};

    auto rsa = generateRsaKeyPair(2048);
    auto publicKey = publicKeyFromDer(publicKeyDer(rsa));
    auto signature = rsaPssSign(rsa, message);
    check(rsaPssVerify(publicKey, message, signature),
          "RSA-PSS rejected a valid signature");

    Bytes changedMessage = message;
    changedMessage[0] ^= 1;
    check(!rsaPssVerify(publicKey, changedMessage, signature),
          "RSA-PSS accepted a modified message");

    Bytes changedSignature = signature;
    changedSignature[0] ^= 1;
    check(!rsaPssVerify(publicKey, message, changedSignature),
          "RSA-PSS accepted a modified signature");

    auto deviceA = generateEcP256KeyPair();
    auto deviceB = generateEcP256KeyPair();
    auto secretA = ecdhDerive(deviceA, publicKeyFromDer(publicKeyDer(deviceB)));
    auto secretB = ecdhDerive(deviceB, publicKeyFromDer(publicKeyDer(deviceA)));
    check(secretA == secretB, "ECDH shared secrets differ");

    const Bytes salt = randomBytes(16);
    const Bytes info{'S','e','c','u','r','e','H','o','m','e'};
    auto keyA = hkdfSha256(secretA, salt, info, 16);
    auto keyB = hkdfSha256(secretB, salt, info, 16);
    check(keyA == keyB && keyA.size() == 16, "HKDF output mismatch");
    const Bytes otherInfo{'o','t','h','e','r'};
    check(hkdfSha256(secretA, salt, otherInfo, 16) != keyA,
          "HKDF failed to separate different protocol contexts");

    auto sealed = aes128GcmEncrypt(keyA, message, aad);
    check(sealed.nonce.size() == 12 && sealed.tag.size() == 16,
          "AES-GCM nonce/tag length is incorrect");
    Bytes plaintext;
    check(aes128GcmDecrypt(keyA, sealed, plaintext, aad) && plaintext == message,
          "AES-GCM round trip failed");

    auto alteredCiphertext = sealed;
    alteredCiphertext.ciphertext[0] ^= 1;
    check(!aes128GcmDecrypt(keyA, alteredCiphertext, plaintext, aad),
          "AES-GCM accepted modified ciphertext");

    const Bytes alteredAad{'s','i','d','=','4','3'};
    check(!aes128GcmDecrypt(keyA, sealed, plaintext, alteredAad),
          "AES-GCM accepted modified associated data");

    auto alteredTag = sealed;
    alteredTag.tag[0] ^= 1;
    check(!aes128GcmDecrypt(keyA, alteredTag, plaintext, aad),
          "AES-GCM accepted a modified authentication tag");

    std::cout << "PASS " << opensslVersion()
              << "\\nRSA-PSS, ECDH P-256, HKDF-SHA-256, AES-128-GCM"
              << std::endl;
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << std::endl;
    return 1;
  }
}
