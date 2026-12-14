#include "CryptoManager.h"
#include <iostream>
#include <stdexcept>
using namespace securehome::crypto;
static void check(bool ok, const char* why) { if (!ok) throw std::runtime_error(why); }
int main() {
  try {
    Bytes msg{'S','e','c','u','r','e','H','o','m','e'};
    auto rsa = generateRsaKeyPair(2048);
    auto pub = publicKeyFromDer(publicKeyDer(rsa));
    auto sig = rsaPssSign(rsa, msg);
    check(rsaPssVerify(pub, msg, sig), "RSA-PSS valid signature rejected");
    Bytes changed = msg; changed[0] ^= 1;
    check(!rsaPssVerify(pub, changed, sig), "RSA-PSS accepted altered message");
    auto a = generateEcP256KeyPair(), b = generateEcP256KeyPair();
    auto sa = ecdhDerive(a, publicKeyFromDer(publicKeyDer(b)));
    auto sb = ecdhDerive(b, publicKeyFromDer(publicKeyDer(a)));
    check(sa == sb, "ECDH secrets differ");
    Bytes salt = randomBytes(16), info{'S','e','c','u','r','e','H','o','m','e'};
    auto ka = hkdfSha256(sa, salt, info, 16), kb = hkdfSha256(sb, salt, info, 16);
    check(ka == kb && ka.size() == 16, "HKDF output mismatch");
    Bytes aad{'s','i','d','=','4','2'};
    auto box = aes128GcmEncrypt(ka, msg, aad); Bytes plain;
    check(aes128GcmDecrypt(ka, box, plain, aad) && plain == msg, "AES-GCM round trip failed");
    box.ciphertext[0] ^= 1;
    check(!aes128GcmDecrypt(ka, box, plain, aad), "AES-GCM accepted tampered ciphertext");
    std::cout << "PASS " << opensslVersion() << "\nRSA-PSS, ECDH P-256, HKDF-SHA-256, AES-128-GCM\n";
    return 0;
  } catch (const std::exception& e) { std::cerr << "FAIL: " << e.what() << "\n"; return 1; }
}