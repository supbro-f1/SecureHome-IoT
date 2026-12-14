#include "ProtocolEngine.h"
#include <iostream>
#include <stdexcept>
using namespace securehome::crypto;
using namespace securehome::protocol;
static void check(bool ok,const char* why){if(!ok)throw std::runtime_error(why);}
int main(){try{
 auto ta=generateRsaKeyPair(2048); auto taPub=publicKeyFromDer(publicKeyDer(ta));
 auto dev=generateRsaKeyPair(2048); auto devPub=publicKeyDer(dev);
 auto cred=issueCredential(ta,"pseudo-A",7,5000,devPub);
 check(verifyCredential(taPub,cred,100),"valid TA credential rejected");
 check(!verifyCredential(taPub,cred,5000),"expired credential accepted");
 auto tampered=cred; tampered.pseudonym="pseudo-B";
 check(!verifyCredential(taPub,tampered,100),"tampered credential accepted");
 auto g=generateEcP256KeyPair(),d=generateEcP256KeyPair();
 auto gp=publicKeyFromDer(publicKeyDer(g)),dp=publicKeyFromDer(publicKeyDer(d));
 Bytes ng=randomBytes(16),nd=randomBytes(16);
 Bytes transcript=canonicalTranscript(42,ng,nd,publicKeyDer(g),publicKeyDer(d),"pseudo-A",7);
 Bytes th=sha256(transcript);
 auto kg=deriveSessionKey(g,dp,ng,nd,42,th),kd=deriveSessionKey(d,gp,ng,nd,42,th);
 check(kg==kd,"derived session keys differ");
 auto signedTranscript=rsaPssSign(dev,transcript);
 check(rsaPssVerify(publicKeyFromDer(devPub),transcript,signedTranscript),"device transcript signature rejected");
 Bytes altered=transcript; altered.back()^=1;
 check(!rsaPssVerify(publicKeyFromDer(devPub),altered,signedTranscript),"altered transcript signature accepted");
 Bytes aad=dataAad(42,th,1),payload{'t','e','m','p','=','2','2'};
 auto box=aes128GcmEncrypt(kg,payload,aad); Bytes plain;
 check(aes128GcmDecrypt(kd,box,plain,aad)&&plain==payload,"protected DATA round trip failed");
 check(!aes128GcmDecrypt(kd,box,plain,dataAad(42,th,2)),"DATA accepted under wrong sequence AAD");
 box.ciphertext[0]^=1; check(!aes128GcmDecrypt(kd,box,plain,aad),"tampered DATA accepted");
 ReplayWindow replay; check(replay.accept(42,1),"first sequence rejected");
 check(!replay.accept(42,1)&&!replay.accept(42,0),"replayed/zero sequence accepted");
 check(replay.accept(43,1),"sequence state leaked across sessions");
 std::cout<<"PASS "<<opensslVersion()<<"\ncredential, transcript, mutual key agreement, AEAD binding, replay checks\n";
 return 0;
 }catch(const std::exception&e){std::cerr<<"FAIL: "<<e.what()<<"\n";return 1;}}
