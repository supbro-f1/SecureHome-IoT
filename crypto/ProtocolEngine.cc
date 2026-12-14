#include "ProtocolEngine.h"
#include <limits>
#include <stdexcept>
namespace securehome::protocol {
namespace {
void appendU64(Bytes& out, std::uint64_t v) {
  for (int i=7;i>=0;--i) out.push_back(static_cast<unsigned char>((v>>(i*8))&0xff));
}
void appendField(Bytes& out, const Bytes& value) {
  if (value.size()>std::numeric_limits<std::uint32_t>::max()) throw std::length_error("protocol field too large");
  std::uint32_t n=static_cast<std::uint32_t>(value.size());
  out.push_back((n>>24)&0xff); out.push_back((n>>16)&0xff);
  out.push_back((n>>8)&0xff); out.push_back(n&0xff);
  out.insert(out.end(),value.begin(),value.end());
}
Bytes asBytes(const std::string& s) { return Bytes(s.begin(),s.end()); }
}
Bytes canonicalCredential(const Credential& c) {
  Bytes out{'S','H','-','C','R','E','D','-','v','1'};
  appendField(out,asBytes(c.pseudonym)); appendU64(out,c.serial); appendU64(out,c.expiresAt);
  appendField(out,c.devicePublicKeyDer); return out;
}
Credential issueCredential(const crypto::KeyPair& authority, std::string pseudonym,
                           std::uint64_t serial, std::uint64_t expiresAt,
                           const Bytes& devicePublicKeyDer) {
  if (!authority || pseudonym.empty() || serial==0 || devicePublicKeyDer.empty())
    throw std::invalid_argument("invalid credential input");
  Credential c{std::move(pseudonym),serial,expiresAt,devicePublicKeyDer,{}};
  c.signature=crypto::rsaPssSign(authority,canonicalCredential(c)); return c;
}
bool verifyCredential(const crypto::PKey& authorityPublicKey,const Credential& c,std::uint64_t now) {
  if (c.pseudonym.empty() || c.serial==0 || c.expiresAt<=now || c.devicePublicKeyDer.empty() || c.signature.empty()) return false;
  return crypto::rsaPssVerify(authorityPublicKey,canonicalCredential(c),c.signature);
}
Bytes canonicalTranscript(std::uint64_t sid,const Bytes& ng,const Bytes& nd,
                          const Bytes& qg,const Bytes& qd,const std::string& pseudo,
                          std::uint64_t serial) {
  Bytes out{'S','H','-','H','S','-','v','1'}; appendU64(out,sid);
  appendField(out,ng); appendField(out,nd); appendField(out,qg); appendField(out,qd);
  appendField(out,asBytes(pseudo)); appendU64(out,serial); return out;
}
Bytes deriveSessionKey(const crypto::KeyPair& local,const crypto::PKey& peer,
                       const Bytes& ng,const Bytes& nd,std::uint64_t sid,const Bytes& th) {
  Bytes ikm=crypto::ecdhDerive(local,peer), salt=ng;
  salt.insert(salt.end(),nd.begin(),nd.end());
  Bytes info{'S','e','c','u','r','e','H','o','m','e',' ','s','e','s','s','i','o','n',' ','v','1'};
  appendU64(info,sid); appendField(info,th);
  return crypto::hkdfSha256(ikm,salt,info,16);
}
Bytes dataAad(std::uint64_t sid,const Bytes& th,std::uint64_t seq) {
  Bytes out{'S','H','-','D','A','T','A','-','v','1'}; appendU64(out,sid); appendField(out,th); appendU64(out,seq); return out;
}
bool ReplayWindow::accept(std::uint64_t sid,std::uint64_t seq) {
  if (seq==0) return false;
  auto it=lastSequence_.find(sid);
  if (it!=lastSequence_.end() && seq<=it->second) return false;
  lastSequence_[sid]=seq; return true;
}
void ReplayWindow::clear(std::uint64_t sid) { lastSequence_.erase(sid); }
}
