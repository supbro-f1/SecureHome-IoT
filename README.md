# Project Report:Privacy-Preserving and Traceable Authentication for Smart Home IoT Using a Hybrid Cryptographic System

> **Implementation status (important):** The `crypto/` directory contains a separately buildable OpenSSL 3 implementation and self-tests for the listed primitives. The OMNeT++ modules in `simulation/` have **not yet been wired to that library**: their authentication decisions still use model flags (`sigValid`, `credValid`, `tagValid`) and assumed CPU timings. Therefore, the simulation currently evaluates a protocol state-machine abstraction; it does not execute RSA-PSS, ECDH, HKDF, or AES-GCM for M1–M4/DATA. The protocol below is the design specification, not evidence of an end-to-end cryptographic implementation. Do not claim real-crypto integration or verified security properties until the module integration and end-to-end tests are complete. See [the integration status](simulation/REAL_CRYPTO_INTEGRATION.md).



**Important design choice\:** This proposal uses one integrated *hybrid cryptographic system*—RSA-PSS signatures, ECDH (ECC) session-key agreement, AES-128-GCM and SHA-256/HKDF working together — HMAC-SHA-256 is used only inside HKDF, not as a separate per-packet MAC (§5.1). They are not separate projects: each algorithm has a defined role in the same authentication and secure-communication protocol.

The proposed original contribution is a **pseudonym-rotating smart-home authentication design with gateway-side credential caching and authorized identity tracing**\. The design and cost figures below are a proposal to analyze and simulate, not a claim that the scheme is formally proven secure. Appendix A reports an OMNeT++ simulation of the modelled protocol (modelled CPU times, not real cryptographic code).

## 1\. Introduction and Application Scenario

The Internet of Things (IoT) connects physical devices to networks so that they can exchange information and perform actions automatically. A smart home is an IoT environment containing devices such as smart cameras, door locks, lights, motion sensors, thermostats, and appliances.

These devices communicate with a home gateway, which coordinates their access to home services and may connect them to remote applications. Since wireless communication can be observed or manipulated by attackers, smart-home systems require authentication mechanisms that protect both the devices and the users.

A basic password-based approach is not sufficient for every situation. Devices may have limited resources, wireless messages can be intercepted, and a device’s permanent identity may reveal information about the household. Therefore, the authentication system should verify communicating entities without exposing their real identities to unauthorized observers.

This project proposes a hybrid cryptographic authentication system for smart-home IoT networks. It combines RSA digital signatures, Elliptic Curve Diffie–Hellman (ECDH), AES-GCM encryption, and SHA-256 hashing. The system uses temporary pseudonyms to reduce identity exposure and a Trusted Authority to support authorized identity tracing.

The design aims to achieve authentication, integrity, confidentiality, privacy preservation, unlinkability, traceability, and resistance to replay and impersonation attacks.

## 2\. Problem Statement and Motivation

Smart-home devices exchange sensitive information, including device status, occupancy information, access-control commands, and sensor readings.

Without appropriate security, an attacker may\:

- Pretend to be a legitimate smart-home device.
- Modify commands sent to a smart lock or other device.
- Capture and retransmit previously valid messages.
- Monitor network traffic to identify devices or infer user activity.
- Access sensitive information exchanged between devices and the gateway.
- Deny having sent a command or message.

The project addresses these problems by designing a cryptographic authentication protocol that provides security without requiring every device to reveal its permanent identity during every communication session.

### 2.1 Motivation

The main motivation is to provide a balance between security and performance in a smart-home environment.

The proposed system uses\:

- RSA signatures to authenticate entities and support non-repudiation.
- ECDH to establish a fresh shared session key.
- AES-128-GCM to encrypt messages and verify their integrity.
- SHA-256 to generate message digests and support signature processing.
- Temporary pseudonyms to reduce identity exposure.
- A Trusted Authority to issue credentials and perform authorized identity tracing.

Rather than using every cryptographic algorithm for the same purpose, each algorithm has a specific role in the protocol.

Prior smart-home authentication research includes an ECC- and OT-based privacy-preserving scheme \[7\], mutual authentication and automated access control using a cumulative keyed-hash chain \[8\], and a secure remote anonymous user authentication scheme \[9\]. This proposal differs in making pseudonym rotation and gateway credential caching configurable (Mode A/Mode B, §9.6) and evaluating that privacy/performance trade-off explicitly (§§8–9, Appendix A), rather than fixing one mechanism and one credential lifetime.

## 3\. System Model and Participating Entities

The proposed system contains three main entities and one possible attacker.



### 3.1 Smart Home IoT Device

Examples include smart locks, cameras, lights, and temperature sensors.

Responsibilities\:

- Store its private signing key securely.
- Store a temporary pseudonym and its corresponding credential.
- Authenticate the home gateway.
- Authenticate itself to the gateway.
- Establish a session key.
- Encrypt and authenticate transmitted data.

### 3.2 Home Gateway

The home gateway is the central communication point between smart-home devices and other services.

Responsibilities\:

- Authenticate devices.
- Verify digital signatures.
- Verify credentials issued by the Trusted Authority.
- Establish session keys with devices.
- Encrypt and decrypt communication.
- Maintain a cache of previously validated credentials.
- Reject invalid or replayed authentication messages.

### 3.3 Trusted Authority (TA)

The Trusted Authority is a trusted administrative entity responsible for device registration and identity management.

Responsibilities\:

- Register legitimate devices.
- Generate and issue temporary pseudonymous credentials.
- Sign device credentials.
- Maintain the mapping between pseudonyms and real device identities.
- Revoke compromised credentials.
- Perform authorized identity tracing when required.

The Trusted Authority is not required to participate in every authentication session. This reduces communication overhead.

### 3.4 Attacker

The attacker represents an unauthorized entity that may access or observe the communication network.

The attacker may\:

- Capture network packets.
- Replay previously captured messages.
- Modify messages.
- Attempt to impersonate a legitimate device.
- Attempt to impersonate the gateway.
- Analyze traffic to identify communicating devices.

The attacker is assumed not to possess the private keys of legitimate devices, the gateway, or the Trusted Authority.

## 4\. Security and Privacy Requirements

The proposed scheme addresses the requirements specified in the course project assignment. 

### 4.1 Message Authentication

Message authentication ensures that a message comes from the expected communicating entity.

The system uses RSA-PSS digital signatures. Each entity signs important authentication messages using its private key. The receiver verifies the signature using the sender’s public key. Protected data messages are instead authenticated by the AES-GCM tag (§5.4).

### 4.2 Privacy Preservation

Privacy preservation prevents unauthorized parties from discovering sensitive information.

The system does not transmit a device's permanent identity during normal authentication. Instead, it uses temporary pseudonyms.

Communication data is encrypted using AES-GCM, preventing unauthorized observers from reading the protected payload.

### 4.3 Traceability

Traceability allows an authorized entity to identify the real device behind a pseudonym when necessary.

The Trusted Authority maintains a protected mapping\:

\[
P_i \longrightarrow ID_i
\]

Where\:

- \(P_i\) is a temporary pseudonym.
- \(ID_i\) is the real device identity.

The mapping is accessible only through an authorized tracing process.

### 4.4 Identity Anonymity

Identity anonymity prevents unauthorized entities from discovering the real identity of a device.

The device presents a temporary pseudonym instead of its permanent identity. The pseudonym does not directly reveal the device's real identity.

### 4.5 Unlinkability

Unlinkability means that an unauthorized observer should not be able to determine whether two authentication sessions belong to the same device.

The device receives a new pseudonym and a corresponding pseudonymous public-key credential for each authentication session (Mode A, §9.6; in Mode B short-lived reuse, sessions under the same credential can be linked during its validity — the trade-off quantified in Appendix A).

The device therefore avoids reusing a stable public identity in its authentication messages.

This provides protocol-level unlinkability under the assumption that other identifying information, such as IP addresses and traffic patterns, does not reveal the device.

### 4.6 Resistance to Impersonation Attacks

An attacker cannot successfully impersonate a legitimate device without its private signing key.

The gateway verifies the device's RSA-PSS signature before accepting the authentication request.

Similarly, the device verifies the gateway's signature before trusting the gateway.

### 4.7 Resistance to Message Modification Attacks

RSA-PSS signatures protect authentication messages against unauthorized modification.

AES-GCM provides authenticated encryption for subsequent communication. If an attacker changes the encrypted data or its authentication tag, the receiver rejects the message.

### 4.8 Resistance to Replay Attacks

The protocol uses fresh random nonces in authentication messages.

Each authentication session includes newly generated random values. The receiver checks that the nonce is fresh and has not already been accepted.

An attacker cannot reuse a previously captured authentication message successfully because the expected nonce changes between sessions.

---

## 5\. Proposed Authentication Scheme and Protocol Steps

### 5.1 Overview

The proposed system is a hybrid cryptographic authentication protocol.

It uses the following algorithms\:

| Algorithm | Purpose |
|--------|--------|
| RSA-PSS | Digital signatures and authentication |
| ECDH P-256 | Session key agreement |
| AES-128-GCM | Data encryption and integrity |
| SHA-256 | Hashing and message-digest generation |
| HMAC-SHA-256 | Optional message authentication for components that do not use AES-GCM |

**Important\:** HMAC is not added to every AES-GCM message because AES-GCM already provides authenticated encryption. Adding another MAC to the same packet would introduce unnecessary computational overhead.

RSA-OAEP is considered an alternative for transporting a session key, but it is not used in the main protocol. The main protocol uses ECDH to establish the session key.

### 5.2 Registration Phase

Before communication begins, every device must register with the Trusted Authority.

**Step 1: Device registration**

The device sends its registration information to the Trusted Authority through a protected registration channel.

**Step 2: Key generation**

The device generates an RSA key pair\:

\[
(PK_D, SK_D)
\]

Where\:

- \(PK_D\) is the public key.
- \(SK_D\) is the private key.

The device also generates an ECDH key pair when required for the session.

**Step 3: Pseudonym generation**

The Trusted Authority creates a temporary pseudonym (a fresh, unpredictable 128-bit random value, §9 assumptions, stored with the identity mapping and never reused)\:

\[
P_D = Random()
\]

**Step 4: Credential generation**

The Trusted Authority creates a credential containing\:

\[
Cred_D = \{P_D, PK_D, Expiry, Serial\}
\]

The Trusted Authority signs the credential\:

\[
\sigma_{TA} = Sign_{SK_{TA}}(H(Cred_D))
\]

The device receives\:

\[
Cred_D,\sigma_{TA}
\]

The Trusted Authority stores the mapping between the pseudonym and the real device identity.

**Step 5: Credential renewal**

A new pseudonym and corresponding credential are issued for each authentication session. The old credential is expired or marked as used according to the policy.

Credentials for future sessions are issued in batches over the protected registration channel before use, so the TA is not contacted during authentication itself (§3.3, §8.3). In short-lived mode (Mode B, §9.6) one credential is instead reused for a bounded number of sessions within its expiry.

This process allows the device to authenticate without transmitting its permanent identity.

### 5.3 Authentication Phase

The authentication phase consists of four messages.

**Protocol message flow**

**Smart Device (D)**

M1: Gateway challenge

**Home Gateway (GW)**

M2: Device credential, ECDH key, nonce and signature

**Smart Device (D)**

M3: Gateway confirmation (signed)

**Home Gateway (GW)**

M4: Encrypted confirmation

**Smart Device (D)**

(Mutual authentication completed)

#### Message 1: Gateway challenge

The gateway generates\:

- A random nonce \(N_G\)\.
- An ephemeral ECDH public key \(Q_G\)\.
- A unique session identifier \(SID\)\.

The gateway signs the challenge\:

\[
\sigma_G =
Sign_{SK_G}
\left(
H(N_G \parallel Q_G \parallel SID)
\right)
\]

The gateway sends\:

\[
M_1 = \{N_G,Q_G,SID,\sigma_G\}
\]

The device verifies the gateway signature using the gateway's certified public key.

If the signature is invalid, the device terminates the session.

#### Message 2: Device authentication

The device generates\:

- A fresh nonce \(N_D\)\.
- An ephemeral ECDH public key \(Q_D\)\.
- Its temporary credential \(Cred_D\)\.

It creates the authentication message\:

\[
X_D =
P_D \parallel N_G \parallel N_D
\parallel Q_D \parallel SID
\]

The device signs a canonical, length-prefixed transcript containing the credential reference, both nonces, both ephemeral ECDH public keys, and the session identifier\:

\[
T = CredRef \parallel N_G \parallel N_D \parallel Q_G \parallel Q_D \parallel SID
\]
\[
\sigma_D = Sign_{SK_D}(SHA256(T))
\]

The device sends\:

\[
M_2 = \{Cred_D,\sigma_{TA},N_G,SID,N_D,Q_D,\sigma_D\}
\]

In cached mode, `Cred_D, sigma_TA` are replaced by the gateway-issued cache tag. The cache tag identifies the previously validated credential; it does not replace the session nonce, SID, ephemeral key, or device signature.

The gateway performs the following checks, ordered cheapest first so bogus, replayed or revoked attempts are rejected before any RSA verification\:

1. Confirm that the session identifier and gateway nonce correspond to a pending challenge from Message 1.
2. Check credential expiration and revocation status (cache entries are evicted on revocation, §5.6).
3. Check that the pseudonym has not already been used in an accepted session (single-use in Mode A).
4. Retrieve the credential from the gateway cache by its tag, or verify the Trusted Authority's credential signature (full presentation).
5. Verify the device's RSA-PSS signature.

If all checks succeed, the gateway accepts the device's identity as a valid registered device.

#### Message 3: Gateway confirmation

The gateway calculates the ECDH shared secret\:

\[
Z = ECDH(SK_{G,eph},Q_D)
\]

The device calculates the same secret\:

\[
Z = ECDH(SK_{D,eph},Q_G)
\]

Both parties obtain the same shared secret.

They derive the session key\:

\[
K_S = HKDF\text{-}SHA256(Z, salt=SID, info=TH \parallel \text{SecureHome-IoT-v1})
\]

The gateway and device independently compute the session transcript digest\:

\[
TH = SHA256(Canonical(T))
\]

The gateway signs the session identifier and transcript digest\:

\[
\sigma_{G2} = Sign_{SK_G}(SHA256(SID \parallel TH))
\]

The gateway sends\:

\[
M_3 = \{SID,TH,\sigma_{G2},[CacheTag]\}
\]

The device verifies the signature, SID, and exact transcript digest against its pending session. A valid signature from another session therefore cannot be substituted into this session.

#### Message 4: Secure session confirmation

Both parties now possess the same session key \(K_S\)\.

The gateway sends a confirmation protected with AES-GCM.

For example\:

\[
(C,T) = AES\text{-}GCM_{Enc}(K_S,IV,Plaintext,AAD)
\]

Where\:

- \(K_S\) is the session key.
- \(IV\) is a unique initialization vector.
- \(Plaintext\) is the confirmation message.
- \(AAD = SID \parallel TH \parallel Direction \parallel ProtocolVersion\).
- \(C\) is the ciphertext.
- \(T\) is the authentication tag.

The SID and transcript digest are included as AAD, so the tag authenticates the confirmation's session context even though those fields are not encrypted. The receiver checks SID, TH, direction, and the GCM tag before accepting the session. Every protected DATA packet uses the same session binding in its AAD and is rejected if its SID or transcript digest does not match the active session.

If verification succeeds, the secure session is established.

### 5.4 Secure Communication Phase

After authentication, the device and gateway exchange protected messages using AES-128-GCM.

For each message\:

\[
(C,T) = AES\text{-}GCM_{Enc}(K_S,IV,M,AAD)
\]

The receiver performs\:

\[
M = AES\text{-}GCM_{Dec}(K_S,IV,C,T,AAD)
\]

If the authentication tag is invalid, the message is rejected.

A unique nonce/IV must be used for every encryption under the same AES-GCM key. Reusing an IV with the same key can seriously compromise security.

For message-level non-repudiation, each telemetry record also carries an RSA-PSS signature over the canonical tuple `SID || TH || SequenceNumber || Ciphertext || GCMTag`. The gateway verifies this signature after the cheap session, sequence and AEAD checks. Sequence numbers increase monotonically within a session; duplicates or stale values are rejected. This provides an individually attributable signed record, assuming the device private key remains under the device owner's control.

### 5.5 Identity Tracing Phase

If a device is suspected of malicious activity, an authorized administrator can request identity tracing.

The administrator provides the pseudonym to the Trusted Authority.

The Trusted Authority checks the authorization request and searches its protected mapping\:

\[
P_D \longrightarrow ID_D
\]

The real device identity is revealed only to the authorized party.

### 5.6 Credential Revocation

If a device is compromised, the Trusted Authority marks its credential as revoked.

The gateway checks the credential status during authentication. A revoked credential is rejected even if its digital signature is valid.

The credential cache must be updated or invalidated when a revocation occurs.

## 6\. Cryptographic Primitives and Mathematical Details

### 6.1 RSA-PSS

RSA is an asymmetric cryptographic algorithm that uses a public key and a private key.

The private key is used to generate digital signatures, while the public key is used to verify them.

The proposed system uses RSA-PSS with SHA-256.

The signing operation is represented as\:

\[
\sigma = Sign_{SK}(H(M))
\]

The verification operation is\:

\[
Verify_{PK}(M,\sigma)
\]

The verification result is either valid or invalid.

RSA-PSS is used for authentication because a valid signature demonstrates that the message was signed using the corresponding private key.

The main design uses separate RSA key pairs for the device, gateway, and Trusted Authority.

**Key-size assumption\:** RSA-3072 is the recommended target in this proposal for approximately 128-bit classical security strength. RSA-2048 may be included as a lower-cost experimental comparison, but it provides approximately 112-bit strength according to NIST guidance. \[1\]\[2\]

### 6.2 ECDH

Elliptic Curve Diffie–Hellman is used to establish a shared secret between two entities.

The device generates\:

\[
(d_D,Q_D)
\]

The gateway generates\:

\[
(d_G,Q_G)
\]

The shared secret is\:

\[
Z = d_DQ_G = d_GQ_D
\]

Both parties obtain the same shared secret without transmitting their private keys.

The shared secret is passed through a key-derivation function (HKDF-SHA-256 \[6\]) to generate the AES session key.

ECDH is used because it provides a way to establish session keys without sending the session key directly over the network.

The proposed implementation uses the NIST P-256 curve. \[2\]\[3\]

### 6.3 AES-128-GCM

AES is a symmetric encryption algorithm. The same secret key is used for encryption and decryption.

The proposed system uses AES-128-GCM.

AES-GCM provides\:

- Confidentiality.
- Message integrity.
- Data-origin authentication for parties sharing the key.

The encryption operation is\:

\[
(C,T) = Enc(K,IV,M,AAD)
\]

The decryption operation is\:

\[
M = Dec(K,IV,C,T,AAD)
\]

If the authentication tag is invalid, decryption fails.

AES-GCM is suitable for the secure communication phase because it combines encryption and authentication in one operation. \[4\]

### 6.4 SHA-256

SHA-256 is a cryptographic hash function that generates a 256-bit digest.

\[
H = SHA256(M)
\]

It is used to create message digests before digital-signature processing and to support key derivation.

A hash function does not encrypt information. It produces a fixed-size digest used for integrity-related cryptographic operations.

### 6.5 HMAC-SHA-256

HMAC uses a secret key and a cryptographic hash function to produce a message authentication code.

\[
HMAC(K,M)
\]

HMAC can be used for messages that need authentication but are not already protected by AES-GCM.

However, the main protocol does not apply HMAC separately to every AES-GCM packet because doing so would duplicate the authentication function.

### 6.6 RSA-OAEP

RSA-OAEP is an RSA encryption padding scheme.

It can be used in an alternative key-transport design in which the device generates a random AES key and encrypts it using the gateway's RSA public key\:

\[
C = RSA\text{-}OAEP_{Enc}(PK_G,K_S)
\]

The gateway decrypts it using its private key.

This is an alternative to ECDH, not an additional required operation in the main protocol. RSA-based key transport does not provide the same forward-secrecy property as ephemeral ECDH.

RSA-PSS and RSA-OAEP have distinct purposes: RSA-PSS is used for signatures, while RSA-OAEP is used for encryption/key transport. \[5\]

---

## 7\. Informal Security Analysis

### 7.1 Attacker Capabilities

The attacker is assumed to be capable of\:

- Listening to wireless communication.
- Capturing transmitted messages.
- Replaying old messages.
- Modifying transmitted messages.
- Sending fabricated messages.
- Attempting to impersonate a legitimate device or gateway.
- Observing communication patterns.

The attacker is assumed not to have\:

- The private signing keys of legitimate entities.
- The Trusted Authority's private key.
- Access to the protected pseudonym-to-identity database.
- The ability to break the underlying cryptographic algorithms.

### 7.2 Security Assumptions

The security of the scheme depends on the following assumptions\:

1. RSA private keys are securely generated and stored.
2. The Trusted Authority is trusted and protects its private key.
3. ECDH uses secure ephemeral private values.
4. AES-GCM keys are generated securely.
5. AES-GCM initialization vectors are never reused with the same key.
6. SHA-256 and the selected cryptographic algorithms are implemented correctly.
7. Random nonces are unpredictable.
8. Credential issuance and revocation are performed through a protected administrative process.

### 7.3 Security Analysis Table

| Security requirement | Proposed protection | Explanation |
|--------|--------|--------|
| Message authentication | RSA-PSS | Signatures verify the sender's identity |
| Privacy preservation | Pseudonyms and AES-GCM | Protects identity exposure and message contents |
| Traceability | Trusted Authority mapping | Allows authorized identity recovery |
| Identity anonymity | Temporary credentials | Permanent identity is not sent during normal authentication |
| Unlinkability | New pseudonym and key per session | Reduces correlation through stable identifiers |
| Impersonation resistance | RSA-PSS verification | Attacker needs the private signing key |
| Message modification resistance | RSA-PSS and AES-GCM | Altered messages fail verification |
| Replay resistance | Nonces, session IDs and freshness checks | Old authentication messages are rejected |

### 7.4 Resistance to Replay Attacks

Each authentication session uses fresh nonces and a unique session identifier.

The gateway checks whether the received nonce corresponds to its current challenge.

A previously captured message contains an old nonce and session identifier, so it cannot be used to complete a new session.

The gateway also records recently accepted session identifiers and used credentials according to the credential policy. For DATA, a monotonically increasing per-session sequence number prevents replay of a previously accepted signed telemetry record.

### 7.5 Resistance to Impersonation Attacks

The attacker cannot generate a valid RSA-PSS signature without the corresponding private key.

The gateway verifies the device signature before accepting authentication.

The device also verifies the gateway's signature before accepting the gateway.

This provides mutual authentication.

### 7.6 Resistance to Message Modification

Authentication messages are digitally signed.

A change to the signed message changes its digest and causes signature verification to fail.

After authentication, AES-GCM detects changes to encrypted messages through its authentication tag.

### 7.7 Privacy and Unlinkability Limitations

Temporary pseudonyms reduce identity exposure, but they do not guarantee complete anonymity at the network level.

An attacker may still correlate sessions using\:

- Device IP addresses.
- MAC addresses.
- Communication timing.
- Packet sizes.
- Repeated traffic patterns.
- Physical-layer characteristics.

Therefore, the system should use network-level privacy mechanisms where possible, such as MAC-address randomization and traffic-pattern reduction.

### 7.8 Resistance to Man-in-the-Middle Attacks

The gateway signs M1, including its fresh nonce, SID, and ephemeral ECDH public key. The device signs M2 over the credential reference, both nonces, both ephemeral ECDH public keys, and the same SID. M3 is signed over the SID and the SHA-256 transcript digest. An attacker who substitutes either ECDH public key or changes a nonce/SID causes signature or transcript verification to fail. M4 and subsequent DATA packets authenticate the SID and transcript digest as AES-GCM AAD. This protects the key agreement from unauthenticated key substitution, assuming certificate validation and private-key protection are correct.

### 7.9 Resistance to Denial-of-Service Attacks

Cryptography does not by itself prevent radio jamming or packet-flooding. The gateway should apply per-source request rate limits, bounded pending-challenge state, short challenge expiry, cheap validation before RSA work, and queue limits. These controls reduce resource-exhaustion risk but cannot guarantee availability against a sufficiently capable RF jammer or distributed flood. The OMNeT++ model should report dropped/rate-limited requests separately from cryptographic authentication failures.

### 7.10 Non-Repudiation

RSA-PSS signatures provide evidence that M1, M2, and M3 were signed using the corresponding private keys. Each telemetry DATA record is also individually signed by the device over its session identifier, transcript digest, monotonic sequence number, ciphertext and GCM tag. The gateway verifies the signature and rejects duplicate sequence numbers. This gives the receiver a verifiable signed record rather than relying on the shared AES session key alone. Commands and approvals should use the same signed-record format and retain an auditable receipt.

A signature alone does not establish legal non-repudiation automatically. Secure key storage, reliable credential issuance, trusted timestamps, audit logs, and key-compromise handling are also required. \[1\]

### 7.9 Remaining Limitations

The proposed system has several limitations\:

- RSA signature generation and verification may be expensive for constrained IoT devices.
- ECDH introduces additional computation during session establishment.
- The Trusted Authority is a central trust point.
- Pseudonym rotation requires credential issuance and management.
- Traffic analysis may still reveal communication relationships.
- Compromise of a device's private key may allow an attacker to impersonate that device until revocation is effective.
- The design requires secure key storage and correct cryptographic implementation.

These limitations should be considered during implementation and performance evaluation.

## 8\. Computational Cost Analysis

The computational cost analysis identifies the cryptographic operations required during one complete authentication session.

The values below are operation counts, not measured execution times. Actual execution times will depend on the device hardware, cryptographic library, key size, and implementation.

### 8.1 Operations Performed by Each Entity

**Smart device**

| Operation | Number |
|--------|--------|
| Verify gateway RSA-PSS signature | 2 |
| Generate RSA-PSS signature | 1 |
| Generate ECDH ephemeral key pair | 1 |
| Calculate ECDH shared secret | 1 |
| Derive session key using HKDF-SHA-256 | 1 |
| AES-GCM decryption | 1 |

**Home gateway**

| Operation | Number |
|--------|--------|
| Generate RSA-PSS signatures | 2 |
| Verify device RSA-PSS signature | 1 |
| Verify Trusted Authority credential signature | 1 |
| Generate ECDH ephemeral key pair | 1 |
| Calculate ECDH shared secret | 1 |
| Derive session key using HKDF-SHA-256 | 1 |
| AES-GCM encryption | 1 |

**Trusted Authority**

During registration and credential renewal\:

| Operation | Number |
|--------|--------|
| Generate or manage device credentials | 1 credential issuance |
| Generate RSA-PSS credential signature | 1 |
| Store pseudonym-to-identity mapping | 1 database operation |

The Trusted Authority is not contacted during every normal authentication session (credentials are pre-issued in batches before use, §5.2).

### 8.2 Total Computational Cost

For one authentication session, excluding initial registration (one-time RSA key generation and credential signing of §5.2; per-session ECDH ephemeral key generation is counted below)\:

| Cryptographic operation | Total |
|--------|--------|
| RSA-PSS signature generation | 3 |
| RSA-PSS signature verification | 4 |
| ECDH key-pair generation | 2 |
| ECDH shared-secret calculation | 2 |
| HKDF-SHA-256 | 2 |
| AES-GCM encryption | 1 |
| AES-GCM decryption | 1 |

The three signature generations are\:

1. Gateway signs its initial challenge.
2. Device signs its authentication response.
3. Gateway signs its confirmation.

The four signature verifications are\:

1. Device verifies the initial gateway challenge.
2. Gateway verifies the Trusted Authority credential.
3. Gateway verifies the device authentication response.
4. Device verifies the gateway confirmation.

**Note on caching\:** The fourth verification (Trusted Authority credential) is the one a gateway cache hit skips for a still-valid cached credential (§9.6), reducing later sessions to 3 verifications. The baseline count below is the uncached (Mode A) session.

The baseline per-session count is therefore\:

- 3 RSA-PSS signature generations.
- 4 RSA-PSS signature verifications.
- 2 ECDH key-pair generations.
- 2 ECDH shared-secret calculations.
- 2 key derivations.
- 1 AES-GCM encryption.
- 1 AES-GCM decryption.

The AES counts above are for the authentication session itself (gateway encrypts M4, device decrypts it). Each subsequent protected data message (§5.4) adds one AES-GCM encryption/decryption and one RSA-PSS signature generation/verification. These per-record operations are additional to the handshake baseline and depend on the number of telemetry messages.

**Hash and MAC counts (for completeness, cf. assignment §5.1)\:** SHA-256 message hashing is included in the signature counts above (one hash of the signed message by the signer and one by the verifier for each of M1, M2 and M3: 6 message-hash evaluations per session), plus the HMAC-SHA-256 rounds internal to the 2 HKDF key derivations. Separate per-packet MAC computations\: **0** — the AES-GCM authentication tag fulfils the MAC role for protected data (§6.3), and adding HMAC to the same packets would duplicate it (§5.1).

### 8.3 Computational Cost Optimization

The proposed system uses several optimizations\:

1. The Trusted Authority is not contacted during every authentication session.
2. The gateway can cache validated credentials until their expiration or revocation.
3. AES-GCM handles both encryption and message authentication, avoiding a separate HMAC on the same data.
4. ECDH establishes a shared session key that can protect multiple data messages, rather than performing a public-key operation for every packet.
5. Credential expiration and revocation checks prevent unnecessary acceptance of invalid devices.

The project can compare RSA-2048 and RSA-3072 to study the effect of key size on authentication delay and processing cost.

## 9\. Communication Cost Analysis

This section estimates the communication overhead of one authentication session.

The calculation uses the following assumptions\:

| Field | Size |
|--------|--------|
| Nonce | 16 bytes |
| Session ID | 16 bytes |
| Pseudonym | 16 bytes |
| ECDH P-256 public key, uncompressed | 65 bytes |
| RSA-3072 signature | 384 bytes |
| RSA-3072 public key | 384 bytes |
| Expiration timestamp | 8 bytes |
| Credential serial number | 16 bytes |
| AES-GCM IV | 12 bytes |
| AES-GCM authentication tag | 16 bytes |
| Confirmation plaintext | 16 bytes |

These are illustrative application-layer sizes. They exclude IP, TCP/UDP, MAC, routing, and other network headers. The four-message handshake total below excludes subsequent signed DATA records.

### 9.1 Message 1: Gateway Challenge

\[
M_1 = N_G + Q_G + SID + \sigma_G
\]

\[
M_1 = 16 + 65 + 16 + 384
\]

\[
\boxed{M_1 = 481\ bytes}
\]

### 9.2 Message 2: Device Authentication

The credential contains\:

\[
Cred_D = P_D + PK_D + Expiry + Serial = 16+384+8+16=424\ bytes
\]

The credential plus TA signature is 808 bytes. M2 additionally carries the gateway nonce (16 B), SID (16 B), device nonce (16 B), device ECDH public key (65 B), and device RSA-PSS signature (384 B)\:

\[
M_{2,full}=808+16+16+16+65+384
\]
\[
\boxed{M_{2,full}=1305\ bytes}
\]

In cached mode, the 808-byte credential presentation is replaced by a 4-byte cache tag\:

\[
M_{2,cached}=4+16+16+16+65+384=501\ bytes
\]

### 9.3 Message 3: Gateway Confirmation

M3 contains the SID (16 B), transcript digest (32 B), gateway signature (384 B), and an optional cache tag (4 B)\:

\[
M_{3,full}=16+32+384=432\ bytes
\]
\[
M_{3,cached}=16+32+384+4=436\ bytes
\]

### 9.4 Message 4: Secure Confirmation

M4 carries SID (16 B) and transcript digest (32 B) as authenticated context, plus 16 B ciphertext, 12 B IV, and 16 B GCM tag\:

\[
M_4=16+32+16+12+16
\]
\[
\boxed{M_4=92\ bytes}
\]

### 9.5 Total Communication Cost

\[
C_{total} = M_1 + M_2 + M_3 + M_4
\]

\[
C_{total} = 481 + 1305 + 432 + 92
\]

\[
\boxed{C_{total} = 2310\ bytes}
\]

In bits\:

\[
2310 \times 8 = 18480\ bits
\]

(Estimated full-presentation total: 2,310 bytes; excludes the initial REQ and lower-layer headers.)

This estimate represents the four application-layer messages for one complete per-session-credential authentication, including the session-binding fields.

### 9.7 Signed DATA Record Cost

A DATA record contains SID (16 B), transcript digest (32 B), sequence number (8 B), a 32-byte telemetry payload, IV (12 B), GCM tag (16 B), and RSA-3072 signature (384 B):

\[
M_{DATA}=16+32+8+32+12+16+384=500\ bytes
\]

For a different payload size, add the payload-size difference. Each DATA record requires one RSA-PSS signing operation at the device and one verification at the gateway, in addition to AES-GCM encryption/decryption. This is the explicit non-repudiation overhead; applications with strict energy constraints can sign batches of telemetry records, but batching changes the granularity and latency of non-repudiation.

### 9.6 Effect of Credential Caching

If the gateway has already validated a credential and the protocol permits its reuse, the credential and its Trusted Authority signature do not need to be transmitted again. Instead, the device presents a 4-byte cache tag issued by the gateway in the previous session's M3, by which the gateway retrieves the validated credential. Some credential reference must be sent: omitting it altogether would leave the gateway unable to identify the cache entry among multiple devices.

The net reduction is 808 bytes of credential and TA signature replaced by a 4-byte cache tag, saving 804 bytes. A cached session therefore costs 1,510 bytes (481 + 501 + 436 + 92), compared with 2,314 bytes for the first full presentation in short-lived mode (481 + 1,305 + 436 + 92). For strict per-session pseudonyms, M3 has no cache tag and the full-session total is 2,310 bytes.

However, this optimization means the same pseudonym and public key may be reused across multiple sessions during the credential's validity period. This weakens unlinkability during that period.

Therefore, the project should compare two modes\:

- **Mode A — Stronger unlinkability\:** New pseudonym and credential for every session; estimated 2,310 bytes.
- **Mode B — Lower communication cost\:** The first full presentation is 2,314 bytes (including the cache tag in M3); later cached sessions are estimated at 1,510 bytes, but sessions using the same credential can be linked.

This comparison is part of the proposed contribution: evaluating the trade-off between privacy and communication overhead.

---

## 10\. Conclusion and Potential Future Improvements

This project proposed a hybrid cryptographic authentication system for smart-home IoT networks.

The proposed system combines RSA-PSS digital signatures, ECDH key agreement, AES-128-GCM encryption, and SHA-256 hashing. Temporary pseudonyms are used to protect device identities, while the Trusted Authority maintains an authorized identity-tracing mechanism.

The protocol provides mutual authentication, message integrity, confidentiality, replay protection, and support for non-repudiation. Its privacy design reduces identity exposure and attempts to prevent observers from linking separate authentication sessions.

The corrected communication cost is estimated at 2,310 bytes for a full per-session-credential authentication, or 1,510 bytes for a later cached session under the stated assumptions. The computational analysis identified the RSA, ECDH, HKDF, and AES-GCM operations performed by the participating entities.

An OMNeT++ simulation of this protocol was implemented and evaluated (Appendix A; code and full results are in the simulation/ and results/simulation/ directories). Under clearly stated modelled CPU-time assumptions, forged, replayed and modified packets were not accepted, the misbehaving device was traced and revoked, and short-lived credential caching reduced the modelled device-side total bytes per session by approximately 14% in the Scale experiment, with a small delay saving. This total-traffic result is distinct from the approximately 34.6% reduction estimated for the later cached handshake alone (1,510 B versus 2,310 B; Appendix A).

The original contribution of this work is the configurable pseudonym-rotation and gateway credential-caching design (§9.6) together with its quantified privacy/performance trade-off: per-session pseudonyms (Mode A) give stronger unlinkability at a full 2,310-byte session, while short-lived cached credentials (Mode B) reduce later sessions to about 1,510 bytes at the cost of linkability within the credential validity period. Appendix A quantifies this trade-off in simulation.

Future improvements may include\:

- Testing lightweight ECC-based digital signatures as an alternative to RSA.
- Adding stronger traffic-analysis protection.
- Implementing secure hardware-based key storage.
- Improving credential revocation.
- Evaluating the protocol on real constrained IoT hardware.
- Investigating post-quantum cryptographic alternatives.

---

## 11\. References to Relevant Scientific Publications

The following references provide standards and related research for the proposed design. The standards support the cryptographic mechanisms, while the research papers provide context for privacy-preserving smart-home authentication.

1. **National Institute of Standards and Technology (NIST).** (2023). *Digital Signature Standard (DSS).* FIPS PUB 186-5. https://doi.org/10.6028/NIST.FIPS.186-5

2. **National Institute of Standards and Technology (NIST).** (2020). *Recommendation for Key Management: Part 1 – General.* SP 800-57 Part 1 Revision 5. https://doi.org/10.6028/NIST.SP.800-57pt1r5

3. **National Institute of Standards and Technology (NIST).** (2019). *Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography.* SP 800-56A Revision 3. https://doi.org/10.6028/NIST.SP.800-56Ar3

4. **Dworkin, M.** (2007). *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC.* NIST SP 800-38D. https://doi.org/10.6028/NIST.SP.800-38D

5. **Moriarty, K., Kaliski, B., Jonsson, J., & Rusch, A.** (2016). *PKCS #1: RSA Cryptography Specifications Version 2.2.* RFC 8017. Internet Engineering Task Force. https://www.rfc-editor.org/rfc/rfc8017

6. **Krawczyk, H., & Eronen, P.** (2010). *HMAC-based Extract-and-Expand Key Derivation Function (HKDF).* RFC 5869. Internet Engineering Task Force. https://www.rfc-editor.org/rfc/rfc5869

7. **Feng, M., Liu, X., & Fu, P.** (2026). *An ECC- and OT-based privacy-preserving authentication scheme for smart home systems.* Journal of King Saud University – Computer and Information Sciences, 38(7). https://doi.org/10.1007/s44443-026-01142-2

8. **Alshahrani, M., & Traore, I.** (2019). *Secure mutual authentication and automated access control for IoT smart home using cumulative Keyed-hash chain.* Journal of Information Security and Applications, 45, 156–175. https://doi.org/10.1016/j.jisa.2019.02.003

9. **Fakroon, M., Alshahrani, M., Gebali, F., & Traore, I.** (2020). *Secure remote anonymous user authentication scheme for smart home environment.* Internet of Things, 9, 100158. https://doi.org/10.1016/j.iot.2020.100158

---

## Appendix A. OMNeT++ Simulation Results (Bonus Evaluation)

An OMNeT++ 6 simulation of the protocol in §5 is implemented in `simulation/`; the current aggregate tables and charts are in `results/simulation/summary.md`. The model includes IoTDevice, HomeGateway, TrustedAuthority, Attacker (forger, replayer, modifier, rogue-gateway and flooder roles) and a broadcast Medium. The checked-in results include the Attacks, Scale, CacheCompare and RsaCompare experiments. Separate RogueGateway and DoS configurations are also implemented; their dedicated counters are collected by the analyser when those result files are generated.

**Modelled assumptions.** Cryptographic operations are represented by CPU service-time assumptions (see `simulation/Common.h`), not executed RSA/ECDH/AES code. Accept/reject decisions and byte counts are outcomes of the simulated state machine and packet-size model. Delay and CPU-utilisation figures are predictions under the assumed timings, not real cryptographic benchmarks.

### A.1 Attack decisions

Across the three Attacks repetitions, the gateway accepted 1,779 of 1,801 honest packets (98.78%), and accepted none of the forged, replayed, modified or revoked packets. The model recorded three misbehaving-device packets as cryptographically valid; those packets were subsequently handled by the plausibility-monitoring, tracing and revocation workflow. See the full decision matrix and Trusted Authority counters in `results/simulation/summary.md`.

### A.2 Scale and caching

The Scale experiment compares per-session pseudonyms (Mode A) with short-lived cached credentials (Mode B) for 5, 10, 20, 40 and 80 devices. Across those device counts, the modelled total device-side bytes per session were approximately 3,689–3,827 B for Mode A and 3,216–3,300 B for Mode B, a reduction of roughly 12.3–13.9% depending on the device count. Mean authentication delay was approximately 41.30–41.42 ms for Mode A and 40.57–40.70 ms for Mode B under the assumed CPU timings.

Do not confuse this total-session traffic reduction with the handshake-only wire-size estimate: a full exchange is estimated at 2,310 B, while a later cached exchange is estimated at 1,510 B (about 34.6% fewer handshake bytes). The simulation's bytes/session metric also includes the modeled REQ and subsequent DATA traffic, so its percentage reduction is smaller.

### A.3 Additional attack configurations

The `RogueGateway` configuration exercises rejection of a forged M1 challenge. The device records `rogueGatewayRejects`, and the attacker records `rogueGatewayChallengesSent`; the expected behavior is rejection of the invalid gateway signature and no session completion from that rogue challenge.

The `DoS` configuration sends unauthenticated REQ traffic at 1 kHz and applies a per-source minimum challenge interval of 100 ms. The gateway records `rateLimitedRequests`; the attacker records `floodRequestsSent`. These configurations are included in the `all` runner target. Their dedicated numerical summaries are generated by `simulation/analyze_sim.py` when the corresponding `.sca` files are present. The checked-in aggregate table currently reports the four experiment groups listed in A.1–A.2; do not quote RogueGateway or DoS numeric outcomes until those dedicated runs have been generated and summarized.

### A.4 Limitations

The simulation does not execute real cryptographic primitives, model RF jamming or distributed spoofed-source floods, or represent network-layer identifiers and traffic-analysis leakage. Rate limiting is a mitigation, not a guarantee of availability. See `simulation/README.md` for build instructions, model assumptions and further limitations.


