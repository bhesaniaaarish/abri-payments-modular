// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The parties: the SDK at the sending party, the central switch, the receiving party.
//!
//! ```text
//!  issuer ──tokens──▶ SDK (party A) ──envelope──▶ central switch ──envelope──▶ party B
//!                     author + seal              route: re-wrap the data key
//!                                                translate: open, verify, re-seal
//! ```

use crate::agility::{AlgorithmPolicy, Profile};
use crate::envelope::{
    assemble, author_tbs, check_commit, content_digest, hop_tbs, new_inner, new_msg_id, open_body,
    seal_body, unwrap_dek, wrap_dek, Envelope, Header, Hop, Message, AUTHOR_CONTEXT, HOP_CONTEXT,
    MAX_TOKENS, SENDER_CONTEXT,
};
use crate::error::{Error, Result};
use crate::replay::{replay_key, ReplayStore};
use crate::suite::{KemSecretKey, SigningKey, KEY_LEN};
use crate::trust::{Certificate, Role, TrustStore};
use crate::wire::check_id;
use zeroize::Zeroizing;

/// Default tolerance for clock difference between parties, in seconds.
pub const DEFAULT_SKEW: u64 = 300;
/// Default longest lifetime of a message, in seconds.
pub const DEFAULT_MAX_TTL: u64 = 24 * 3600;

/// A certified key set of a party for one profile.
#[derive(Debug)]
pub struct Credential {
    cert: Certificate,
    sig: SigningKey,
    kem: Option<KemSecretKey>,
}

impl Credential {
    /// Binds a certificate to its secret keys.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] when a secret key does not match the certificate.
    pub fn new(cert: Certificate, sig: SigningKey, kem: Option<KemSecretKey>) -> Result<Self> {
        if sig.public() != cert.sig_key() {
            return Err(Error::Argument(
                "signing key does not match the certificate",
            ));
        }
        if kem.as_ref().map(|k| k.public()) != cert.kem_key() {
            return Err(Error::Argument(
                "key establishment key does not match the certificate",
            ));
        }
        Ok(Self { cert, sig, kem })
    }

    /// The certificate.
    pub fn certificate(&self) -> &Certificate {
        &self.cert
    }

    /// Releases the certificate and the signing key (for an issuer, whose certified key signs
    /// delegations).
    pub fn into_parts(self) -> (Certificate, SigningKey) {
        (self.cert, self.sig)
    }
}

/// Shared state of every party.
pub struct Participant {
    id: String,
    role: Role,
    creds: Vec<Credential>,
    hops: Vec<Credential>,
    /// What this party trusts.
    pub trust: TrustStore,
    /// Which algorithms this party uses and accepts.
    pub policy: AlgorithmPolicy,
    replay: Box<dyn ReplayStore>,
    skew: u64,
    max_ttl: u64,
}

impl core::fmt::Debug for Participant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Participant")
            .field("id", &self.id)
            .field("role", &self.role)
            .field("credentials", &self.creds.len())
            .field("hop_credentials", &self.hops.len())
            .finish_non_exhaustive()
    }
}

/// What a verified message carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The header as sent.
    pub header: Header,
    /// The message, with every issuer token verified.
    pub message: Message,
    /// The content digest of the envelope that was opened.
    pub digest: [u8; 48],
}

/// Everything a full open recovers, for the switch to re-seal.
struct FullOpen {
    opened: Opened,
    dek: Zeroizing<[u8; KEY_LEN]>,
    message_bytes: Vec<u8>,
    author_sig: Vec<u8>,
    author_key: [u8; 32],
}

/// What route mode checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Routed {
    /// The envelope for the next hop.
    pub envelope: Envelope,
    /// The final destination.
    pub destination: String,
}

impl Participant {
    /// A party `id` in `role` with its credentials (one per profile), trust store, policy and
    /// replay store.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for a bad identifier, no credentials, or a credential whose
    /// certificate names another subject or role; [`Error::NotFips`] in a build with the
    /// `fips` feature when the module is not in FIPS mode. No participant can be built without
    /// this check, so a deployment cannot forget it.
    pub fn new(
        id: &str,
        role: Role,
        creds: Vec<Credential>,
        trust: TrustStore,
        policy: AlgorithmPolicy,
        replay: Box<dyn ReplayStore>,
    ) -> Result<Self> {
        if cfg!(feature = "fips") {
            crate::runtime::Runtime::new(crate::runtime::Mode::RequireFips)?;
        }
        check_id(id.as_bytes())?;
        if creds.is_empty() {
            return Err(Error::Argument("a participant needs a credential"));
        }
        if creds
            .iter()
            .any(|c| c.cert.subject() != id || c.cert.role() != role)
        {
            return Err(Error::Argument("credential for another subject or role"));
        }
        Ok(Self {
            id: id.to_owned(),
            role,
            creds,
            hops: Vec::new(),
            trust,
            policy,
            replay,
            skew: DEFAULT_SKEW,
            max_ttl: DEFAULT_MAX_TTL,
        })
    }

    /// Adds hop credentials, in order of preference.
    ///
    /// A hop credential signs the layer that binds a data-key wrap to the party that wrapped
    /// it. It must be certified for the same subject and role as this participant, and may use
    /// a signature suite that no profile uses: the hop signature is checked by the next hop
    /// only, so it can run cheaper than the author and sender proofs.
    ///
    /// With hop credentials set, the hop layer signs with the first one whose certificate is
    /// inside its window and whose suite the policy accepts at that time, and the profile
    /// credential is used only when no hop credential qualifies. Pin the matching list with
    /// [`AlgorithmPolicy::with_hop`] so the two agree.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] for a certificate naming another subject or role, or for the same
    /// signature suite listed twice.
    pub fn with_hop_credentials(mut self, hops: Vec<Credential>) -> Result<Self> {
        for (i, h) in hops.iter().enumerate() {
            if h.cert.subject() != self.id.as_str() || h.cert.role() != self.role {
                return Err(Error::Argument(
                    "hop credential for another subject or role",
                ));
            }
            if hops[..i]
                .iter()
                .any(|o| o.cert.sig_key().suite() == h.cert.sig_key().suite())
            {
                return Err(Error::Argument("hop signature suite listed twice"));
            }
        }
        self.hops = hops;
        Ok(self)
    }

    /// The hop credentials, in order of preference.
    pub fn hop_credentials(&self) -> &[Credential] {
        &self.hops
    }

    /// The credential that signs the hop layer at `now`: the first hop credential whose
    /// certificate is inside its window and whose suite the policy accepts, then `fallback`
    /// (the profile credential) when the policy accepts its suite at that time.
    fn hop_credential<'a>(&'a self, now: u64, fallback: &'a Credential) -> Result<&'a Credential> {
        for h in &self.hops {
            let (from, to) = h.cert.validity();
            if from <= now
                && now < to
                && self
                    .policy
                    .accept_hop_sig(h.cert.sig_key().suite(), now)
                    .is_ok()
            {
                return Ok(h);
            }
        }
        if self
            .policy
            .accept_hop_sig(fallback.cert.sig_key().suite(), now)
            .is_ok()
        {
            return Ok(fallback);
        }
        Err(Error::Policy("no usable hop signature suite"))
    }

    /// Sets the clock tolerance and the longest lifetime.
    pub fn with_limits(mut self, skew: u64, max_ttl: u64) -> Self {
        self.skew = skew;
        self.max_ttl = max_ttl;
        self
    }

    /// The party identifier.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The profile this participant seals with at `now`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] when every profile is broken.
    pub fn active_profile(&self, now: u64) -> Result<Profile> {
        self.policy.active(now)
    }

    /// Picks one profile for the next hop: the first in preference order for which this party
    /// holds a valid credential with its signature suite and the recipient holds a valid
    /// certificate with its KEM suite. Pairing both choices on one profile keeps the signature
    /// and key establishment suites in step with what the recipient was certified for.
    fn choose(&self, id: &str, role: Role, now: u64) -> Result<(&Credential, Certificate)> {
        let certs = self.trust.valid(id, role, now);
        for p in self.policy.preference(now) {
            // Own credential: right suite, inside its window and not revoked in our own store,
            // so a revoked participant stops here instead of at the next hop.
            let own = self.creds.iter().find(|c| {
                let (a, b) = c.cert.validity();
                c.cert.sig_key().suite() == p.sig
                    && a <= now
                    && now < b
                    && !self.trust.is_revoked(c.cert.serial())
            });
            let theirs = certs
                .iter()
                .find(|c| c.kem_key().is_some_and(|k| k.suite() == p.kem));
            if let (Some(o), Some(t)) = (own, theirs) {
                return Ok((o, (*t).clone()));
            }
        }
        Err(Error::Policy("no usable profile shared with the next hop"))
    }

    fn sign_and_wrap(
        &self,
        header: Header,
        body: Vec<u8>,
        dek: &[u8; KEY_LEN],
        signer: &Credential,
        next: &Certificate,
    ) -> Result<Envelope> {
        let header_bytes = header.to_bytes();
        let digest = content_digest(&header_bytes, &body);
        let sender_sig = if header.sender == self.id {
            signer.sig.sign(SENDER_CONTEXT, &digest)?
        } else {
            return Err(Error::Argument("sender must be this participant"));
        };
        self.finish(header, header_bytes, body, sender_sig, dek, signer, next)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        &self,
        header: Header,
        header_bytes: Vec<u8>,
        body: Vec<u8>,
        sender_sig: Vec<u8>,
        dek: &[u8; KEY_LEN],
        signer: &Credential,
        next: &Certificate,
    ) -> Result<Envelope> {
        let digest = content_digest(&header_bytes, &body);
        let key = next
            .kem_key()
            .ok_or(Error::Trust("recipient has no key establishment key"))?;
        let wrap = wrap_dek(&digest, next.subject(), key, dek)?;
        let hop_key = self.hop_credential(header.created_at, signer)?;
        let fp = hop_key.sig.public().fingerprint();
        let hop_sig = hop_key
            .sig
            .sign(HOP_CONTEXT, &hop_tbs(&digest, &wrap, &self.id, &fp))?;
        assemble(
            header,
            header_bytes,
            body,
            sender_sig,
            wrap,
            Hop {
                signer: self.id.clone(),
                signer_key: fp,
                signature: hop_sig,
            },
        )
    }

    fn check_tokens(&self, m: &Message, now: u64) -> Result<()> {
        if m.tokens.len() > MAX_TOKENS {
            return Err(Error::Argument("too many tokens"));
        }
        for t in &m.tokens {
            t.verify(&self.trust, now)?;
            // A token signed under a retired suite is refused like any other signature.
            for suite in t.suites(&self.trust, now)? {
                self.policy.accept_sig(suite, now)?;
            }
        }
        Ok(())
    }

    /// Verifies the outer layers and unwraps the data key. Shared by every receiving mode.
    fn unwrap(&self, env: &Envelope, now: u64) -> Result<(Zeroizing<[u8; KEY_LEN]>, [u8; 48])> {
        let h = &env.header;
        if h.created_at > now.saturating_add(self.skew) {
            return Err(Error::Trust("message from the future"));
        }
        if now >= h.expires_at {
            return Err(Error::Trust("message expired"));
        }
        if h.expires_at.saturating_sub(h.created_at) > self.max_ttl {
            return Err(Error::Trust("message lifetime above the limit"));
        }
        if env.wrap.recipient != self.id {
            return Err(Error::Trust("wrapped for another party"));
        }
        let digest = env.content_digest();
        // Sender: the author SDK itself, or a switch that translated.
        let sender_role = if h.sender == h.author {
            Role::Sdk
        } else {
            Role::Switch
        };
        if h.sender != h.author && h.prior.is_none() {
            return Err(Error::Trust("a switch-sealed body must name its prior"));
        }
        let sender = self.trust.verify_by(
            &h.sender,
            sender_role,
            &h.sender_key,
            now,
            SENDER_CONTEXT,
            &digest,
            &env.sender_sig,
        )?;
        // Hop: whoever wrapped the data key, the sender or a switch.
        let hop_role = if env.hop.signer == h.sender {
            sender_role
        } else {
            Role::Switch
        };
        let hop = self.trust.verify_by(
            &env.hop.signer,
            hop_role,
            &env.hop.signer_key,
            now,
            HOP_CONTEXT,
            &env.hop_tbs(),
            &env.hop.signature,
        )?;
        self.policy
            .accept(env.wrap.kem, sender.sig_key().suite(), now)?;
        self.policy.accept_hop_sig(hop.sig_key().suite(), now)?;
        let cred = self
            .creds
            .iter()
            .find(|c| {
                c.kem.as_ref().is_some_and(|k| {
                    crate::envelope::kem_fingerprint(k.public()) == env.wrap.recipient_key
                })
            })
            .ok_or(Error::Trust("no credential for the wrapped key"))?;
        let kem = cred
            .kem
            .as_ref()
            .ok_or(Error::Trust("no key establishment key"))?;
        let dek = unwrap_dek(&digest, &env.wrap, kem)?;
        check_commit(&env.body, &dek)?;
        Ok((dek, digest))
    }

    /// Full open: outer layers, body, author signature, issuer tokens. No replay record.
    fn open_inner(&self, env: &Envelope, now: u64) -> Result<FullOpen> {
        let (dek, digest) = self.unwrap(env, now)?;
        let inner = open_body(&env.header_bytes, &env.body, &dek)?;
        let h = &env.header;
        let author = self.trust.verify_by(
            &h.author,
            Role::Sdk,
            &inner.author_key,
            now,
            AUTHOR_CONTEXT,
            &author_tbs(h, &inner.author_key, &inner.message),
            &inner.author_sig,
        )?;
        self.policy.accept_sig(author.sig_key().suite(), now)?;
        let message = Message::from_bytes(&inner.message)?;
        self.check_tokens(&message, now)?;
        Ok(FullOpen {
            opened: Opened {
                header: h.clone(),
                message,
                digest,
            },
            dek,
            message_bytes: inner.message,
            author_sig: inner.author_sig,
            author_key: inner.author_key,
        })
    }

    fn record(&mut self, h: &Header, now: u64) -> Result<()> {
        self.replay
            .check_and_insert(replay_key(&h.author, &h.msg_id), h.expires_at, now)
    }
}

/// The SDK at a sending party: checks issuer tokens, authors and seals messages to the switch.
#[derive(Debug)]
pub struct Sdk {
    party: Participant,
    switch: String,
}

impl Sdk {
    /// An SDK that sends through the switch `switch`.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] when the party is not in [`Role::Sdk`].
    pub fn new(party: Participant, switch: &str) -> Result<Self> {
        if party.role != Role::Sdk {
            return Err(Error::Argument("an SDK participant needs the SDK role"));
        }
        check_id(switch.as_bytes())?;
        Ok(Self {
            party,
            switch: switch.to_owned(),
        })
    }

    /// The party state (trust store, policy).
    pub fn participant(&mut self) -> &mut Participant {
        &mut self.party
    }

    /// Verifies every token, signs the message as author for `destination`, seals it, and
    /// wraps the data key to the switch.
    ///
    /// # Errors
    ///
    /// [`Error::Trust`] or [`Error::Verify`] for a bad token; [`Error::Policy`] when no usable
    /// suite is shared with the switch; [`Error::Argument`] for a bad lifetime, more than
    /// [`MAX_TOKENS`] tokens, or a message too large for any receiver to open.
    pub fn seal(
        &self,
        destination: &str,
        kind: u16,
        message: &Message,
        now: u64,
        ttl: u64,
    ) -> Result<Envelope> {
        let p = &self.party;
        check_id(destination.as_bytes())?;
        if ttl == 0 || ttl > p.max_ttl {
            return Err(Error::Argument("lifetime outside 1 second to the limit"));
        }
        p.check_tokens(message, now)?;
        let (signer, next) = p.choose(&self.switch, Role::Switch, now)?;
        let fp = signer.sig.public().fingerprint();
        let header = Header {
            msg_id: new_msg_id()?,
            created_at: now,
            expires_at: now.saturating_add(ttl),
            kind,
            author: p.id.clone(),
            destination: destination.to_owned(),
            sender: p.id.clone(),
            sender_key: fp,
            prior: None,
        };
        // Refused here, before anything is signed: a receiver refuses larger messages, so a
        // seal that succeeded would deliver a message nobody can open.
        let msg = message.to_bytes()?;
        let author_sig = signer
            .sig
            .sign(AUTHOR_CONTEXT, &author_tbs(&header, &fp, &msg))?;
        let (body, dek) = seal_body(&header.to_bytes(), &new_inner(fp, msg, author_sig))?;
        p.sign_and_wrap(header, body, &dek, signer, &next)
    }
}

/// How the switch handles a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchMode {
    /// Simple routing: verify the sender and hop, unwrap the data key, re-wrap it to the
    /// destination party. The body and the author's sender signature pass through unchanged.
    Route,
    /// Route after a full inspection: also decrypt, verify the author and every issuer token.
    InspectRoute,
    /// Translate: decrypt, verify the author and every issuer token, then re-seal under a new
    /// data key and the switch's own sender signature (the author signature stays inside).
    Translate,
}

/// The central switch.
#[derive(Debug)]
pub struct Switch {
    party: Participant,
}

impl Switch {
    /// A switch.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] when the party is not in [`Role::Switch`].
    pub fn new(party: Participant) -> Result<Self> {
        if party.role != Role::Switch {
            return Err(Error::Argument(
                "a switch participant needs the switch role",
            ));
        }
        Ok(Self { party })
    }

    /// The party state (trust store, policy).
    pub fn participant(&mut self) -> &mut Participant {
        &mut self.party
    }

    /// Forwards an inbound envelope to its destination party in the given mode.
    ///
    /// # Errors
    ///
    /// Any verification error; [`Error::Replayed`] for a repeated message.
    pub fn forward(&mut self, env: &Envelope, mode: SwitchMode, now: u64) -> Result<Routed> {
        let p = &self.party;
        if env.header.sender != env.header.author {
            return Err(Error::Trust(
                "the switch accepts only author-sealed messages",
            ));
        }
        let (signer, next) = p.choose(&env.header.destination, Role::Party, now)?;
        let out = match mode {
            SwitchMode::Route | SwitchMode::InspectRoute => {
                let dek = if mode == SwitchMode::Route {
                    p.unwrap(env, now)?.0
                } else {
                    p.open_inner(env, now)?.dek
                };
                p.finish(
                    env.header.clone(),
                    env.header_bytes.clone(),
                    env.body.clone(),
                    env.sender_sig.clone(),
                    &dek,
                    signer,
                    &next,
                )?
            }
            SwitchMode::Translate => {
                let FullOpen {
                    opened,
                    message_bytes: msg,
                    author_sig,
                    author_key,
                    ..
                } = p.open_inner(env, now)?;
                let header = Header {
                    sender: p.id.clone(),
                    sender_key: signer.sig.public().fingerprint(),
                    prior: Some(opened.digest),
                    ..opened.header
                };
                let (body, dek) =
                    seal_body(&header.to_bytes(), &new_inner(author_key, msg, author_sig))?;
                p.sign_and_wrap(header, body, &dek, signer, &next)?
            }
        };
        self.party.record(&env.header, now)?;
        Ok(Routed {
            destination: env.header.destination.clone(),
            envelope: out,
        })
    }
}

/// A receiving party.
#[derive(Debug)]
pub struct ReceivingParty {
    party: Participant,
}

impl ReceivingParty {
    /// A party endpoint.
    ///
    /// # Errors
    ///
    /// [`Error::Argument`] when the party is not in [`Role::Party`].
    pub fn new(party: Participant) -> Result<Self> {
        if party.role != Role::Party {
            return Err(Error::Argument(
                "a receiving participant needs the party role",
            ));
        }
        Ok(Self { party })
    }

    /// The party state (trust store, policy).
    pub fn participant(&mut self) -> &mut Participant {
        &mut self.party
    }

    /// Opens a message addressed to this party: every signature, every token, and the replay
    /// record. A message reaches a party only through a switch, so the hop must be a switch.
    ///
    /// # Errors
    ///
    /// Any verification error; [`Error::Replayed`] for a repeated message.
    pub fn open(&mut self, env: &Envelope, now: u64) -> Result<Opened> {
        if env.header.destination != self.party.id {
            return Err(Error::Trust("message for another destination"));
        }
        if env.hop.signer == env.header.author {
            return Err(Error::Trust(
                "a party accepts messages only through a switch",
            ));
        }
        let opened = self.party.open_inner(env, now)?.opened;
        self.party.record(&env.header, now)?;
        Ok(opened)
    }
}
