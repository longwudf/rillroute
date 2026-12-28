//! Initiator for Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s.
use blake2::{digest::consts::U16, Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit, XChaCha20Poly1305,
};
use hmac::{Mac, SimpleHmac};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;
use x25519_dalek::{PublicKey, StaticSecret};

pub(super) type Key = [u8; 32];
fn hash(a: &[u8], b: &[u8]) -> Key {
    Blake2s256::new()
        .chain_update(a)
        .chain_update(b)
        .finalize()
        .into()
}
fn mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut m = <Blake2sMac<U16> as Mac>::new_from_slice(key).unwrap();
    m.update(data);
    m.finalize().into_bytes().into()
}
fn kdf<const N: usize>(ck: &mut Key, input: &[u8]) -> [Key; N] {
    fn h(k: &Key, a: &[u8], b: &[u8]) -> Key {
        let mut m = <SimpleHmac<Blake2s256> as Mac>::new_from_slice(k).unwrap();
        m.update(a);
        m.update(b);
        m.finalize().into_bytes().into()
    }
    let t = h(ck, input, &[]);
    *ck = h(&t, &[1], &[]);
    let mut last = *ck;
    std::array::from_fn(|i| {
        last = h(&t, &last, &[i as u8 + 2]);
        last
    })
}
fn dh(sk: &StaticSecret, pk: Key) -> Option<Key> {
    let shared = sk.diffie_hellman(&PublicKey::from(pk));
    shared.was_contributory().then(|| shared.to_bytes())
}
fn crypt(k: &Key, n: u64, ad: &[u8], msg: &[u8], seal: bool) -> Option<Vec<u8>> {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&n.to_le_bytes());
    let c = ChaCha20Poly1305::new(k.into());
    let p = Payload { msg, aad: ad };
    if seal {
        c.encrypt((&nonce).into(), p)
    } else {
        c.decrypt((&nonce).into(), p)
    }
    .ok()
}
fn stamp(now: Duration, last: &mut Duration) -> [u8; 12] {
    *last = now.max(*last + Duration::from_nanos(1));
    let mut r = [0; 12];
    r[..8].copy_from_slice(&(last.as_secs() + 0x400000000000000a).to_be_bytes());
    r[8..].copy_from_slice(&last.subsec_nanos().to_be_bytes());
    r
}
#[derive(zeroize::ZeroizeOnDrop)]
pub(super) struct Identity {
    pub sk: StaticSecret,
    pub peer: Key,
    pub psk: Key,
    pub reserved: [u8; 3],
}
#[derive(zeroize::ZeroizeOnDrop)]
pub(super) struct Pending {
    eph: StaticSecret,
    ck: Key,
    h: Key,
    pub packet: Vec<u8>,
    #[zeroize(skip)]
    pub since: Instant,
}
impl Identity {
    pub fn valid(&self) -> bool {
        dh(&self.sk, self.peer).is_some()
    }
    pub fn start(&self) -> Pending {
        static LAST: std::sync::Mutex<Duration> = std::sync::Mutex::new(Duration::ZERO);
        let mut ck = hash(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s", &[]);
        let mut h = hash(
            &hash(&ck, b"WireGuard v1 zx2c4 Jason@zx2c4.com"),
            &self.peer,
        );
        let eph = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let ep = PublicKey::from(&eph).to_bytes();
        let mut packet = vec![1, 0, 0, 0];
        packet.extend(rand::random::<[u8; 4]>());
        packet.extend(ep);
        h = hash(&h, &ep);
        kdf::<0>(&mut ck, &ep);
        let [k] = kdf(&mut ck, &dh(&eph, self.peer).unwrap());
        let enc = crypt(&k, 0, &h, PublicKey::from(&self.sk).as_bytes(), true).unwrap();
        h = hash(&h, &enc);
        packet.extend(enc);
        let [k] = kdf(&mut ck, &dh(&self.sk, self.peer).unwrap());
        let time = stamp(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
            &mut LAST.lock().unwrap(),
        );
        let enc = crypt(&k, 0, &h, &time, true).unwrap();
        h = hash(&h, &enc);
        packet.extend(enc);
        packet.extend(mac(&hash(b"mac1----", &self.peer), &packet));
        packet.extend([0; 16]);
        // Reserved bytes are a transport overlay. The peer strips them before MAC verification.
        packet[1..4].copy_from_slice(&self.reserved);
        Pending {
            eph,
            ck,
            h,
            packet,
            since: Instant::now(),
        }
    }
    pub fn cookie(&self, p: &mut Pending, r: &[u8]) -> bool {
        if r.len() != 64 || r[0] != 3 || r[4..8] != p.packet[4..8] {
            return false;
        }
        let c = XChaCha20Poly1305::new((&hash(b"cookie--", &self.peer)).into());
        let Ok(cookie) = c.decrypt(
            r[8..32].into(),
            Payload {
                msg: &r[32..],
                aad: &p.packet[116..132],
            },
        ) else {
            return false;
        };
        p.packet[1..4].fill(0);
        let tag = mac(&cookie, &p.packet[..132]);
        p.packet[132..].copy_from_slice(&tag);
        p.packet[1..4].copy_from_slice(&self.reserved);
        true
    }
    pub fn complete(&self, p: &Pending, r: &[u8]) -> Option<Session> {
        if r.len() != 92 || r[0] != 2 || r[8..12] != p.packet[4..8] {
            return None;
        }
        let mut header = r[..60].to_vec();
        header[1..4].fill(0);
        let key = hash(b"mac1----", PublicKey::from(&self.sk).as_bytes());
        let mut m = <Blake2sMac<U16> as Mac>::new_from_slice(&key).ok()?;
        m.update(&header);
        m.verify_slice(&r[60..76]).ok()?;
        let mut ck = p.ck;
        let ep: Key = r[12..44].try_into().ok()?;
        let h = hash(&p.h, &ep);
        kdf::<0>(&mut ck, &ep);
        kdf::<0>(&mut ck, &dh(&p.eph, ep)?);
        kdf::<0>(&mut ck, &dh(&self.sk, ep)?);
        let [t, k] = kdf(&mut ck, &self.psk);
        crypt(&k, 0, &hash(&h, &t), &r[44..60], false)?;
        let [rx] = kdf(&mut ck, &[]);
        Some(Session {
            tx: ck,
            rx,
            local: r[8..12].try_into().ok()?,
            remote: r[4..8].try_into().ok()?,
            seq: 0,
            replay: Replay::default(),
            since: Instant::now(),
            reserved: self.reserved,
        })
    }
}

#[derive(Default)]
struct Replay {
    high: u64,
    bits: u64,
}
impl Replay {
    fn accept(&mut self, n: u64) -> bool {
        if n > self.high {
            let d = n - self.high;
            self.bits = if d >= 64 { 0 } else { self.bits << d };
            self.high = n
        }
        let d = self.high - n;
        if d >= 64 || self.bits & (1 << d) != 0 {
            return false;
        }
        self.bits |= 1 << d;
        true
    }
}
#[derive(zeroize::ZeroizeOnDrop)]
pub(super) struct Session {
    tx: Key,
    rx: Key,
    local: [u8; 4],
    remote: [u8; 4],
    seq: u64,
    #[zeroize(skip)]
    replay: Replay,
    #[zeroize(skip)]
    since: Instant,
    reserved: [u8; 3],
}
impl Session {
    pub fn stale(&self) -> bool {
        self.since.elapsed().as_secs() >= 120 || self.seq >= 1 << 60
    }
    pub fn expired(&self) -> bool {
        self.since.elapsed().as_secs() >= 180 || self.seq >= u64::MAX - 8192
    }
    pub fn seal(&mut self, mut ip: Vec<u8>, mtu: usize) -> Vec<u8> {
        let mut out = vec![4];
        out.extend(self.reserved);
        out.extend(self.remote);
        out.extend(self.seq.to_le_bytes());
        ip.resize(ip.len().next_multiple_of(16).min(mtu), 0);
        out.extend(crypt(&self.tx, self.seq, &[], &ip, true).unwrap());
        self.seq += 1;
        out
    }
    pub fn open(&mut self, r: &[u8]) -> Option<Vec<u8>> {
        if self.expired() || r.len() < 32 || r[0] != 4 || r[4..8] != self.local {
            return None;
        }
        let n = u64::from_le_bytes(r[8..16].try_into().ok()?);
        if n >= u64::MAX - 8192 {
            return None;
        }
        let ip = crypt(&self.rx, n, &[], &r[16..], false)?;
        self.replay.accept(n).then_some(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owned_secrets_have_drop_guards() {
        fn protected<T: zeroize::ZeroizeOnDrop>() {}
        protected::<Identity>();
        protected::<Pending>();
        protected::<Session>();
        protected::<super::super::Options>();
    }
    #[test]
    fn vector_cookie_and_clock() {
        let k = hash(b"mac1----", &(0..32).collect::<Vec<_>>());
        assert_eq!(
            hex::encode(mac(&k, &(0..116).collect::<Vec<_>>())),
            "3a7d1b865f062f4af4677f1d88d7ea74"
        );
        let mut last = Duration::ZERO;
        let now = Duration::new(900, 999999999);
        let a = stamp(now, &mut last);
        let b = stamp(now, &mut last);
        assert!(a < b && b < stamp(Duration::ZERO, &mut last));
        let id = Identity {
            sk: [2; 32].into(),
            peer: [3; 32],
            psk: [4; 32],
            reserved: [7, 8, 9],
        };
        let mut p = id.start();
        assert_eq!(p.packet[..4], [1, 7, 8, 9]);
        let mut canonical = p.packet.clone();
        canonical[1..4].fill(0);
        assert_eq!(
            mac(&hash(b"mac1----", &id.peer), &canonical[..116]),
            canonical[116..132]
        );
        let mut reply = vec![3, 0, 0, 0];
        reply.extend(&p.packet[4..8]);
        reply.extend([1; 24]);
        let cookie = [11; 16];
        reply.extend(
            XChaCha20Poly1305::new((&hash(b"cookie--", &id.peer)).into())
                .encrypt(
                    (&[1; 24]).into(),
                    Payload {
                        msg: &cookie,
                        aad: &p.packet[116..132],
                    },
                )
                .unwrap(),
        );
        reply[32] ^= 1;
        assert!(!id.cookie(&mut p, &reply));
        reply[32] ^= 1;
        assert!(id.cookie(&mut p, &reply));
        assert_eq!(&p.packet[132..], mac(&cookie, &canonical[..132]));
    }
    #[test]
    fn authenticated_window() {
        let mut s = Session {
            tx: [0; 32],
            rx: [0; 32],
            seq: 0,
            local: [1; 4],
            remote: [1; 4],
            since: Instant::now(),
            reserved: [1, 2, 3],
            replay: Default::default(),
        };
        let mut frames = (0..=70).map(|_| s.seal(vec![1], 16)).collect::<Vec<_>>();
        assert_eq!(frames[0][..4], [4, 1, 2, 3]);
        frames[70][20] ^= 1;
        assert!(s.open(&frames[70]).is_none());
        assert!(s.open(&frames[0]).is_some());
        assert!(s.open(&frames[0]).is_none());
        assert!(s.open(&frames[69]).is_some());
        assert!(s.open(&frames[6]).is_some());
        assert!(s.open(&frames[5]).is_none());
        s.since -= Duration::from_secs(120);
        assert!(s.stale());
        s.since -= Duration::from_secs(60);
        assert!(s.expired());
        assert!(s.open(&frames[8]).is_none());
    }
}
