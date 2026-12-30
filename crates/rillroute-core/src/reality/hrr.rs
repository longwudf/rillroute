//! In-memory TLS peer. Construct both flights and verify the client Finished
//! independently of the client's HRR state machine.
use super::*;
use crate::{
    config::{InitialKeyShare, Node},
    outbound::DialContext,
    tls::test_identity::{CERT, KEY},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ml_kem::kem::Encapsulate;
use tokio::io::DuplexStream;

fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}
fn extensions(ch: &[u8]) -> Vec<(u16, &[u8])> {
    let pos = 75 + u16::from_be_bytes([ch[71], ch[72]]) as usize;
    let mut rest = &ch[pos + 2..];
    assert_eq!(
        rest.len(),
        u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize
    );
    let mut result = vec![];
    while !rest.is_empty() {
        let n = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        result.push((u16::from_be_bytes([rest[0], rest[1]]), &rest[4..4 + n]));
        rest = &rest[4 + n..];
    }
    result
}
fn shares(ch: &[u8]) -> Vec<(u16, &[u8])> {
    let data = extensions(ch).into_iter().find(|x| x.0 == 51).unwrap().1;
    let mut rest = &data[2..];
    assert_eq!(rest.len(), u16::from_be_bytes([data[0], data[1]]) as usize);
    let mut res = vec![];
    while !rest.is_empty() {
        let n = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        res.push((u16::from_be_bytes([rest[0], rest[1]]), &rest[4..4 + n]));
        rest = &rest[4 + n..];
    }
    res
}
fn hello(ch: &[u8], suite: u16, retry: bool, share: &[u8], cookie: Option<&[u8]>) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend(if retry { HRR } else { [8; 32] });
    body.extend(&ch[38..71]);
    body.extend(suite.to_be_bytes());
    body.push(0);
    let mut exts = vec![0, 43, 0, 2, 3, 4];
    if !share.is_empty() {
        push_ext(&mut exts, 51, share);
    }
    if let Some(c) = cookie {
        push_ext(&mut exts, 44, c);
    }
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);
    frame(2, &body)
}
async fn send(s: &mut DuplexStream, msg: &[u8]) {
    for chunk in msg.chunks(95) {
        s.write_all(&[22, 3, 3]).await.unwrap();
        s.write_u16(chunk.len() as u16).await.unwrap();
        s.write_all(chunk).await.unwrap();
    }
}
async fn receive(s: &mut DuplexStream, cipher: &mut TrafficCipher) -> (u8, Vec<u8>) {
    let (_, aad, wire) = read_tls_record(s).await.unwrap();
    cipher.decrypt_record(&aad, &wire).unwrap()
}

fn parameters(initial: Option<InitialKeyShare>) -> (Node, DialContext) {
    let node = Node {
        server: "origin.example".into(),
        tls: true,
        initial_key_share: initial,
        #[cfg(feature = "reality")]
        reality_public_key: Some(hex::encode(
            X25519PublicKey::from(&X25519Secret::from([9; 32])).as_bytes(),
        )),
        ..Default::default()
    };
    let ctx = DialContext {
        nameserver_policy: Default::default(),
        upstream_dns: "127.0.0.1:1".parse().unwrap(),
        family: String::new(),
        relay: None,
        skip_verify: false,
        pinned_sha256: (!cfg!(feature = "reality"))
            .then(|| crate::tls::sha256_hex(&STANDARD.decode(CERT).unwrap())),
    };
    (node, ctx)
}

fn certificate(ch: &[u8], x: &[u8; 32]) -> Vec<u8> {
    let cert = STANDARD.decode(CERT).unwrap();
    #[cfg(not(feature = "reality"))]
    {
        let _ = (ch, x);
        cert
    }
    #[cfg(feature = "reality")]
    {
        let mut cert = cert;
        let dh = X25519Secret::from([9; 32]).diffie_hellman(&X25519PublicKey::from(*x));
        let mut auth = [0; 32];
        Hkdf::<Sha256>::new(Some(&ch[6..26]), dh.as_bytes())
            .expand(b"REALITY", &mut auth)
            .unwrap();
        let mut aad = ch.to_vec();
        aad[39..71].fill(0);
        let mut proof = ch[39..55].to_vec();
        Aes256Gcm::new_from_slice(&auth)
            .unwrap()
            .decrypt_in_place_detached((&ch[26..38]).into(), &aad, &mut proof, (&ch[55..71]).into())
            .unwrap();
        let parsed = X509Certificate::from_der(&cert).unwrap().1;
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth).unwrap();
        mac.update(parsed.public_key().subject_public_key.as_ref());
        let pos = cert.len() - 64;
        cert[pos..].copy_from_slice(&mac.finalize().into_bytes());
        cert
    }
}

async fn peer(mut s: DuplexStream, requested: Option<u16>, with_cookie: bool) {
    let (kind, _, ch1) = read_tls_record(&mut s).await.unwrap();
    assert_eq!(kind, 22);
    let suite = if with_cookie {
        TLS_AES_256_GCM_SHA384
    } else {
        TLS_AES_128_GCM_SHA256
    };
    let (kind, hash) = CipherKind::from_suite(suite).unwrap();
    let cookie = with_cookie.then_some(&[0, 4, 0, 255, 0, 2][..]);
    let selected = requested.map(u16::to_be_bytes);
    let hrr = hello(
        &ch1,
        suite,
        true,
        selected.as_ref().map_or(&[], |x| x.as_slice()),
        cookie,
    );
    send(&mut s, &hrr).await;
    if with_cookie {
        s.write_all(&CCS).await.unwrap();
    }
    let (ty, _, body) = read_tls_record(&mut s).await.unwrap();
    assert_eq!((ty, body), (20, vec![1]));
    let (ty, hdr, ch2) = read_tls_record(&mut s).await.unwrap();
    assert_eq!((ty, hdr[2]), (22, 3));
    assert_eq!(&ch1[4..71], &ch2[4..71]);
    let unchanged = |id: u16| id != 44 && (requested.is_none() || id != 51);
    assert!(extensions(&ch1)
        .into_iter()
        .filter(|x| unchanged(x.0))
        .eq(extensions(&ch2).into_iter().filter(|x| unchanged(x.0))));
    assert!(extensions(&ch2)
        .into_iter()
        .filter(|x| x.0 == 44)
        .map(|x| x.1)
        .eq(cookie));
    let group = requested.unwrap_or(X25519_GROUP);
    let second = shares(&ch2);
    if requested.is_some() {
        assert!(!shares(&ch1).iter().any(|x| x.0 == group));
        assert_eq!(second.len(), 1);
    }
    let share = second.iter().find(|x| x.0 == group).unwrap().1;
    let pk: [u8; 32] = share[share.len() - 32..].try_into().unwrap();
    for (_, data) in shares(&ch1)
        .into_iter()
        .filter(|x| matches!(x.0, X25519_GROUP | HYBRID_GROUP))
    {
        assert_eq!(&data[data.len() - 32..], &pk);
    }
    let cert = certificate(&ch1, &pk);
    let eph = X25519Secret::random_from_rng(rand::thread_rng());
    let mut server_key = vec![];
    let mut secret = vec![];
    if group == HYBRID_GROUP {
        let ek =
            <MlKem768 as KemCore>::EncapsulationKey::from_bytes(share[..1184].try_into().unwrap());
        let (ciphertext, key) = ek.encapsulate(&mut rand::thread_rng()).unwrap();
        server_key.extend_from_slice(&ciphertext);
        secret.extend_from_slice(&key);
    }
    server_key.extend(X25519PublicKey::from(&eph).as_bytes());
    secret.extend(eph.diffie_hellman(&X25519PublicKey::from(pk)).as_bytes());
    let mut entry = group.to_be_bytes().to_vec();
    entry.extend((server_key.len() as u16).to_be_bytes());
    entry.extend(server_key);
    let sh = hello(&ch2, suite, false, &entry, None);
    send(&mut s, &sh).await;
    let mut transcript = frame(254, &hash.digest(&ch1));
    transcript.extend(hrr);
    transcript.extend(ch2);
    transcript.extend(sh);
    let zeros = vec![0; hash.len()];
    let derived = |secret: &[u8]| hash.derive_secret(secret, b"derived", &hash.digest(&[]));
    let hs = hash.hkdf_extract(&derived(&hash.hkdf_extract(&zeros, &zeros)), &secret);
    let c = hash.derive_secret(&hs, b"c hs traffic", &hash.digest(&transcript));
    let server = hash.derive_secret(&hs, b"s hs traffic", &hash.digest(&transcript));
    let finished = |key: &[u8], tr: &[u8]| {
        frame(
            20,
            &hash.hmac(
                &hash.hkdf_expand_label(key, b"finished", &[], hash.len()),
                &hash.digest(tr),
            ),
        )
    };
    let start = transcript.len();
    transcript.extend(frame(8, &[0, 0]));
    let mut list = frame(0, &cert);
    list.remove(0);
    list.extend([0, 0]);
    transcript.extend(frame(11, &frame(0, &list)));
    let key = crate::tls::crypto_provider()
        .key_provider
        .load_private_key(
            rustls::pki_types::PrivatePkcs8KeyDer::from(STANDARD.decode(KEY).unwrap()).into(),
        )
        .unwrap();
    let signer = key
        .choose_scheme(&[rustls::SignatureScheme::ED25519])
        .unwrap();
    let mut signed = vec![32; 64];
    signed.extend(b"TLS 1.3, server CertificateVerify\0");
    signed.extend(hash.digest(&transcript));
    let mut cv = vec![8, 7, 0, 64];
    cv.extend(signer.sign(&signed).unwrap());
    transcript.extend(frame(15, &cv));
    transcript.extend(finished(&server, &transcript));
    let record = TrafficCipher::new(kind, hash, &server)
        .encrypt_record(22, &transcript[start..])
        .unwrap();
    s.write_all(&record).await.unwrap();
    let mut rx = TrafficCipher::new(kind, hash, &c);
    assert_eq!(
        receive(&mut s, &mut rx).await,
        (22, finished(&c, &transcript))
    );
    let master = hash.hkdf_extract(&derived(&hs), &zeros);
    let app = |label| {
        TrafficCipher::new(
            kind,
            hash,
            &hash.derive_secret(&master, label, &hash.digest(&transcript)),
        )
    };
    let mut rx = app(b"c ap traffic");
    assert_eq!(receive(&mut s, &mut rx).await, (23, b"ping".to_vec()));
    s.write_all(&app(b"s ap traffic").encrypt_record(23, b"pong").unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn complete_retry() {
    for (requested, initial) in [
        (Some(X25519_GROUP), Some(InitialKeyShare::X25519MlKem768)),
        (Some(HYBRID_GROUP), Some(InitialKeyShare::X25519)),
        (None, None),
    ] {
        for cookie in [true, false] {
            if !cookie && requested.is_none() {
                continue;
            }
            let (node, ctx) = parameters(initial);
            let (a, b) = tokio::io::duplex(16384);
            let client = async {
                let mut stream = connect(Box::new(a), &node, &ctx).await.unwrap();
                stream.write_all(b"ping").await.unwrap();
                stream.flush().await.unwrap();
                let mut buf = [0; 4];
                stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"pong");
            };
            tokio::join!(client, peer(b, requested, cookie));
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Bad {
    Repeated,
    ChangedSuite,
    ChangedGroup,
    UnknownGroup,
    OfferedGroup,
    InvalidSuite,
    Session,
    FinalSession,
    Version,
    MissingVersion,
    EmptyCookie,
    CookieLength,
    HugeCookie,
    DuplicateCookie,
    ExtraShareBytes,
    NoChange,
    MalformedCcs,
}

async fn malformed(mut s: DuplexStream, case: Bad) {
    use Bad::*;
    let (_, _, ch) = read_tls_record(&mut s).await.unwrap();
    let mut group = X25519_GROUP.to_be_bytes().to_vec();
    let mut cookie = vec![0, 1, 42];
    match case {
        UnknownGroup => group = vec![0, 23],
        OfferedGroup => group = HYBRID_GROUP.to_be_bytes().to_vec(),
        ExtraShareBytes => group.push(0),
        NoChange => group.clear(),
        EmptyCookie => cookie = vec![0, 0],
        CookieLength => cookie[1] = 9,
        HugeCookie => {
            cookie = 4097u16.to_be_bytes().to_vec();
            cookie.resize(4099, 1);
        }
        _ => {}
    }
    let mut retry = hello(
        &ch,
        TLS_AES_128_GCM_SHA256,
        true,
        &group,
        (!matches!(case, NoChange)).then_some(&cookie),
    );
    match case {
        InvalidSuite => retry[71] = 0xc0,
        Session => retry[39] ^= 1,
        Version => retry[81] = 3,
        MissingVersion => retry[77] = 41,
        DuplicateCookie => {
            push_ext(&mut retry, 44, &cookie);
            let n = retry.len();
            retry[74..76].copy_from_slice(&((n - 76) as u16).to_be_bytes());
            retry[1..4].copy_from_slice(&((n - 4) as u32).to_be_bytes()[1..]);
        }
        _ => {}
    }
    send(&mut s, &retry).await;
    if !matches!(
        case,
        Repeated | ChangedSuite | ChangedGroup | FinalSession | MalformedCcs
    ) {
        return;
    }
    assert_eq!(read_tls_record(&mut s).await.unwrap().0, 20);
    let (_, _, ch2) = read_tls_record(&mut s).await.unwrap();
    match case {
        Repeated => send(&mut s, &retry).await,
        MalformedCcs => s.write_all(&[20, 3, 3, 0, 1, 2]).await.unwrap(),
        _ => {
            let mut share = if matches!(case, ChangedGroup) {
                vec![0x11, 0xec, 4, 0x60]
            } else {
                vec![0, 29, 0, 32]
            };
            share.resize(
                if matches!(case, ChangedGroup) {
                    1124
                } else {
                    36
                },
                5,
            );
            let suite = if matches!(case, ChangedSuite) {
                TLS_AES_256_GCM_SHA384
            } else {
                TLS_AES_128_GCM_SHA256
            };
            let mut sh = hello(&ch2, suite, false, &share, None);
            if matches!(case, FinalSession) {
                sh[65] ^= 1;
            }
            send(&mut s, &sh).await;
        }
    }
}

#[tokio::test]
async fn rejects_invalid_retries() {
    use Bad::*;
    for case in [
        Repeated,
        ChangedSuite,
        ChangedGroup,
        UnknownGroup,
        OfferedGroup,
        InvalidSuite,
        Session,
        FinalSession,
        Version,
        MissingVersion,
        EmptyCookie,
        CookieLength,
        HugeCookie,
        DuplicateCookie,
        ExtraShareBytes,
        NoChange,
        MalformedCcs,
    ] {
        let (a, b) = tokio::io::duplex(16384);
        let (node, ctx) = parameters(Some(InitialKeyShare::X25519MlKem768));
        let (result, _) = tokio::join!(connect(Box::new(a), &node, &ctx), malformed(b, case));
        assert_eq!(
            result.err().unwrap().kind(),
            io::ErrorKind::InvalidData,
            "{case:?}"
        );
    }
}
