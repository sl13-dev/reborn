use aes::Aes256;
use aes::cipher::{Block, BlockModeEncrypt, KeyIvInit};
use reborn_core::Secret;
use reborn_nntp::{Article, NntpConfig, NntpConnection};
use reborn_nzb::{Nzb, NzbFile, Segment};
use reborn_testkit::nntp_server::{MockNntp, MockNntpConfig};
use reborn_transfer::{TransferControl, verify};
use reborn_worker::WorkerContext;
use reborn_worker::config::{Paths, UsenetProfile, UsenetRole, WorkerConfig};
use reborn_worker::secrets::{MemorySecretStore, SecretStore, names};
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn enc_id(id: u32) -> Vec<u8> {
    let b = id.to_be_bytes();
    let i = b.iter().position(|&x| x != 0).unwrap_or(3);
    b[i..].to_vec()
}

fn enc_sz(len: usize) -> Vec<u8> {
    for w in 1usize..=8 {
        if (len as u64) <= (1u64 << (7 * w)) - 2 {
            let v = (1u64 << (7 * w)) | (len as u64);
            return (0..w)
                .map(|i| ((v >> (8 * (w - 1 - i))) & 0xFF) as u8)
                .collect();
        }
    }
    unreachable!()
}

fn ebml_elem(id: u32, payload: &[u8]) -> Vec<u8> {
    [enc_id(id), enc_sz(payload.len()), payload.to_vec()].concat()
}

fn write_7z_num(out: &mut Vec<u8>, val: u64) {
    if val < 0x80 {
        out.push(val as u8);
        return;
    }
    let mut extra = 1u32;
    while extra < 8 && val >= (1u64 << (7 * (extra + 1))) {
        extra += 1;
    }
    if extra == 8 {
        out.push(0xFF);
        out.extend_from_slice(&val.to_le_bytes());
    } else {
        let mask = !((1u8 << (8 - extra)) - 1);
        let high = (val >> (8 * extra)) as u8;
        out.push(mask | high);
        for i in 0..extra {
            out.push(((val >> (8 * i)) & 0xFF) as u8);
        }
    }
}

fn encrypt_7zaes(password: &str, salt: &[u8], iv: [u8; 16], plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let cycles_power = 6u8;
    let mut pw_utf16 = Vec::new();
    for u in password.encode_utf16() {
        pw_utf16.extend_from_slice(&u.to_le_bytes());
    }
    let mut hasher = Sha256::new();
    for round in 0u64..(1u64 << cycles_power) {
        hasher.update(salt);
        hasher.update(&pw_utf16);
        hasher.update(round.to_le_bytes());
    }
    let key: [u8; 32] = hasher.finalize().into();

    let padded_len = plain.len().div_ceil(16).max(1) * 16;
    let mut padded = vec![0u8; padded_len];
    padded[..plain.len()].copy_from_slice(plain);
    let mut enc = cbc::Encryptor::<Aes256>::new((&key).into(), (&iv).into());
    let mut blocks: Vec<Block<cbc::Encryptor<Aes256>>> = padded
        .as_chunks::<16>()
        .0
        .iter()
        .map(|&arr| Block::<cbc::Encryptor<Aes256>>::from(arr))
        .collect();
    enc.encrypt_blocks(&mut blocks);
    let mut ct = Vec::with_capacity(padded_len);
    for b in &blocks {
        ct.extend_from_slice(b);
    }

    let mut props = Vec::new();
    props.push(cycles_power | 0x80 | 0x40);
    props.push((((salt.len() - 1) as u8) << 4) | 15);
    props.extend_from_slice(salt);
    props.extend_from_slice(&iv);
    (ct, props)
}

fn build_encrypted_store_7z(inner_name: &str, payload: &[u8], password: &str) -> Vec<u8> {
    let (packed, data_props) = encrypt_7zaes(password, b"u7z!", [0x33; 16], payload);
    let mut hdr = Vec::new();
    hdr.extend_from_slice(&[0x01, 0x04, 0x06]); // kHeader, kMainStreamsInfo, kPackInfo
    write_7z_num(&mut hdr, 0);
    write_7z_num(&mut hdr, 1);
    hdr.push(0x09); // kSize
    write_7z_num(&mut hdr, packed.len() as u64);
    hdr.push(0x00);

    hdr.extend_from_slice(&[0x07, 0x0B]); // kUnPackInfo, kFolder
    write_7z_num(&mut hdr, 1);
    hdr.push(0x00); // external = 0
    write_7z_num(&mut hdr, 1);
    hdr.push(4 | 0x20);
    hdr.extend_from_slice(&[0x06, 0xF1, 0x07, 0x01]);
    write_7z_num(&mut hdr, data_props.len() as u64);
    hdr.extend_from_slice(&data_props);
    hdr.push(0x0C); // kCodersUnPackSize
    write_7z_num(&mut hdr, payload.len() as u64);
    hdr.extend_from_slice(&[0x0A, 0x01]); // kCRC all defined
    hdr.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
    hdr.extend_from_slice(&[0x00, 0x00]); // end UnPackInfo, end MainStreamsInfo

    hdr.push(0x05); // kFilesInfo
    write_7z_num(&mut hdr, 1);
    hdr.push(0x11); // kName
    let mut name_buf = vec![0u8];
    for u in inner_name.encode_utf16() {
        name_buf.extend_from_slice(&u.to_le_bytes());
    }
    name_buf.extend_from_slice(&0u16.to_le_bytes());
    write_7z_num(&mut hdr, name_buf.len() as u64);
    hdr.extend_from_slice(&name_buf);
    hdr.extend_from_slice(&[0x00, 0x00]); // end FilesInfo, end Header

    let hdr_pos = packed.len() as u64;
    let (enc_hdr, hdr_props) = encrypt_7zaes(password, b"hdr!", [0x44; 16], &hdr);
    let mut body = packed;
    body.extend_from_slice(&enc_hdr);

    let mut eh = Vec::new();
    eh.extend_from_slice(&[0x17, 0x06]); // kEncodedHeader, kPackInfo
    write_7z_num(&mut eh, hdr_pos);
    write_7z_num(&mut eh, 1);
    eh.push(0x09);
    write_7z_num(&mut eh, enc_hdr.len() as u64);
    eh.push(0x00);
    eh.extend_from_slice(&[0x07, 0x0B]);
    write_7z_num(&mut eh, 1);
    eh.push(0x00);
    write_7z_num(&mut eh, 1);
    eh.push(4 | 0x20);
    eh.extend_from_slice(&[0x06, 0xF1, 0x07, 0x01]);
    write_7z_num(&mut eh, hdr_props.len() as u64);
    eh.extend_from_slice(&hdr_props);
    eh.push(0x0C);
    write_7z_num(&mut eh, hdr.len() as u64);
    eh.extend_from_slice(&[0x0A, 0x01]);
    eh.extend_from_slice(&crc32fast::hash(&hdr).to_le_bytes());
    eh.extend_from_slice(&[0x00, 0x00]);

    let next_off = body.len() as u64;
    let next_sz = eh.len() as u64;
    let next_crc = crc32fast::hash(&eh);
    let mut start_hdr = Vec::with_capacity(20);
    start_hdr.extend_from_slice(&next_off.to_le_bytes());
    start_hdr.extend_from_slice(&next_sz.to_le_bytes());
    start_hdr.extend_from_slice(&next_crc.to_le_bytes());

    let mut out = Vec::with_capacity(32 + body.len() + eh.len());
    out.extend_from_slice(&reborn_worker::sevenz::SEVENZ_MAGIC);
    out.extend_from_slice(&[0x00, 0x04]);
    out.extend_from_slice(&crc32fast::hash(&start_hdr).to_le_bytes());
    out.extend_from_slice(&start_hdr);
    out.extend_from_slice(&body);
    out.extend_from_slice(&eh);
    out
}

async fn post_yenc_file(
    cfg: &NntpConfig,
    data: &[u8],
    part_size: usize,
    subject_name: &str,
    tag: &str,
) -> NzbFile {
    let mut conn = NntpConnection::connect(cfg).await.unwrap();
    let total = data.len().div_ceil(part_size);
    let mut segments = Vec::with_capacity(total);
    for (idx, chunk) in data.chunks(part_size).enumerate() {
        let part_num = (idx + 1) as u32;
        let offset = (idx * part_size) as u64;
        // Randomize per-article yEnc name to mirror `obfuscated:full-shared`.
        let yenc_name = format!("obf-{tag}-{part_num:03}");
        let mut body = Vec::new();
        reborn_yenc::encode_part(
            chunk,
            &reborn_yenc::PartHeader {
                name: &yenc_name,
                part: part_num,
                total: total as u32,
                file_size: data.len() as u64,
                offset,
                file_crc32: None,
                line_len: reborn_yenc::DEFAULT_LINE_LEN,
            },
            &mut body,
        )
        .unwrap();
        let msg_id = format!("{tag}-{part_num}@mock.example");
        let article = Article::new(
            "poster@mock.example",
            &["alt.binaries.misc".into()],
            &format!("[{tag}] {part_num}/{total}"),
            &msg_id,
            body,
        )
        .unwrap();
        conn.post(&article).await.unwrap();
        segments.push(Segment {
            bytes: chunk.len() as u64,
            number: part_num,
            message_id: msg_id,
        });
    }
    conn.quit().await;
    NzbFile {
        poster: "poster@mock.example".into(),
        date: 1_795_817_840,
        subject: format!("[1/5] - \"{subject_name}\" yEnc (1/{total})"),
        groups: vec!["alt.binaries.misc".into()],
        segments,
    }
}

#[tokio::test]
async fn local_nzb_with_encrypted_split_7z_and_par2_republishes_sanitized_mkv() {
    let server = MockNntp::start(MockNntpConfig::default()).await;
    let nntp_cfg = NntpConfig::new("127.0.0.1", server.addr.port(), false)
        .with_credentials("user", Secret::new("pass"));

    // Build a realistic MKV payload with identifying Title/MuxingApp + Tracks + Cluster.
    let ebml = ebml_elem(0x1A45_DFA3, &ebml_elem(0x4282, b"matroska"));
    let info_body = [
        ebml_elem(0x7BA9, b"Street.Fighter.2026.SPANiSH-USENETHD"),
        ebml_elem(0x4D80, b"libebml v1.4.5"),
        ebml_elem(0x5741, b"mkvmerge v86.0"),
        ebml_elem(0x73A4, &[0xBB; 16]),
    ]
    .concat();
    let info_crc = crc32fast::hash(&info_body);
    let info = ebml_elem(
        0x1549_A966,
        &[ebml_elem(0xBF, &info_crc.to_le_bytes()), info_body].concat(),
    );
    let tracks = ebml_elem(0x1654_AE6B, b"VIDEO_H264_AUDIO_SPANISH_SUBS");
    let cluster = ebml_elem(0x1F43_B675, &vec![0x5Au8; 180_000]);
    let mkv = [
        ebml,
        ebml_elem(
            0x1853_8067,
            &[info, tracks.clone(), cluster.clone()].concat(),
        ),
    ]
    .concat();

    // Pack the MKV inside an encrypted `.7z` and split into 3 volumes (.7z.001..003).
    let password = "UsenetHdTestPassword2026";
    let archive = build_encrypted_store_7z("Street.Fighter.2026.SPANiSH.mkv", &mkv, password);
    let c1 = archive.len() / 3;
    let c2 = (archive.len() * 2) / 3;

    // Seed all 3 `.7z.NNN` volumes + 2 `.par2` files on MockNntp (the `.par2`
    // entries must be skipped and never re-uploaded).
    let f1 = post_yenc_file(
        &nntp_cfg,
        &archive[..c1],
        20_000,
        "Street.Fighter.2026-USENETHD.7z.001",
        "vol1",
    )
    .await;
    let f2 = post_yenc_file(
        &nntp_cfg,
        &archive[c1..c2],
        20_000,
        "Street.Fighter.2026-USENETHD.7z.002",
        "vol2",
    )
    .await;
    let f3 = post_yenc_file(
        &nntp_cfg,
        &archive[c2..],
        20_000,
        "Street.Fighter.2026-USENETHD.7z.003",
        "vol3",
    )
    .await;
    let par_idx = post_yenc_file(
        &nntp_cfg,
        b"PAR2\0PKTdummy-par2-index-data",
        20_000,
        "Street.Fighter.2026-USENETHD.par2",
        "par0",
    )
    .await;
    let par_vol = post_yenc_file(
        &nntp_cfg,
        b"PAR2\0PKTdummy-par2-recovery-volume",
        20_000,
        "Street.Fighter.2026-USENETHD.vol000+001.par2",
        "par1",
    )
    .await;

    let source_nzb = Nzb {
        meta: vec![
            ("password".into(), password.into()),
            ("tag".into(), "obfuscated:full-shared".into()),
        ],
        files: vec![f1, f2, f3, par_idx, par_vol],
    };

    let home = tempfile::tempdir().unwrap();
    let nzb_path = home.path().join("Street.Fighter.2026-USENETHD.nzb");
    std::fs::write(&nzb_path, source_nzb.to_xml().unwrap()).unwrap();

    // Configure WorkerContext with a single `both` Usenet profile on MockNntp.
    let mut cfg = WorkerConfig {
        usenet_profiles: vec![UsenetProfile {
            name: "main".into(),
            host: "127.0.0.1".into(),
            port: server.addr.port(),
            tls: false,
            username: Some("user".into()),
            max_connections: 4,
            usage_percent: 100,
            newsgroups: vec!["alt.binaries.test".into()],
            segment_size: reborn_core::ByteSize(64 * 1024),
            ca_pem: None,
            role: Some(UsenetRole::Both),
        }],
        active_usenet_profile: Some("main".into()),
        ..Default::default()
    };
    cfg.par2.redundancy_percent = 5;

    let secrets = Arc::new(MemorySecretStore::default());
    secrets
        .set(&names::usenet_password("main"), &Secret::new("pass"))
        .unwrap();
    let ctx = WorkerContext::open(Paths::under(home.path()), cfg, secrets).unwrap();

    let job = ctx
        .run_link(nzb_path.to_str().unwrap(), &TransferControl::new(), None, 2)
        .await
        .unwrap();

    // Only the extracted MKV is published (not .7z.001..003 and not stale .par2).
    assert_eq!(job.outcome.files.len(), 1);
    assert_eq!(
        job.outcome.files[0].record.original_name,
        "Street.Fighter.2026.SPANiSH.mkv"
    );
    assert_eq!(job.outcome.files[0].record.size, mkv.len() as u64);

    // StreamProbe captured the original container title BEFORE MkvSanitizer wiped it.
    let media_info = job.outcome.files[0]
        .media_info
        .as_ref()
        .expect("StreamProbe captured MKV metadata");
    assert_eq!(
        media_info.container_title,
        "Street.Fighter.2026.SPANiSH-USENETHD"
    );

    // Re-download the republished MKV from MockNntp and verify exact length,
    // sanitized headers, and untouched tracks + cluster payload.
    let published_nzb_bytes = std::fs::read(&job.nzb_path).unwrap();
    let published_nzb = Nzb::parse(&published_nzb_bytes).unwrap();
    let mut rebuilt = Vec::new();
    let dl = verify::download_file(&nntp_cfg, &published_nzb.files[0], Some(&mut rebuilt))
        .await
        .unwrap();
    assert_eq!(rebuilt.len(), mkv.len());
    assert_eq!(dl.sha256, job.outcome.manifest.files[0].sha256);
    assert!(
        !rebuilt.starts_with(&reborn_worker::sevenz::SEVENZ_MAGIC),
        "republished file must be clean MKV, not 7z"
    );
    let text = String::from_utf8_lossy(&rebuilt);
    assert!(!text.contains("Street.Fighter.2026.SPANiSH-USENETHD"));
    assert!(!text.contains("mkvmerge"));
    assert!(
        rebuilt
            .windows(tracks.len())
            .any(|w| w == tracks.as_slice())
    );
    assert!(
        rebuilt
            .windows(cluster.len())
            .any(|w| w == cluster.as_slice())
    );
}
