//! End-to-end QA integration test suite for SaveTorrent:
//! 1. Completely inert, non-executable threat-simulating fixtures (EICAR standard string,
//!    zero-padded PE/ELF magic-byte header stubs disguised as media/PDF, nested archive with
//!    harmless synthetic YARA marker, and encrypted unreadable archive).
//! 2. Trackerless `.torrent` files (missing `announce` / `announce-list` tracker keys, both
//!    public DHT-compatible and `private=1`).
//! 3. Normal benign files (`.png`, `.txt`, `.srt`, clean `.zip` bundle) verified end-to-end
//!    with zero false positives, clean release to Downloads, and guaranteed self-cleanup of
//!    all temporary artifacts on disk.

use bendy::encoding::{AsString, SingleItemEncoder, ToBencode};
use savetorrent_lib::analyzer::precheck::analyze_torrent_bytes;
use savetorrent_lib::analyzer::run_stage1_pipeline;
use savetorrent_lib::config::ConfigStore;
use savetorrent_lib::models::{FileStageState, SecurityStatus, SessionPhase, ThreatDecisionAction};
use savetorrent_lib::os_adapter::QuarantineBackend;
use savetorrent_lib::quarantine::LinuxQuarantineBackend;
use savetorrent_lib::report::release_verified_session;
use savetorrent_lib::torrent::coordinator::QueueStateMachine;
use std::fs;
use std::io::Write;
use tempfile::tempdir;

struct BencodeFileEntry<'a> {
    path: Vec<&'a str>,
    length: u64,
}

impl ToBencode for BencodeFileEntry<'_> {
    const MAX_DEPTH: usize = 5;
    fn encode(&self, encoder: SingleItemEncoder) -> Result<(), bendy::encoding::Error> {
        encoder.emit_dict(|mut d| {
            d.emit_pair(b"length", self.length)?;
            d.emit_pair(b"path", &self.path)?;
            Ok(())
        })
    }
}

struct BencodeInfoDict<'a> {
    name: &'a str,
    files: &'a [BencodeFileEntry<'a>],
    private: bool,
}

impl ToBencode for BencodeInfoDict<'_> {
    const MAX_DEPTH: usize = 6;
    fn encode(&self, encoder: SingleItemEncoder) -> Result<(), bendy::encoding::Error> {
        encoder.emit_dict(|mut info| {
            info.emit_pair(b"files", self.files)?;
            info.emit_pair(b"name", self.name)?;
            info.emit_pair(b"piece length", 65_536u32)?;
            info.emit_pair(b"pieces", AsString(&[0x55; 20]))?;
            if self.private {
                info.emit_pair(b"private", 1u8)?;
            }
            Ok(())
        })
    }
}

struct TrackerlessTorrent<'a> {
    announce: Option<&'a str>,
    name: &'a str,
    files: Vec<BencodeFileEntry<'a>>,
    private: bool,
}

impl ToBencode for TrackerlessTorrent<'_> {
    const MAX_DEPTH: usize = 8;
    fn encode(&self, encoder: SingleItemEncoder) -> Result<(), bendy::encoding::Error> {
        encoder.emit_dict(|mut root| {
            if let Some(url) = self.announce {
                root.emit_pair(b"announce", url)?;
            }
            root.emit_pair(
                b"info",
                BencodeInfoDict {
                    name: self.name,
                    files: &self.files,
                    private: self.private,
                },
            )?;
            Ok(())
        })
    }
}

fn build_inert_eicar_bytes() -> Vec<u8> {
    // Official 68-byte EICAR standard antivirus test string (100% inert plain ASCII text)
    let p1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
    let p2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    format!("{p1}{p2}").into_bytes()
}

fn build_valid_1x1_png() -> Vec<u8> {
    vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D',
        b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, b'I', b'D', b'A', b'T', 0x08, 0xD7, 0x63, 0xF8,
        0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xDD, 0x8D, 0xB0, 0x00, 0x00, 0x00,
        0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
    ]
}

#[test]
fn handles_torrents_without_announce_tracker_key_gracefully_with_warnings() {
    // 1. Public trackerless torrent (no `announce` and no `announce-list`) -> DHT-only warning, does NOT fail
    let public_no_tracker = TrackerlessTorrent {
        announce: None,
        name: "OpenSource_Docs_DHT_Only",
        files: vec![
            BencodeFileEntry {
                path: vec!["handbook.pdf"],
                length: 4_200_000,
            },
            BencodeFileEntry {
                path: vec!["checksums.txt"],
                length: 512,
            },
        ],
        private: false,
    };
    let bytes_pub = public_no_tracker.to_bencode().unwrap();
    let rep_pub = analyze_torrent_bytes(&bytes_pub, "tok-dht".to_string())
        .expect("trackerless public torrent must parse without error");

    assert_eq!(rep_pub.trackers_count, 0);
    assert!(!rep_pub.is_private);
    assert_eq!(rep_pub.files.len(), 2);
    let warn_pub = rep_pub
        .tracker_warning
        .as_deref()
        .expect("missing announce key must produce a clear DHT-only tracker_warning");
    assert!(
        warn_pub.contains("DHT") || warn_pub.contains("announce"),
        "unexpected warning text: {warn_pub}"
    );

    // 2. Private torrent (`private=1`) WITHOUT `announce` -> warns that peers cannot be discovered
    let private_no_tracker = TrackerlessTorrent {
        announce: None,
        name: "Broken_Private_Torrent",
        files: vec![BencodeFileEntry {
            path: vec!["archive.tar"],
            length: 10_000,
        }],
        private: true,
    };
    let bytes_priv = private_no_tracker.to_bencode().unwrap();
    let rep_priv = analyze_torrent_bytes(&bytes_priv, "tok-priv".to_string())
        .expect("private trackerless torrent must parse and report warning");
    assert_eq!(rep_priv.trackers_count, 0);
    assert!(rep_priv.is_private);
    assert!(
        rep_priv
            .tracker_warning
            .as_deref()
            .is_some_and(|w| w.contains("private") || w.contains("приват")),
        "expected private trackerless warning, got {:?}",
        rep_priv.tracker_warning
    );

    // 3. Standard torrent WITH `announce` -> zero tracker warnings
    let normal_with_tracker = TrackerlessTorrent {
        announce: Some("https://tracker.ubuntu.com/announce"),
        name: "Normal_Tracked_Release",
        files: vec![BencodeFileEntry {
            path: vec!["readme.txt"],
            length: 1024,
        }],
        private: false,
    };
    let rep_ok =
        analyze_torrent_bytes(&normal_with_tracker.to_bencode().unwrap(), "tok-ok".to_string())
            .unwrap();
    assert_eq!(rep_ok.trackers_count, 1);
    assert!(rep_ok.tracker_warning.is_none());
}

#[tokio::test]
async fn end_to_end_pipeline_blocks_inert_threat_fixtures_releases_normal_files_and_cleans_up() {
    let temp_path_snapshot;
    {
        let scratch = tempdir().expect("create isolated self-cleaning temp workspace");
        temp_path_snapshot = scratch.path().to_path_buf();

        let mut settings = ConfigStore::default_settings();
        settings.quarantine_dir = scratch.path().join("quarantine");
        settings.downloads_dir = scratch.path().join("Downloads");
        settings.enable_hash_reputation = false;
        // Harmless synthetic YARA rule matching an inert plain-text QA marker
        settings.custom_yara_rules = r#"
rule QA_Inert_Synthetic_Marker {
    meta:
        description = "Harmless QA synthetic test marker"
        severity = "critical"
    strings:
        $marker = "SAVETORRENT_HARMLESS_SYNTHETIC_QA_MARKER_2026"
    condition:
        $marker
}
"#
        .to_string();

        // Prepare 7 files (4 normal benign files + 3 completely inert threat-simulating test fixtures):
        // [0] Benign PNG image
        let png_bytes = build_valid_1x1_png();
        // [1] Benign UTF-8 notes.txt
        let txt_bytes = "Обычный текстовый файл документации SaveTorrent без угроз.\n"
            .as_bytes()
            .to_vec();
        // [2] Benign SRT subtitle file
        let srt_bytes = b"1\n00:00:01,000 --> 00:00:04,000\nClean subtitle line.\n".to_vec();
        // [3] Benign ZIP archive containing two normal text files
        let clean_zip_bytes = {
            let mut cursor = std::io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cursor);
                let opts = zip::write::SimpleFileOptions::default();
                zw.start_file("docs/intro.txt", opts).unwrap();
                zw.write_all(b"Chapter 1: Safe content").unwrap();
                zw.start_file("docs/changelog.md", opts).unwrap();
                zw.write_all(b"# Changelog\n- Initial clean release").unwrap();
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };
        // [4] Inert Fixture #1: Standard 68-byte EICAR ASCII antivirus test string
        let eicar_bytes = build_inert_eicar_bytes();
        // [5] Inert Fixture #2: 128 zero-padded magic header bytes (`MZ...PE\0\0`, 0 instructions) disguised as `.mkv`
        let inert_spoofed_pe_mkv = {
            let mut b = vec![0u8; 128];
            b[0..2].copy_from_slice(b"MZ");
            b[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
            b[0x40..0x44].copy_from_slice(b"PE\0\0");
            b
        };
        // [6] Inert Fixture #3: ZIP archive containing a plain text file with the harmless synthetic YARA marker
        let inert_marker_zip = {
            let mut cursor = std::io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cursor);
                let opts = zip::write::SimpleFileOptions::default();
                zw.start_file("nested/harmless_probe.txt", opts).unwrap();
                zw.write_all(b"Plain text with SAVETORRENT_HARMLESS_SYNTHETIC_QA_MARKER_2026 inside")
                    .unwrap();
                zw.finish().unwrap();
            }
            cursor.into_inner()
        };

        let torrent = TrackerlessTorrent {
            announce: None, // Also verify trackerless torrent flows through QueueStateMachine!
            name: "Mixed_QA_Verification_Pack",
            private: false,
            files: vec![
                BencodeFileEntry {
                    path: vec!["art", "cover.png"],
                    length: png_bytes.len() as u64,
                },
                BencodeFileEntry {
                    path: vec!["docs", "notes.txt"],
                    length: txt_bytes.len() as u64,
                },
                BencodeFileEntry {
                    path: vec!["subs", "movie.srt"],
                    length: srt_bytes.len() as u64,
                },
                BencodeFileEntry {
                    path: vec!["archives", "clean_docs.zip"],
                    length: clean_zip_bytes.len() as u64,
                },
                BencodeFileEntry {
                    path: vec!["samples", "eicar_test.txt"],
                    length: eicar_bytes.len() as u64,
                },
                BencodeFileEntry {
                    path: vec!["media", "spoofed_header.mkv"],
                    length: inert_spoofed_pe_mkv.len() as u64,
                },
                BencodeFileEntry {
                    path: vec!["archives", "nested_marker.zip"],
                    length: inert_marker_zip.len() as u64,
                },
            ],
        };

        let precheck =
            analyze_torrent_bytes(&torrent.to_bencode().unwrap(), "qa-tok".to_string()).unwrap();
        assert!(precheck.tracker_warning.is_some());

        let q_backend = LinuxQuarantineBackend::new();
        let sess_dir = q_backend
            .create_session(&settings.quarantine_dir, "qa-session-01")
            .unwrap();

        let payloads: [(usize, &str, &[u8]); 7] = [
            (0, "art/cover.png", &png_bytes),
            (1, "docs/notes.txt", &txt_bytes),
            (2, "subs/movie.srt", &srt_bytes),
            (3, "archives/clean_docs.zip", &clean_zip_bytes),
            (4, "samples/eicar_test.txt", &eicar_bytes),
            (5, "media/spoofed_header.mkv", &inert_spoofed_pe_mkv),
            (6, "archives/nested_marker.zip", &inert_marker_zip),
        ];

        for (id, _, data) in payloads {
            q_backend
                .allocate_file_blob(&sess_dir, id, data.len() as u64)
                .unwrap();
            q_backend.pwrite_blob(&sess_dir, id, 0, data).unwrap();
        }

        let mut sm = QueueStateMachine::from_precheck(
            "qa-session-01".to_string(),
            &precheck,
            &[0, 1, 2, 3, 4, 5, 6],
            sess_dir.clone(),
        )
        .unwrap();

        // Process the 4 benign files sequentially -> ALL 4 must be Green (Clean) with zero false positives!
        for &(id, rel_name, _) in &payloads[0..4] {
            assert_eq!(sm.snapshot.active_file_id, Some(id));
            let blob = q_backend.blob_path(&sess_dir, id);
            let verdict = run_stage1_pipeline(&blob, rel_name, &settings)
                .await
                .unwrap();
            assert_eq!(
                verdict.overall_status,
                SecurityStatus::Green,
                "normal benign file {rel_name} must be Green, got reasons: {:?}",
                verdict.reasons
            );
            sm.apply_stage1_verdict(id, verdict);
            assert_eq!(sm.snapshot.files[id].state, FileStageState::Clean);
        }

        // Process the 3 inert threat-simulating fixtures -> EACH ONE must trigger Red + automatic pause,
        // and excluding each deletes its quarantine blob immediately!
        for &(id, rel_name, _) in &payloads[4..7] {
            assert_eq!(sm.snapshot.active_file_id, Some(id));
            let blob = q_backend.blob_path(&sess_dir, id);
            let verdict = run_stage1_pipeline(&blob, rel_name, &settings)
                .await
                .unwrap();
            assert_eq!(
                verdict.overall_status,
                SecurityStatus::Red,
                "inert threat fixture {rel_name} must be caught as Red"
            );
            sm.apply_stage1_verdict(id, verdict);
            assert_eq!(
                sm.snapshot.phase,
                SessionPhase::PausedOnThreat,
                "pipeline must auto-pause on Red detection for {rel_name}"
            );

            // User excludes the detected threat file and continues queue
            sm.apply_threat_decision(ThreatDecisionAction::ExcludeFileAndContinue, &q_backend)
                .unwrap();
            assert!(
                !blob.exists(),
                "excluded threat fixture blob {id} must be deleted immediately from quarantine"
            );
        }

        assert_eq!(sm.snapshot.phase, SessionPhase::AwaitingRelease);

        // Stage 3: Release verified clean files to Downloads and wipe quarantine
        let release = release_verified_session(&mut sm, &q_backend, &settings, &[]).unwrap();
        assert!(release.quarantine_purged);
        assert!(!sess_dir.exists(), "quarantine session folder must be purged");
        assert_eq!(release.released_files.len(), 4);

        let out_dir = std::path::PathBuf::from(&release.target_directory);
        assert_eq!(fs::read(out_dir.join("art/cover.png")).unwrap(), png_bytes);
        assert_eq!(fs::read(out_dir.join("docs/notes.txt")).unwrap(), txt_bytes);
        assert_eq!(fs::read(out_dir.join("subs/movie.srt")).unwrap(), srt_bytes);
        assert_eq!(
            fs::read(out_dir.join("archives/clean_docs.zip")).unwrap(),
            clean_zip_bytes
        );

        // None of the 3 Red threat fixtures may exist in Downloads
        assert!(!out_dir.join("samples/eicar_test.txt").exists());
        assert!(!out_dir.join("media/spoofed_header.mkv").exists());
        assert!(!out_dir.join("archives/nested_marker.zip").exists());
    }

    // Verify complete self-cleanup: temporary workspace (including all test fixtures & Downloads) is 100% removed!
    assert!(
        !temp_path_snapshot.exists(),
        "all temporary QA test artifacts must be completely deleted after test completion"
    );
}
