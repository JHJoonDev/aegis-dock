use std::{collections::HashSet, path::Path};

#[test]
fn catalog_matches_pinned_manifest_and_actual_ttf_assets() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/fonts");
    let manifest: toml::Value = std::fs::read_to_string(root.join("manifest.toml"))
        .unwrap()
        .parse()
        .unwrap();
    let fonts = manifest["fonts"].as_array().unwrap();
    assert_eq!(aegis_fonts::catalog().len(), 16);
    assert_eq!(fonts.len(), aegis_fonts::catalog().len());
    let mut ids = HashSet::new();
    let mut total = 0;
    for info in aegis_fonts::catalog() {
        assert!(ids.insert(info.id));
        let font = fonts
            .iter()
            .find(|font| font["id"].as_str() == Some(info.id))
            .unwrap();
        assert_eq!(font["family"].as_str(), Some(info.family));
        assert_eq!(font["display_ko"].as_str(), Some(info.display_ko));
        assert_eq!(font["korean"].as_bool(), Some(info.korean));
        assert!(matches!(info.license, "OFL-1.1" | "Apache-2.0"));
        assert!(aegis_fonts::license_text(info.id)
            .unwrap()
            .contains("OPEN FONT LICENSE"));
        let faces = font["faces"].as_array().unwrap();
        assert_eq!(
            info.has_bold,
            faces
                .iter()
                .any(|face| face["weight"].as_integer() == Some(700))
        );
        for face in faces {
            let relative = face["file"].as_str().unwrap();
            assert!(!Path::new(relative).is_absolute() && !relative.contains(".."));
            let data = std::fs::read(root.join(relative)).unwrap();
            assert_eq!(&data[..4], &[0, 1, 0, 0]);
            assert_eq!(face["original_sha256"].as_str().unwrap().len(), 64);
            assert_eq!(face["subset_sha256"].as_str().unwrap().len(), 64);
            let source = face["source_url"].as_str().unwrap();
            assert!(
                source.starts_with("https://raw.githubusercontent.com/google/fonts/")
                    || source
                        .starts_with("https://raw.githubusercontent.com/orioncactus/pretendard/")
            );
            if info.korean {
                assert!(face["hangul_syllables"].as_integer().unwrap() >= 2350);
            }
            total += data.len();
        }
    }
    assert!(total <= 25_000_000);
    assert_eq!(
        total as i64,
        manifest["total_subset_bytes"].as_integer().unwrap()
    );
}

#[test]
fn rc_fragment_uses_named_faces_without_embedding_bytes_in_library() {
    let dir = std::env::temp_dir().join(format!("aegis-font-rc-{}", std::process::id()));
    let path = aegis_fonts::build::write_rc(&dir);
    let rc = std::fs::read_to_string(&path).unwrap();
    for font in aegis_fonts::catalog() {
        assert!(rc.contains(&format!("{} RCDATA", font.id.to_ascii_uppercase())));
        assert_eq!(
            rc.contains(&format!("{}_BOLD RCDATA", font.id.to_ascii_uppercase())),
            font.has_bold
        );
    }
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
