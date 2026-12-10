//! Source audits for the crate's security boundary (RXC-SEC-002).

use std::fs;
use std::path::Path;

#[test]
fn production_source_never_administers_the_server_or_listens() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden = [
        "server.stop",
        "server.config_reload",
        "server.tailscale",
        "UnixListener",
        "TcpListener",
    ];
    for entry in fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        // The test kit plays the server and is only built for tests.
        if path.file_name().unwrap() == "testkit.rs" {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for needle in forbidden {
            assert!(
                !text.contains(needle),
                "{} mentions {needle}",
                path.display()
            );
        }
    }
}

#[test]
fn secrets_do_not_implement_serialize() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for (file, ty) in [
        ("protocol.rs", "pub struct ReconnectToken"),
        ("handshake.rs", "pub struct DataTicket"),
        ("handshake.rs", "pub struct StreamToken"),
    ] {
        let text = fs::read_to_string(src.join(file)).unwrap();
        let at = text.find(ty).unwrap_or_else(|| panic!("{ty} in {file}"));
        let derive_start = text[..at].rfind("#[derive").unwrap();
        assert!(
            !text[derive_start..at].contains("Serialize"),
            "{ty} derives Serialize"
        );
    }
}
