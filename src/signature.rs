//! Commit signature inspection from raw commit headers.
//!
//! This reads the `gpgsig` header of a commit object and reports whether a
//! signature is present, what type it is, and which key it claims.
//!
//! **Nothing here verifies a signature.** The key is whatever the commit
//! embeds, so a forged commit can carry any key it likes. Use the result to
//! group and compare commits, then verify the ones that matter with git.
//!
//! `git log`'s `%G?` placeholder is not used: without an allowed-signers file
//! it reports SSH-signed commits as unsigned, and it shells out to gpg for
//! every PGP-signed commit.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::{Context, Result, bail};
use serde::Serialize;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SignatureKind {
    #[default]
    None,
    Ssh,
    Pgp,
    X509,
    Other,
}

/// Signature presence, type and claimed key for one commit. Unverified.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SignatureInfo {
    pub kind: SignatureKind,
    /// SSH: `<key type> <base64 public key>` (the form used in
    /// `authorized_keys`). PGP: 16-hex-digit issuer key ID. `None` when the
    /// commit is unsigned or the key could not be read.
    pub key: Option<String>,
}

impl SignatureInfo {
    pub fn is_signed(&self) -> bool {
        self.kind != SignatureKind::None
    }
}

/// Read signature information from a raw commit object.
pub fn parse_signature(raw_commit: &[u8]) -> SignatureInfo {
    let Some(armor) = signature_header(raw_commit) else {
        return SignatureInfo::default();
    };

    if armor.contains("BEGIN SSH SIGNATURE") {
        SignatureInfo {
            kind: SignatureKind::Ssh,
            key: ssh_public_key(&armor),
        }
    } else if armor.contains("BEGIN PGP SIGNATURE") || armor.contains("BEGIN PGP MESSAGE") {
        SignatureInfo {
            kind: SignatureKind::Pgp,
            key: pgp_issuer_key_id(&armor),
        }
    } else if armor.contains("BEGIN SIGNED MESSAGE") {
        SignatureInfo {
            kind: SignatureKind::X509,
            key: None,
        }
    } else {
        SignatureInfo {
            kind: SignatureKind::Other,
            key: None,
        }
    }
}

/// Extract the value of the first `gpgsig` (or `gpgsig-sha256`) header.
///
/// Only the header block is searched, so a commit message that happens to
/// contain the word cannot be mistaken for a signature. Continuation lines
/// start with one space, which is removed.
fn signature_header(raw_commit: &[u8]) -> Option<String> {
    let header_end = raw_commit
        .windows(2)
        .position(|pair| pair == b"\n\n")
        .unwrap_or(raw_commit.len());
    let headers = String::from_utf8_lossy(&raw_commit[..header_end]);

    let mut value: Option<String> = None;
    let mut in_signature = false;
    for line in headers.split('\n') {
        if let Some(continuation) = line.strip_prefix(' ') {
            if in_signature && let Some(current) = value.as_mut() {
                current.push('\n');
                current.push_str(continuation);
            }
            continue;
        }
        if in_signature {
            break;
        }
        let first_line = line
            .strip_prefix("gpgsig ")
            .or_else(|| line.strip_prefix("gpgsig-sha256 "));
        if let Some(first_line) = first_line {
            value = Some(first_line.to_string());
            in_signature = true;
        }
    }
    value
}

/// Decode the base64 body of an ASCII-armored block.
fn armor_body(armor: &str) -> Option<Vec<u8>> {
    let mut encoded = String::new();
    let mut started = false;
    let mut in_armor_headers = true;
    for line in armor.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") {
            started = true;
            continue;
        }
        if !started {
            continue;
        }
        if line.starts_with("-----END ") {
            break;
        }
        if in_armor_headers {
            // PGP armor may carry "Key: value" lines, ended by a blank line.
            if line.is_empty() {
                in_armor_headers = false;
                continue;
            }
            if line.contains(": ") {
                continue;
            }
            in_armor_headers = false;
        }
        // PGP armor ends with a CRC line that starts with '='.
        if line.is_empty() || line.starts_with('=') {
            continue;
        }
        encoded.push_str(line);
    }
    if encoded.is_empty() {
        return None;
    }
    base64_decode(&encoded)
}

/// The public key embedded in an SSH signature, as `<type> <base64>`.
fn ssh_public_key(armor: &str) -> Option<String> {
    let blob = armor_body(armor)?;
    let mut reader = Reader::new(&blob);
    if reader.take(6)? != b"SSHSIG" {
        return None;
    }
    let _version = reader.u32()?;
    let public_key = reader.string()?;

    let key_type = std::str::from_utf8(Reader::new(public_key).string()?).ok()?;
    if key_type.is_empty() || !key_type.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(format!("{} {}", key_type, base64_encode(public_key)))
}

/// The issuer key ID of an OpenPGP signature, as 16 uppercase hex digits.
fn pgp_issuer_key_id(armor: &str) -> Option<String> {
    let data = armor_body(armor)?;
    let mut reader = Reader::new(&data);

    let tag_byte = reader.u8()?;
    if tag_byte & 0x80 == 0 {
        return None;
    }
    let (tag, length) = if tag_byte & 0x40 != 0 {
        // New packet format.
        let first = reader.u8()? as usize;
        let length = match first {
            0..=191 => first,
            192..=223 => ((first - 192) << 8) + reader.u8()? as usize + 192,
            255 => reader.u32()? as usize,
            _ => return None,
        };
        (tag_byte & 0x3f, length)
    } else {
        // Old packet format.
        let length = match tag_byte & 0x03 {
            0 => reader.u8()? as usize,
            1 => reader.u16()? as usize,
            2 => reader.u32()? as usize,
            _ => reader.remaining(),
        };
        ((tag_byte >> 2) & 0x0f, length)
    };
    if tag != 2 {
        return None;
    }

    let body_len = length.min(reader.remaining());
    let mut body = Reader::new(reader.take(body_len)?);
    match body.u8()? {
        3 => {
            // version, hashed length (5), type (1) + creation time (4), key ID (8)
            let _hashed_len = body.u8()?;
            body.take(5)?;
            Some(hex_upper(body.take(8)?))
        }
        version @ 4..=6 => {
            body.take(3)?; // signature type, public-key algorithm, hash algorithm
            let hashed = subpacket_area(&mut body, version)?;
            let unhashed = subpacket_area(&mut body, version)?;
            let (id_a, fpr_a) = issuer_subpackets(hashed);
            let (id_b, fpr_b) = issuer_subpackets(unhashed);
            id_a.or(id_b).or(fpr_a).or(fpr_b)
        }
        _ => None,
    }
}

fn subpacket_area<'a>(body: &mut Reader<'a>, version: u8) -> Option<&'a [u8]> {
    let length = if version == 6 {
        body.u32()? as usize
    } else {
        body.u16()? as usize
    };
    body.take(length)
}

/// Returns (issuer key ID, key ID derived from issuer fingerprint).
fn issuer_subpackets(area: &[u8]) -> (Option<String>, Option<String>) {
    let mut key_id = None;
    let mut from_fingerprint = None;
    let mut reader = Reader::new(area);
    while reader.remaining() > 0 {
        let Some(first) = reader.u8() else { break };
        let length = match first as usize {
            n @ 0..=191 => Some(n),
            n @ 192..=254 => reader
                .u8()
                .map(|second| ((n - 192) << 8) + second as usize + 192),
            _ => reader.u32().map(|n| n as usize),
        };
        let Some(length) = length else { break };
        if length == 0 {
            break;
        }
        let Some(packet) = reader.take(length) else {
            break;
        };
        let kind = packet[0] & 0x7f;
        let data = &packet[1..];
        match kind {
            // Issuer key ID.
            16 if data.len() == 8 => key_id = Some(hex_upper(data)),
            // Issuer fingerprint: key version, then the fingerprint.
            33 if data.len() > 8 => {
                let fingerprint = &data[1..];
                from_fingerprint = match data[0] {
                    // v4: the key ID is the last 8 bytes of the fingerprint.
                    4 if fingerprint.len() == 20 => Some(hex_upper(&fingerprint[12..])),
                    // v5 and v6: the key ID is the first 8 bytes.
                    5 | 6 if fingerprint.len() >= 8 => Some(hex_upper(&fingerprint[..8])),
                    _ => None,
                };
            }
            _ => {}
        }
    }
    (key_id, from_fingerprint)
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Bounds-checked cursor over a byte slice.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn remaining(&self) -> usize {
        self.data.len()
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        if count > self.data.len() {
            return None;
        }
        let (head, tail) = self.data.split_at(count);
        self.data = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A length-prefixed string as used by the SSH wire format.
    fn string(&mut self) -> Option<&'a [u8]> {
        let length = self.u32()? as usize;
        self.take(length)
    }
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        acc = (acc << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(BASE64_ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            BASE64_ALPHABET[(triple >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            BASE64_ALPHABET[triple as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

/// The committer timestamp of a raw commit object, in Unix seconds.
///
/// The header line is `committer <name> <email> <seconds> <offset>`.
pub fn parse_committer_time(raw_commit: &[u8]) -> Option<i64> {
    let header_end = raw_commit
        .windows(2)
        .position(|pair| pair == b"\n\n")
        .unwrap_or(raw_commit.len());
    let headers = String::from_utf8_lossy(&raw_commit[..header_end]);
    let line = headers
        .split('\n')
        .find_map(|line| line.strip_prefix("committer "))?;
    let mut fields = line.rsplit(' ');
    let _offset = fields.next()?;
    fields.next()?.parse().ok()
}

/// Looks up raw commit objects through one long-lived `git cat-file --batch`.
pub struct SignatureProbe {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    buffer: Vec<u8>,
}

impl SignatureProbe {
    pub fn spawn(repo: &str) -> Result<Self> {
        let mut child = Command::new("git")
            .arg("-C")
            .arg(repo)
            .arg("cat-file")
            .arg("--batch")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .context("failed to spawn git cat-file")?;
        let stdin = child.stdin.take().context("git cat-file missing stdin")?;
        let stdout = child.stdout.take().context("git cat-file missing stdout")?;
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            buffer: Vec::new(),
        })
    }

    /// Signature information for one commit.
    pub fn lookup(&mut self, sha: &str) -> Result<SignatureInfo> {
        match self.read_commit(sha)? {
            Some(raw) => Ok(parse_signature(raw)),
            None => bail!("git cat-file has no commit object for {sha}"),
        }
    }

    /// The committer time of a commit, or `None` when the repository does
    /// not hold it, as with the parents at the edge of a shallow clone.
    pub fn committer_time(&mut self, sha: &str) -> Result<Option<i64>> {
        Ok(self.read_commit(sha)?.and_then(parse_committer_time))
    }

    /// The raw commit object, or `None` if `sha` is missing or not a commit.
    fn read_commit(&mut self, sha: &str) -> Result<Option<&[u8]>> {
        let stdin = self.stdin.as_mut().context("signature probe is closed")?;
        stdin
            .write_all(format!("{sha}\n").as_bytes())
            .context("failed to write to git cat-file")?;
        stdin.flush().context("failed to flush git cat-file")?;

        let mut header = String::new();
        let read = self
            .stdout
            .read_line(&mut header)
            .context("failed to read from git cat-file")?;
        if read == 0 {
            bail!("git cat-file closed its output while reading commit {sha}");
        }
        let mut fields = header.trim_end().split(' ');
        let _object_id = fields.next();
        let object_type = fields.next().unwrap_or("");
        if object_type == "missing" {
            // "<sha> missing" has no body to read.
            return Ok(None);
        }
        let size: usize = fields
            .next()
            .context("git cat-file header has no size")?
            .parse()
            .context("git cat-file header has an invalid size")?;

        // The object is followed by one newline.
        self.buffer.resize(size + 1, 0);
        self.stdout
            .read_exact(&mut self.buffer)
            .context("failed to read commit object from git cat-file")?;
        if object_type != "commit" {
            return Ok(None);
        }
        Ok(Some(&self.buffer[..size]))
    }
}

impl Drop for SignatureProbe {
    fn drop(&mut self) {
        // Closing stdin makes git cat-file exit.
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commit_with_headers(extra_headers: &str, message: &str) -> Vec<u8> {
        format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
             author A <a@example.com> 1700000000 +0000\n\
             committer A <a@example.com> 1700000000 +0000\n\
             {extra_headers}\n{message}\n"
        )
        .into_bytes()
    }

    /// Build an SSHSIG blob with the given public key, armored as git stores it.
    fn ssh_signature_header(key_type: &str, key_bytes: &[u8]) -> String {
        let mut public_key = Vec::new();
        public_key.extend_from_slice(&(key_type.len() as u32).to_be_bytes());
        public_key.extend_from_slice(key_type.as_bytes());
        public_key.extend_from_slice(&(key_bytes.len() as u32).to_be_bytes());
        public_key.extend_from_slice(key_bytes);

        let mut blob = b"SSHSIG".to_vec();
        blob.extend_from_slice(&1u32.to_be_bytes());
        blob.extend_from_slice(&(public_key.len() as u32).to_be_bytes());
        blob.extend_from_slice(&public_key);
        blob.extend_from_slice(&3u32.to_be_bytes());
        blob.extend_from_slice(b"git");
        blob.extend_from_slice(&[0u8; 40]); // stand-in for the rest of the blob

        let encoded = base64_encode(&blob);
        let mut header = String::from("gpgsig -----BEGIN SSH SIGNATURE-----\n");
        for line in encoded.as_bytes().chunks(70) {
            header.push(' ');
            header.push_str(std::str::from_utf8(line).unwrap());
            header.push('\n');
        }
        header.push_str(" -----END SSH SIGNATURE-----\n");
        header
    }

    /// Build a v4 OpenPGP signature packet, armored as git stores it.
    fn pgp_signature_header(hashed: &[u8], unhashed: &[u8], armor_headers: bool) -> String {
        let mut body = vec![4u8, 0x00, 22, 10]; // v4, binary doc, EdDSA, SHA-512
        body.extend_from_slice(&(hashed.len() as u16).to_be_bytes());
        body.extend_from_slice(hashed);
        body.extend_from_slice(&(unhashed.len() as u16).to_be_bytes());
        body.extend_from_slice(unhashed);
        body.extend_from_slice(&[0u8; 20]); // stand-in for hash prefix and MPIs

        let mut packet = vec![0x88u8, body.len() as u8]; // old format, tag 2, 1-byte length
        packet.extend_from_slice(&body);

        let mut header = String::from("gpgsig -----BEGIN PGP SIGNATURE-----\n");
        if armor_headers {
            header.push_str(" Version: GnuPG v2\n");
        }
        header.push_str(" \n");
        for line in base64_encode(&packet).as_bytes().chunks(64) {
            header.push(' ');
            header.push_str(std::str::from_utf8(line).unwrap());
            header.push('\n');
        }
        header.push_str(" =AbCd\n -----END PGP SIGNATURE-----\n");
        header
    }

    fn subpacket(kind: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![(data.len() + 1) as u8, kind];
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn base64_round_trip() {
        for sample in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(base64_decode(&base64_encode(sample)).unwrap(), sample);
        }
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert!(base64_decode("not*base64").is_none());
    }

    #[test]
    fn unsigned_commit_has_no_signature() {
        let raw = commit_with_headers("", "plain commit");
        assert_eq!(parse_signature(&raw), SignatureInfo::default());
        assert!(!parse_signature(&raw).is_signed());
    }

    #[test]
    fn signature_text_in_message_is_ignored() {
        let raw = commit_with_headers(
            "",
            "gpgsig -----BEGIN PGP SIGNATURE-----\n fake\n -----END PGP SIGNATURE-----",
        );
        assert_eq!(parse_signature(&raw).kind, SignatureKind::None);
    }

    #[test]
    fn ssh_signature_yields_public_key() {
        let key_bytes = [7u8; 32];
        let raw = commit_with_headers(&ssh_signature_header("ssh-ed25519", &key_bytes), "signed");
        let info = parse_signature(&raw);

        assert_eq!(info.kind, SignatureKind::Ssh);
        let key = info.key.expect("ssh key");
        let (key_type, encoded) = key.split_once(' ').unwrap();
        assert_eq!(key_type, "ssh-ed25519");
        // The blob is the standard public key encoding: type string + key string.
        let blob = base64_decode(encoded).unwrap();
        assert_eq!(&blob[4..15], b"ssh-ed25519");
        assert_eq!(&blob[19..], &key_bytes);
    }

    #[test]
    fn pgp_signature_uses_issuer_key_id() {
        let key_id = [0xB5, 0x69, 0x0E, 0xEE, 0xBB, 0x95, 0x21, 0x94];
        let hashed = subpacket(2, &[0x65, 0x00, 0x00, 0x00]); // creation time
        let unhashed = subpacket(16, &key_id);
        let raw = commit_with_headers(&pgp_signature_header(&hashed, &unhashed, true), "signed");
        let info = parse_signature(&raw);

        assert_eq!(info.kind, SignatureKind::Pgp);
        assert_eq!(info.key.as_deref(), Some("B5690EEEBB952194"));
    }

    #[test]
    fn pgp_signature_falls_back_to_fingerprint() {
        let mut fingerprint = vec![4u8]; // key version
        fingerprint.extend_from_slice(&[0x11; 12]);
        fingerprint.extend_from_slice(&[0x4A, 0xEE, 0x18, 0xF8, 0x3A, 0xFD, 0xEB, 0x23]);
        let hashed = subpacket(33, &fingerprint);
        let raw = commit_with_headers(&pgp_signature_header(&hashed, &[], false), "signed");
        let info = parse_signature(&raw);

        assert_eq!(info.kind, SignatureKind::Pgp);
        assert_eq!(info.key.as_deref(), Some("4AEE18F83AFDEB23"));
    }

    #[test]
    fn malformed_signature_keeps_kind_without_key() {
        let raw = commit_with_headers(
            "gpgsig -----BEGIN PGP SIGNATURE-----\n \n AAAA\n -----END PGP SIGNATURE-----\n",
            "signed",
        );
        let info = parse_signature(&raw);
        assert_eq!(info.kind, SignatureKind::Pgp);
        assert_eq!(info.key, None);
        assert!(info.is_signed());
    }

    #[test]
    fn x509_and_unknown_signatures_are_classified() {
        let x509 = commit_with_headers(
            "gpgsig -----BEGIN SIGNED MESSAGE-----\n MIIB\n -----END SIGNED MESSAGE-----\n",
            "signed",
        );
        assert_eq!(parse_signature(&x509).kind, SignatureKind::X509);

        let other = commit_with_headers("gpgsig something-else\n", "signed");
        assert_eq!(parse_signature(&other).kind, SignatureKind::Other);
    }

    #[test]
    fn sha256_signature_header_is_recognised() {
        let header = ssh_signature_header("ssh-ed25519", &[1u8; 32]).replacen(
            "gpgsig ",
            "gpgsig-sha256 ",
            1,
        );
        let raw = commit_with_headers(&header, "signed");
        assert_eq!(parse_signature(&raw).kind, SignatureKind::Ssh);
    }
}
