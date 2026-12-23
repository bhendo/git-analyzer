use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::fs;

#[derive(Debug, Default)]
pub struct AliasMap {
    map: HashMap<String, String>,
}

impl AliasMap {
    pub fn from_path(path: Option<&str>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };

        let contents = fs::read_to_string(path)
            .with_context(|| format!("failed to read aliases file: {path}"))?;
        let mut map = HashMap::new();

        for (index, line) in contents.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (alias, canonical) = trimmed.split_once('=').with_context(|| {
                format!("invalid alias line {}: expected alias=canonical", index + 1)
            })?;
            let alias = alias.trim();
            let canonical = canonical.trim();
            if alias.is_empty() || canonical.is_empty() {
                bail!(
                    "invalid alias line {}: alias and canonical email must be non-empty",
                    index + 1
                );
            }
            map.insert(alias.to_string(), canonical.to_string());
        }

        Ok(Self { map })
    }

    pub fn canonical_email<'a>(&'a self, email: &'a str) -> &'a str {
        self.map
            .get(email)
            .map(|value| value.as_str())
            .unwrap_or(email)
    }

    /// Returns all email aliases that map to the given canonical email.
    pub fn aliases_for(&self, canonical: &str) -> Vec<String> {
        self.map
            .iter()
            .filter(|(_, v)| v.as_str() == canonical)
            .map(|(k, _)| k.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn loads_aliases_and_normalizes() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("aliases-test-{}-{nonce}.txt", std::process::id()));
        let mut file = fs::File::create(&path).unwrap();
        writeln!(
            file,
            "a@old.com=a@new.com\n# comment\n\nb@old.com=b@new.com"
        )
        .unwrap();

        let aliases = AliasMap::from_path(Some(path.to_str().unwrap())).unwrap();
        assert_eq!(aliases.canonical_email("a@old.com"), "a@new.com");
        assert_eq!(aliases.canonical_email("b@old.com"), "b@new.com");
        assert_eq!(aliases.canonical_email("c@old.com"), "c@old.com");

        let _ = fs::remove_file(&path);
    }
}
