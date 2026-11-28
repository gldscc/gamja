//! Typed parsing skips unknown fields and caps descriptor allocation before insertion.
use super::*;
use serde::de::{Error as DeError, SeqAccess, Visitor};
use std::{collections::BTreeMap, fmt};
const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const DOCKER_INDEX: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
#[derive(Deserialize)]
pub(crate) struct Descriptor {
    #[serde(rename = "mediaType")]
    pub media: String,
    pub digest: String,
    pub size: u64,
    #[serde(default, deserialize_with = "annotations")]
    pub annotations: BTreeMap<String, String>,
}
#[derive(Deserialize)]
pub(crate) struct Document {
    #[serde(rename = "schemaVersion")]
    schema: u32,
    #[serde(default, rename = "mediaType")]
    pub media: String,
    #[serde(default, rename = "artifactType")]
    artifact: Option<String>,
    #[serde(default)]
    pub config: Option<Descriptor>,
    #[serde(default, deserialize_with = "descriptors")]
    layers: Vec<Descriptor>,
    #[serde(default, deserialize_with = "descriptors")]
    manifests: Vec<Descriptor>,
    #[serde(default)]
    pub subject: Option<Descriptor>,
    #[serde(default, deserialize_with = "annotations")]
    pub annotations: BTreeMap<String, String>,
}
fn descriptors<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<Descriptor>, D::Error> {
    struct Bound;
    impl<'de> Visitor<'de> for Bound {
        type Value = Vec<Descriptor>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("at most4096 descriptors")
        }
        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(value) = sequence.next_element::<Descriptor>()? {
                if out.len() >= 4096 {
                    return Err(A::Error::custom("descriptor limit"));
                }
                out.push(value);
            }
            Ok(out)
        }
    }
    deserializer.deserialize_seq(Bound)
}
fn annotations<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, String>, D::Error> {
    struct Bound;
    impl<'de> Visitor<'de> for Bound {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("bounded annotations")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            let mut bytes = 0;
            while let Some((key, value)) = map.next_entry::<String, String>()? {
                bytes += key.len() + value.len();
                if out.len() >= 64
                    || key.len() > 256
                    || bytes > 16384
                    || out.insert(key, value).is_some()
                {
                    return Err(A::Error::custom("annotation limit"));
                }
            }
            Ok(out)
        }
    }
    deserializer.deserialize_map(Bound)
}
pub(crate) fn parse(bytes: &[u8], media: Option<&str>) -> Result<Document> {
    let mut document: Document =
        serde_json::from_slice(bytes).map_err(|_| Error::invalid_manifest())?;
    if document.schema != 2 {
        return Err(Error::invalid_manifest());
    }
    let media = media
        .filter(|value| !value.is_empty())
        .unwrap_or(if document.media.is_empty() {
            DOCKER_MANIFEST
        } else {
            &document.media
        });
    if !matches!(
        media,
        OCI_MANIFEST | OCI_INDEX | DOCKER_MANIFEST | DOCKER_INDEX
    ) || (!document.media.is_empty() && document.media != media)
    {
        return Err(Error::invalid_manifest());
    }
    document.media = media.into();
    if document.is_index() {
        if document.config.is_some() || !document.layers.is_empty() {
            return Err(Error::invalid_manifest());
        }
    } else if document.config.is_none() || !document.manifests.is_empty() {
        return Err(Error::invalid_manifest());
    }
    if document.layers.len() + document.manifests.len() > 4096
        || document
            .artifact
            .as_ref()
            .is_some_and(|value| value.len() > 256 || !value.contains('/'))
    {
        return Err(Error::invalid_manifest());
    }
    for descriptor in document
        .dependencies()
        .into_iter()
        .chain(document.subject.as_ref())
    {
        wire::digest(&descriptor.digest)?;
        if descriptor.media.is_empty()
            || descriptor.media.len() > 256
            || !descriptor.media.contains('/')
        {
            return Err(Error::invalid_manifest());
        }
    }
    Ok(document)
}
impl Document {
    pub fn is_index(&self) -> bool {
        matches!(self.media.as_str(), OCI_INDEX | DOCKER_INDEX)
    }
    pub fn layers(&self) -> &[Descriptor] {
        &self.layers
    }
    pub fn dependencies(&self) -> Vec<&Descriptor> {
        if self.is_index() {
            self.manifests.iter().collect()
        } else {
            self.config.iter().chain(self.layers.iter()).collect()
        }
    }
    pub fn artifact_type(&self) -> Option<String> {
        self.artifact
            .clone()
            .filter(|value| !value.is_empty())
            .or_else(|| {
                if self.is_index() {
                    None
                } else {
                    self.config
                        .as_ref()
                        .map(|descriptor| descriptor.media.clone())
                }
            })
    }
}
