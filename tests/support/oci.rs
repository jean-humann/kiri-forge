//! Base images from a local OCI image layout (`index.json`,
//! `blobs/sha256/`), read-only. Every blob is checked against its name
//! before any of it is used.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use kiri_forge::ports::{Digest, Error, ImageSource, LayerBlob, Platform, ResolvedImage};
use serde_json::{Value, json};

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const LAYER_TAR: &str = "application/vnd.oci.image.layer.v1.tar";
const LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const REF_NAME: &str = "org.opencontainers.image.ref.name";

#[derive(Debug)]
pub struct OciLayout {
    root: PathBuf,
}

impl OciLayout {
    pub fn open(root: &Path) -> OciLayout {
        OciLayout { root: root.to_owned() }
    }

    fn blob(&self, d: &Digest) -> Result<Vec<u8>, Error> {
        let bytes = match fs::read(self.root.join("blobs/sha256").join(d.hex())) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::NotFound(format!("blob {d}"))),
            Err(e) => return Err(e.into()),
        };
        let got = Digest::of(&bytes);
        if &got != d {
            return Err(Error::Mismatch(format!("blob {d} holds {got}")));
        }
        Ok(bytes)
    }

    fn json_blob(&self, d: &Digest) -> Result<Value, Error> {
        json(&self.blob(d)?)
    }
}

fn json(bytes: &[u8]) -> Result<Value, Error> {
    serde_json::from_slice(bytes).map_err(|e| Error::Refused(format!("bad JSON: {e}")))
}

fn digest_of(desc: &Value) -> Result<Digest, Error> {
    Digest::parse(desc["digest"].as_str().unwrap_or_default())
}

fn matches(desc: &Value, p: &Platform) -> bool {
    let q = &desc["platform"];
    q["os"] == p.os.as_str()
        && q["architecture"] == p.architecture.as_str()
        && (p.variant.is_empty() || q["variant"].as_str().unwrap_or_default() == p.variant)
}

impl ImageSource for OciLayout {
    fn resolve(&self, reference: &str, platform: &Platform) -> Result<ResolvedImage, Error> {
        let index = match fs::read(self.root.join("index.json")) {
            Ok(b) => json(&b)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::NotFound("index.json".into())),
            Err(e) => return Err(e.into()),
        };
        let top = index["manifests"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|d| {
                let a = &d["annotations"];
                a[REF_NAME] == reference || a["io.containerd.image.name"] == reference
            })
            .ok_or_else(|| Error::NotFound(format!("image {reference}")))?;
        let root_digest = digest_of(top)?;
        let manifest_digest = match top["mediaType"].as_str() {
            Some(INDEX | DOCKER_LIST) => {
                let list = self.json_blob(&root_digest)?;
                let m = list["manifests"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|d| matches(d, platform))
                    .ok_or_else(|| Error::NotFound(format!("{reference} for {}/{}", platform.os, platform.architecture)))?;
                digest_of(m)?
            }
            _ => root_digest.clone(),
        };
        let manifest = self.json_blob(&manifest_digest)?;
        let config_digest = digest_of(&manifest["config"])?;
        let config = self.json_blob(&config_digest)?;
        let diff_ids: Vec<&Value> = config["rootfs"]["diff_ids"].as_array().into_iter().flatten().collect();
        let blobs: Vec<&Value> = manifest["layers"].as_array().into_iter().flatten().collect();
        if diff_ids.len() != blobs.len() {
            return Err(Error::Mismatch(format!("{reference}: {} layers, {} diff_ids", blobs.len(), diff_ids.len())));
        }
        let mut layers = Vec::new();
        for (b, d) in blobs.into_iter().zip(diff_ids) {
            layers.push(LayerBlob {
                digest: digest_of(b)?,
                media_type: b["mediaType"].as_str().unwrap_or_default().to_owned(),
                size: b["size"].as_u64().unwrap_or_default(),
                diff_id: Digest::parse(d.as_str().unwrap_or_default())?,
            });
        }
        Ok(ResolvedImage { reference: reference.to_owned(), root_digest, manifest_digest, config_digest, layers })
    }

    fn fetch_config(&self, image: &ResolvedImage) -> Result<Vec<u8>, Error> {
        self.blob(&image.config_digest)
    }

    fn fetch_layer(&self, _image: &ResolvedImage, layer: &LayerBlob, out: &mut dyn Write) -> Result<(), Error> {
        let blob = self.blob(&layer.digest)?;
        let t = layer.media_type.as_str();
        if t.ends_with("+gzip") || t.ends_with(".tar.gzip") {
            io::copy(&mut GzDecoder::new(blob.as_slice()), out)?;
        } else if t.ends_with(".tar") || t == "application/vnd.docker.image.rootfs.diff.tar" {
            out.write_all(&blob)?;
        } else {
            return Err(Error::Unsupported(format!("layer media type {t}")));
        }
        Ok(())
    }
}

/// One image to put in a layout the test builds.
#[derive(Debug, Clone)]
pub struct TestImage {
    pub name: String,
    pub platform: Platform,
    /// Uncompressed tars, bottom first.
    pub layers: Vec<Vec<u8>>,
    pub gzip: bool,
    pub env: Vec<String>,
    /// The config's OnBuild triggers.
    pub on_build: Vec<String>,
}

/// Writes `images` as an OCI layout at `root`. With `as_index`, they sit
/// behind one image index named `index_name`, as a multi-platform image
/// does. Returns each image's config digest.
pub fn write_layout(root: &Path, images: &[TestImage], as_index: Option<&str>) -> Vec<Digest> {
    let blobs = root.join("blobs/sha256");
    fs::create_dir_all(&blobs).unwrap();
    let put = |bytes: &[u8]| {
        let d = Digest::of(bytes);
        fs::write(blobs.join(d.hex()), bytes).unwrap();
        json!({"digest": d.as_str(), "size": bytes.len()})
    };
    let mut configs = Vec::new();
    let mut descs = Vec::new();
    for img in images {
        let mut layers = Vec::new();
        for tar in &img.layers {
            let (bytes, t) = if img.gzip {
                let mut z = GzEncoder::new(Vec::new(), flate2::Compression::default());
                z.write_all(tar).unwrap();
                (z.finish().unwrap(), LAYER_GZIP)
            } else {
                (tar.clone(), LAYER_TAR)
            };
            let mut desc = put(&bytes);
            desc["mediaType"] = t.into();
            layers.push(desc);
        }
        let mut platform = json!({"os": img.platform.os, "architecture": img.platform.architecture});
        if !img.platform.variant.is_empty() {
            platform["variant"] = img.platform.variant.as_str().into();
        }
        let mut config = platform.clone();
        config["config"] = json!({"Env": img.env});
        if !img.on_build.is_empty() {
            config["config"]["OnBuild"] = json!(img.on_build);
        }
        config["rootfs"] = json!({"type": "layers", "diff_ids": img.layers.iter().map(|t| Digest::of(t).to_string()).collect::<Vec<_>>()});
        let config_bytes = serde_json::to_vec(&config).unwrap();
        let mut config_desc = put(&config_bytes);
        config_desc["mediaType"] = CONFIG.into();
        configs.push(Digest::of(&config_bytes));
        let manifest = json!({"schemaVersion": 2, "mediaType": MANIFEST, "config": config_desc, "layers": layers});
        let mut desc = put(&serde_json::to_vec(&manifest).unwrap());
        desc["mediaType"] = MANIFEST.into();
        desc["platform"] = platform;
        desc["annotations"] = json!({REF_NAME: img.name});
        descs.push(desc);
    }
    let top = match as_index {
        None => descs,
        Some(name) => {
            for d in &mut descs {
                d.as_object_mut().unwrap().remove("annotations");
            }
            let list = json!({"schemaVersion": 2, "mediaType": INDEX, "manifests": descs});
            let mut desc = put(&serde_json::to_vec(&list).unwrap());
            desc["mediaType"] = INDEX.into();
            desc["annotations"] = json!({REF_NAME: name});
            vec![desc]
        }
    };
    let index = json!({"schemaVersion": 2, "mediaType": INDEX, "manifests": top});
    fs::write(root.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();
    fs::write(root.join("oci-layout"), br#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
    configs
}
