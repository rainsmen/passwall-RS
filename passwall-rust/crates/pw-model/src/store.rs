use crate::{
    AclRule, GlobalConfig, ModelError, Node, ShuntRule, SocksService, StoreSnapshot, Subscription,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn ensure_dir(&self) -> Result<(), ModelError> {
        fs::create_dir_all(&self.root)?;
        fs::create_dir_all(self.root.join("rules"))?;
        Ok(())
    }

    pub fn load_snapshot(&self) -> Result<StoreSnapshot, ModelError> {
        Ok(StoreSnapshot {
            config: self.load_config()?,
            nodes: self.load_nodes()?,
            shunt_rules: self.load_shunt_rules()?,
            acls: self.load_acls()?,
            socks: self.load_socks()?,
            subscriptions: self.load_subscriptions()?,
        })
    }

    pub fn save_snapshot(&self, snap: &StoreSnapshot) -> Result<(), ModelError> {
        self.ensure_dir()?;
        self.save_config(&snap.config)?;
        self.save_nodes(&snap.nodes)?;
        self.save_shunt_rules(&snap.shunt_rules)?;
        self.save_acls(&snap.acls)?;
        self.save_socks(&snap.socks)?;
        self.save_subscriptions(&snap.subscriptions)?;
        Ok(())
    }

    pub fn load_config(&self) -> Result<GlobalConfig, ModelError> {
        let p = self.root.join("config.toml");
        if !p.exists() {
            return Ok(GlobalConfig::with_defaults());
        }
        let text = fs::read_to_string(&p)?;
        let cfg: GlobalConfig = toml::from_str(&text)?;
        Ok(cfg)
    }

    pub fn save_config(&self, cfg: &GlobalConfig) -> Result<(), ModelError> {
        self.ensure_dir()?;
        let text = toml::to_string_pretty(cfg)?;
        write_atomic(&self.root.join("config.toml"), text.as_bytes())
    }

    pub fn load_nodes(&self) -> Result<Vec<Node>, ModelError> {
        read_json_or_default(&self.root.join("nodes.json"))
    }

    pub fn save_nodes(&self, nodes: &[Node]) -> Result<(), ModelError> {
        self.ensure_dir()?;
        write_json_atomic(&self.root.join("nodes.json"), nodes)
    }

    pub fn load_shunt_rules(&self) -> Result<Vec<ShuntRule>, ModelError> {
        read_json_or_default(&self.root.join("shunt_rules.json"))
    }

    pub fn save_shunt_rules(&self, rules: &[ShuntRule]) -> Result<(), ModelError> {
        self.ensure_dir()?;
        write_json_atomic(&self.root.join("shunt_rules.json"), rules)
    }

    pub fn load_acls(&self) -> Result<Vec<AclRule>, ModelError> {
        read_json_or_default(&self.root.join("acls.json"))
    }

    pub fn save_acls(&self, acls: &[AclRule]) -> Result<(), ModelError> {
        self.ensure_dir()?;
        write_json_atomic(&self.root.join("acls.json"), acls)
    }

    pub fn load_socks(&self) -> Result<Vec<SocksService>, ModelError> {
        read_json_or_default(&self.root.join("socks.json"))
    }

    pub fn save_socks(&self, socks: &[SocksService]) -> Result<(), ModelError> {
        self.ensure_dir()?;
        write_json_atomic(&self.root.join("socks.json"), socks)
    }

    pub fn load_subscriptions(&self) -> Result<Vec<Subscription>, ModelError> {
        read_json_or_default(&self.root.join("subscriptions.json"))
    }

    pub fn save_subscriptions(&self, subs: &[Subscription]) -> Result<(), ModelError> {
        self.ensure_dir()?;
        write_json_atomic(&self.root.join("subscriptions.json"), subs)
    }
}

fn read_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T, ModelError> {
    if !path.exists() {
        return Ok(T::default());
    }
    let text = fs::read_to_string(path)?;
    if text.trim().is_empty() {
        return Ok(T::default());
    }
    Ok(serde_json::from_str(&text)?)
}

fn write_json_atomic<T: Serialize + ?Sized>(path: &Path, value: &T) -> Result<(), ModelError> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    write_atomic(path, &bytes)
}

pub fn write_atomic(path: &Path, content: &[u8]) -> Result<(), ModelError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}
