use super::*;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GroupKind {
    #[default]
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}
impl GroupKind {
    pub fn controller_type(self) -> &'static str {
        match self {
            Self::Select => "Selector",
            Self::UrlTest => "URLTest",
            Self::Fallback => "Fallback",
            Self::LoadBalance => "LoadBalance",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ProfileConfig {
    pub store_fake_ip: bool,
    pub store_selected: bool,
}
impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            store_selected: true,
            store_fake_ip: false,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct HealthCheckConfig {
    pub enable: bool,
    pub url: String,
    pub interval: u64,
    pub timeout: u64,
    pub lazy: bool,
    #[serde(deserialize_with = "super::scalar::string_or_integer")]
    pub expected_status: String,
}
impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enable: false,
            url: String::new(),
            interval: 0,
            timeout: 5000,
            lazy: true,
            expected_status: String::new(),
        }
    }
}
impl HealthCheckConfig {
    pub(crate) fn validate(&self) -> Result<()> {
        if !self.url.is_empty() {
            crate::resource::probe::Target::parse(&self.url).map_err(|_| {
                VoleError::InvalidConfig("health check requires an HTTP(S) URL".into())
            })?;
        }
        status_ranges(&self.expected_status)?;
        Ok(())
    }
}
pub(crate) fn status_ranges(value: &str) -> Result<Vec<(u16, u16)>> {
    let value = value.trim();
    if value.is_empty() || value == "*" {
        return Ok(Vec::new());
    }
    value
        .split(['/', ','])
        .map(|part| {
            let part = part.trim();
            let (first, last) = part.split_once('-').unwrap_or((part, part));
            let start = first
                .trim()
                .parse::<u16>()
                .map_err(|_| VoleError::InvalidConfig("invalid expected-status".into()))?;
            let end = last
                .trim()
                .parse::<u16>()
                .map_err(|_| VoleError::InvalidConfig("invalid expected-status".into()))?;
            if start > end {
                return invalid("invalid expected-status range");
            }
            Ok((start, end))
        })
        .collect()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BalanceStrategy {
    #[default]
    #[serde(alias = "")]
    ConsistentHashing,
    RoundRobin,
    StickySessions,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum BalanceHashKey {
    #[default]
    #[serde(rename = "")]
    Default,
    #[serde(rename = "in-user")]
    InUser,
}
