//! Rule options as sing-box spells them, for the TOML config and JSON
//! rule-set sources. Unknown fields are errors; every list field also accepts
//! a single value.

use serde::{Deserialize, Deserializer, de::IgnoredAny};

fn listable<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        One(T),
        Many(Vec<T>),
    }
    Ok(match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(value) => vec![value],
        OneOrMany::Many(values) => values,
    })
}

/// A route rule: conditions plus the action taken when they match.
#[allow(clippy::struct_excessive_bools)] // sing-box's field set
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RuleOptions {
    /// `default` (or absent) or `logical`.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// Logical rules: `and` or `or`.
    pub mode: Option<String>,
    /// Logical rules: sub-rules, which carry no action.
    pub rules: Vec<RuleOptions>,
    pub invert: bool,

    pub ip_version: Option<u8>,
    #[serde(deserialize_with = "listable")]
    pub network: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub protocol: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub domain: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub domain_suffix: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub domain_keyword: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub domain_regex: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub source_ip_cidr: Vec<String>,
    pub source_ip_is_private: bool,
    #[serde(deserialize_with = "listable")]
    pub ip_cidr: Vec<String>,
    pub ip_is_private: bool,
    #[serde(deserialize_with = "listable")]
    pub source_port: Vec<u16>,
    #[serde(deserialize_with = "listable")]
    pub source_port_range: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub port: Vec<u16>,
    #[serde(deserialize_with = "listable")]
    pub port_range: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub rule_set: Vec<String>,
    pub rule_set_ip_cidr_match_source: bool,

    /// `route` (default), `route-options`, `reject`, `resolve` or `sniff`.
    pub action: Option<String>,
    pub outbound: Option<String>,
    pub override_address: Option<String>,
    pub override_port: Option<u16>,
    pub fallback_delay: Option<String>,
    pub udp_timeout: Option<String>,
    pub method: Option<String>,
    pub no_drop: bool,
    pub strategy: Option<String>,
    pub timeout: Option<String>,
    pub disable_cache: bool,
    #[serde(deserialize_with = "listable")]
    pub sniffer: Vec<String>,
}

/// A rule inside a rule-set: conditions only. Fields that describe the client
/// device (process, Wi-Fi, network type, DNS query type) are accepted so that
/// published rule-sets load, but those conditions never match on a server.
#[allow(clippy::struct_excessive_bools)] // sing-box's field set
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HeadlessRuleOptions {
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub mode: Option<String>,
    pub rules: Vec<HeadlessRuleOptions>,
    pub invert: bool,

    #[serde(deserialize_with = "listable")]
    pub network: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub domain: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub domain_suffix: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub domain_keyword: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub domain_regex: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub source_ip_cidr: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub ip_cidr: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub source_port: Vec<u16>,
    #[serde(deserialize_with = "listable")]
    pub source_port_range: Vec<String>,
    #[serde(deserialize_with = "listable")]
    pub port: Vec<u16>,
    #[serde(deserialize_with = "listable")]
    pub port_range: Vec<String>,

    #[serde(deserialize_with = "listable")]
    pub query_type: Vec<IgnoredAny>,
    #[serde(deserialize_with = "listable")]
    pub process_name: Vec<IgnoredAny>,
    #[serde(deserialize_with = "listable")]
    pub process_path: Vec<IgnoredAny>,
    #[serde(deserialize_with = "listable")]
    pub process_path_regex: Vec<IgnoredAny>,
    #[serde(deserialize_with = "listable")]
    pub package_name: Vec<IgnoredAny>,
    #[serde(deserialize_with = "listable")]
    pub package_name_regex: Vec<IgnoredAny>,
    #[serde(deserialize_with = "listable")]
    pub network_type: Vec<IgnoredAny>,
    pub network_is_expensive: bool,
    pub network_is_constrained: bool,
    #[serde(deserialize_with = "listable")]
    pub wifi_ssid: Vec<IgnoredAny>,
    #[serde(deserialize_with = "listable")]
    pub wifi_bssid: Vec<IgnoredAny>,
    pub network_interface_address: Option<IgnoredAny>,
    #[serde(deserialize_with = "listable")]
    pub default_interface_address: Vec<IgnoredAny>,
}

impl HeadlessRuleOptions {
    /// Names of the client-only fields this rule uses.
    pub(crate) fn client_only_fields(&self) -> Vec<&'static str> {
        let lists: [(&'static str, usize); 11] = [
            ("query_type", self.query_type.len()),
            ("process_name", self.process_name.len()),
            ("process_path", self.process_path.len()),
            ("process_path_regex", self.process_path_regex.len()),
            ("package_name", self.package_name.len()),
            ("package_name_regex", self.package_name_regex.len()),
            ("network_type", self.network_type.len()),
            ("wifi_ssid", self.wifi_ssid.len()),
            ("wifi_bssid", self.wifi_bssid.len()),
            (
                "default_interface_address",
                self.default_interface_address.len(),
            ),
            (
                "network_interface_address",
                usize::from(self.network_interface_address.is_some()),
            ),
        ];
        let mut found: Vec<&'static str> = lists
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(name, _)| *name)
            .collect();
        if self.network_is_expensive {
            found.push("network_is_expensive");
        }
        if self.network_is_constrained {
            found.push("network_is_constrained");
        }
        found
    }
}

/// A source-format (JSON) rule-set file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlainRuleSet {
    pub version: u8,
    #[serde(default)]
    pub rules: Vec<HeadlessRuleOptions>,
}
