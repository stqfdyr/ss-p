//! Rule options as sing-box spells them, for the TOML config and JSON
//! rule-set sources. Unknown fields are errors; every list field also accepts
//! a single value.

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{MapAccess, Visitor},
    ser::SerializeMap,
};
use serde_json::Value;

fn listable<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    // A list first: a JSON value item would otherwise take the whole array.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        Many(Vec<T>),
        One(T),
    }
    Ok(match OneOrMany::deserialize(deserializer)? {
        OneOrMany::Many(values) => values,
        OneOrMany::One(value) => vec![value],
    })
}

/// sing-box's `Listable`: one item is written without the list.
fn unlist<S, T>(items: &[T], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    T: Serialize,
{
    match items {
        [one] => one.serialize(serializer),
        many => many.serialize(serializer),
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if signature
const fn is_false(b: &bool) -> bool {
    !*b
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
/// published rule-sets load, but those conditions never match on a server;
/// they are kept as JSON values for `rule-set compile` and `decompile`.
/// Fields serialize in sing-box's order, one-item lists as a single value.
#[allow(clippy::struct_excessive_bools)] // sing-box's field set
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct HeadlessRuleOptions {
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<HeadlessRuleOptions>,

    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub query_type: Vec<Value>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub network: Vec<String>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domain: Vec<String>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domain_suffix: Vec<String>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domain_keyword: Vec<String>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub domain_regex: Vec<String>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub source_ip_cidr: Vec<String>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub ip_cidr: Vec<String>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub source_port: Vec<u16>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub source_port_range: Vec<String>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub port: Vec<u16>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub port_range: Vec<String>,

    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub process_name: Vec<Value>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub process_path: Vec<Value>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub process_path_regex: Vec<Value>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub package_name: Vec<Value>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub package_name_regex: Vec<Value>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub network_type: Vec<Value>,
    #[serde(skip_serializing_if = "is_false")]
    pub network_is_expensive: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub network_is_constrained: bool,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub wifi_ssid: Vec<Value>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub wifi_bssid: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_interface_address: Option<InterfaceAddresses>,
    #[serde(
        deserialize_with = "listable",
        serialize_with = "unlist",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub default_interface_address: Vec<Value>,
    #[serde(skip_serializing_if = "is_false")]
    pub invert: bool,
}

impl HeadlessRuleOptions {
    /// Entries and string bytes of the client-only fields, charged to a
    /// rule-set's budget as the binary paths charge them.
    pub(crate) fn client_only_entries(&self) -> (usize, usize) {
        let values = [
            &self.query_type,
            &self.process_name,
            &self.process_path,
            &self.process_path_regex,
            &self.package_name,
            &self.package_name_regex,
            &self.network_type,
            &self.wifi_ssid,
            &self.wifi_bssid,
            &self.default_interface_address,
        ];
        let interfaces = self
            .network_interface_address
            .as_ref()
            .map_or(&[][..], |m| &m.0[..]);
        let entries = values.iter().map(|v| v.len()).sum::<usize>()
            + interfaces.len()
            + interfaces.iter().map(|(_, p)| p.len()).sum::<usize>();
        // Only the string lists: the binary format stores the other fields
        // as fixed-size codes and addresses, and charges them no bytes. In a
        // JSON file they stay within `MAX_BODY`, which the entry-byte budget
        // is asserted to cover; inline sets are the operator's own config.
        let strings = [
            &self.process_name,
            &self.process_path,
            &self.process_path_regex,
            &self.package_name,
            &self.package_name_regex,
            &self.wifi_ssid,
            &self.wifi_bssid,
        ];
        let bytes = strings
            .iter()
            .flat_map(|v| v.iter())
            .map(string_bytes)
            .sum();
        (entries, bytes)
    }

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
                self.network_interface_address
                    .as_ref()
                    .map_or(0, |m| m.0.len()),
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

/// Bytes of the strings in a JSON value, nested ones included.
fn string_bytes(value: &Value) -> usize {
    match value {
        Value::String(s) => s.len(),
        Value::Array(items) => items.iter().map(string_bytes).sum(),
        Value::Object(map) => map.iter().map(|(k, v)| k.len() + string_bytes(v)).sum(),
        _ => 0,
    }
}

/// `network_interface_address`: interface type to prefixes, in file order
/// (the order sing-box writes them in).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfaceAddresses(pub Vec<(String, Vec<Value>)>);

impl<'de> Deserialize<'de> for InterfaceAddresses {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries;
        #[derive(Deserialize)]
        struct Listed(#[serde(deserialize_with = "listable")] Vec<Value>);
        impl<'de> Visitor<'de> for Entries {
            type Value = InterfaceAddresses;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a map of interface types to prefixes")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some((name, Listed(prefixes))) = map.next_entry::<String, Listed>()? {
                    entries.push((name, prefixes));
                }
                Ok(InterfaceAddresses(entries))
            }
        }
        deserializer.deserialize_map(Entries)
    }
}

impl Serialize for InterfaceAddresses {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct Unlisted<'a>(&'a [Value]);
        impl Serialize for Unlisted<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                unlist(self.0, serializer)
            }
        }
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, prefixes) in &self.0 {
            map.serialize_entry(name, &Unlisted(prefixes))?;
        }
        map.end()
    }
}

/// A source-format (JSON) rule-set file.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlainRuleSet {
    pub version: u8,
    #[serde(default)]
    pub rules: Vec<HeadlessRuleOptions>,
}
