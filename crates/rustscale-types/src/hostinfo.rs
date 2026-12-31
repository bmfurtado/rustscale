//! What Tailscale's client can read as `Hostinfo`.
//!
//! A device's `Hostinfo` is kept as the JSON it sent, and passed on to
//! its peers, so that fields this server does not know reach clients that
//! do. But a client refuses a whole map when one field in it has a type
//! other than the one it expects, and keeps the map it had: one device
//! that reports a number for its operating system would cut everyone who
//! sees it off from every later change.
//!
//! The fields and their types follow Tailscale's `tailcfg` package
//! (BSD-3-Clause, Copyright (c) Tailscale Inc & AUTHORS), 1.86 to 1.106.

use std::net::IpAddr;

use serde_json::Value;

/// The type a client reads a field as.
enum Kind {
    Text,
    Bool,
    /// Go's `int`, which has 32 bits in clients built for 32-bit systems.
    Int,
    U16,
    U64,
    Float,
    /// An address and a prefix length, such as `10.0.0.0/8`.
    Prefix,
    List(&'static Kind),
    /// An object with any keys and these values.
    Map(&'static Kind),
    /// An object with these fields, and any others.
    Struct(&'static [(&'static str, Kind)]),
}

use Kind::{Bool, Float, Int, List, Map, Prefix, Struct, Text, U16, U64};

static HOSTINFO: Kind = Struct(&[
    ("IPNVersion", Text),
    ("FrontendLogID", Text),
    ("BackendLogID", Text),
    ("OS", Text),
    ("OSVersion", Text),
    ("Container", Bool),
    ("Env", Text),
    ("Distro", Text),
    ("DistroVersion", Text),
    ("DistroCodeName", Text),
    ("App", Text),
    ("Desktop", Bool),
    ("Package", Text),
    ("DeviceModel", Text),
    ("PushDeviceToken", Text),
    ("Hostname", Text),
    ("ShieldsUp", Bool),
    ("ShareeNode", Bool),
    ("NoLogsNoSupport", Bool),
    ("RemoteConfig", Bool),
    ("WireIngress", Bool),
    ("IngressEnabled", Bool),
    ("AllowsUpdate", Bool),
    ("Machine", Text),
    ("GoArch", Text),
    ("GoArchVar", Text),
    ("GoVersion", Text),
    ("RoutableIPs", List(&Prefix)),
    ("RequestTags", List(&Text)),
    ("WoLMACs", List(&Text)),
    (
        "Services",
        List(&Struct(&[
            ("Proto", Text),
            ("Port", U16),
            ("Description", Text),
        ])),
    ),
    (
        "NetInfo",
        Struct(&[
            ("MappingVariesByDestIP", Bool),
            ("HairPinning", Bool),
            ("WorkingIPv6", Bool),
            ("OSHasIPv6", Bool),
            ("WorkingUDP", Bool),
            ("WorkingICMPv4", Bool),
            ("HavePortMap", Bool),
            ("UPnP", Bool),
            ("PMP", Bool),
            ("PCP", Bool),
            ("PreferredDERP", Int),
            ("LinkType", Text),
            ("DERPLatency", Map(&Float)),
            ("FirewallMode", Text),
        ]),
    ),
    ("sshHostKeys", List(&Text)),
    ("Cloud", Text),
    ("Userspace", Bool),
    ("UserspaceRouter", Bool),
    ("AppConnector", Bool),
    ("ServicesHash", Text),
    ("PeerRelay", Bool),
    ("ExitNodeID", Text),
    (
        "Location",
        Struct(&[
            ("Country", Text),
            ("CountryCode", Text),
            ("City", Text),
            ("CityCode", Text),
            ("Latitude", Float),
            ("Longitude", Float),
            ("Priority", Int),
        ]),
    ),
    (
        "TPM",
        Struct(&[
            ("Manufacturer", Text),
            ("Vendor", Text),
            ("Model", Int),
            ("FirmwareVersion", U64),
            ("SpecRevision", Int),
            ("FamilyIndicator", Text),
        ]),
    ),
    ("StateEncrypted", Bool),
]);

/// A `Hostinfo` that clients would refuse, and the map it is in with it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{field} is not {expected}")]
pub struct MalformedHostinfo {
    /// The field at fault, such as `Hostinfo.NetInfo.PreferredDERP`.
    field: String,
    expected: &'static str,
}

/// Check that every Tailscale client can read `hostinfo`, a device's
/// `Hostinfo` as it reported it. Fields clients do not know may be
/// anything.
///
/// Two numbers a TPM gives have 32 bits and no sign, and a client built
/// for a 32-bit system cannot read the upper half of them. Such a number
/// is taken out of `hostinfo`, since the device is not at fault.
pub fn check_hostinfo(hostinfo: &mut Value) -> Result<(), MalformedHostinfo> {
    for (key, tpm) in hostinfo.as_object_mut().into_iter().flatten() {
        if let Some(tpm) = tpm.as_object_mut().filter(|_| same("TPM", key)) {
            tpm.retain(|key, number| {
                let upper_half = number
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .is_some_and(|n| i32::try_from(n).is_err());
                !(upper_half && (same("Model", key) || same("SpecRevision", key)))
            });
        }
    }
    HOSTINFO.check(hostinfo, &|| "Hostinfo".to_owned())
}

impl Kind {
    fn check(&self, value: &Value, field: &dyn Fn() -> String) -> Result<(), MalformedHostinfo> {
        let readable = match (self, value) {
            // Go leaves a field as it was for a null, whatever its type.
            (_, Value::Null) => true,
            (List(kind), Value::Array(items)) => {
                for (n, item) in items.iter().enumerate() {
                    kind.check(item, &|| format!("{}[{n}]", field()))?;
                }
                true
            }
            (Map(kind), Value::Object(entries)) => {
                for item in entries.values() {
                    kind.check(item, &|| format!("a value of {}", field()))?;
                }
                true
            }
            (Struct(fields), Value::Object(entries)) => {
                for (key, item) in entries {
                    if let Some((name, kind)) = fields.iter().find(|(name, _)| same(name, key)) {
                        kind.check(item, &|| format!("{}.{name}", field()))?;
                    }
                }
                true
            }
            (Text, Value::String(_)) | (Bool, Value::Bool(_)) | (Float, Value::Number(_)) => true,
            (Int, Value::Number(n)) => n.as_i64().is_some_and(|n| i32::try_from(n).is_ok()),
            (U16, Value::Number(n)) => n.as_u64().is_some_and(|n| u16::try_from(n).is_ok()),
            (U64, Value::Number(n)) => n.is_u64(),
            (Prefix, Value::String(text)) => is_prefix(text),
            _ => false,
        };
        if readable {
            return Ok(());
        }
        Err(MalformedHostinfo {
            field: field(),
            expected: match self {
                Text => "a string",
                Bool => "a boolean",
                Int => "a whole number of 32 bits",
                U16 => "a whole number from 0 to 65535",
                U64 => "a whole number of 64 bits, 0 or more",
                Float => "a number",
                Prefix => "an address with a prefix length",
                List(_) => "a list",
                Map(_) | Struct(_) => "an object",
            },
        })
    }
}

/// Whether Go reads the key `key` as the field `name`. It does so in any
/// case, and has two letters outside ASCII that are an S and a K to it.
fn same(name: &str, key: &str) -> bool {
    let folded = |c: char| match c {
        '\u{17f}' => 'S',
        '\u{212a}' => 'K',
        c => c.to_ascii_uppercase(),
    };
    name.chars().map(folded).eq(key.chars().map(folded))
}

/// Whether `text` is a prefix as Go's `netip.ParsePrefix` reads it, which
/// takes no leading zeros and no address without a length.
fn is_prefix(text: &str) -> bool {
    let Some((address, length)) = text.rsplit_once('/') else {
        return false;
    };
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    let longest = if address.is_ipv4() { 32 } else { 128 };
    length.bytes().all(|b| b.is_ascii_digit())
        && (length == "0" || !length.starts_with('0'))
        && length.parse::<u8>().is_ok_and(|length| length <= longest)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn refusal(mut hostinfo: Value) -> String {
        check_hostinfo(&mut hostinfo).unwrap_err().to_string()
    }

    #[test]
    fn a_hostinfo_as_clients_send_it_is_accepted() {
        for sent in [
            json!({}),
            json!(null),
            json!({
                "IPNVersion": "1.106.8-t0123456789", "OS": "linux", "Hostname": "laptop",
                "Container": false, "Desktop": null, "ShieldsUp": true,
                "RoutableIPs": ["10.0.0.0/8", "0.0.0.0/0", "::/0", "fd7a:115c:a1e0::1/128"],
                "RequestTags": ["tag:web"],
                "Services": [
                    {"Proto": "peerapi4", "Port": 65535},
                    {"Proto": "tcp", "Port": 22, "Description": "sshd"},
                ],
                "NetInfo": {
                    "WorkingUDP": true, "UPnP": null, "PreferredDERP": 7,
                    "DERPLatency": {"7-v4": 0.0123, "7-v6": 1},
                },
                "sshHostKeys": ["ssh-ed25519 AAAA"],
                "Location": {"Country": "Portugal", "Latitude": 38.7, "Longitude": -9, "Priority": 100},
                "TPM": {"Manufacturer": "MSFT", "Model": 1, "FirmwareVersion": u64::MAX},
            }),
            // What a newer client may add, here and further in.
            json!({"Orbit": {"Height": [1, "x"]}, "NetInfo": {"Moons": "two"}}),
        ] {
            let mut hostinfo = sent.clone();
            assert_eq!(check_hostinfo(&mut hostinfo), Ok(()), "{sent}");
            assert_eq!(hostinfo, sent);
        }
    }

    #[test]
    fn a_hostinfo_clients_cannot_read_is_refused_by_field() {
        assert_eq!(refusal(json!({"OS": 5})), "Hostinfo.OS is not a string");
        assert_eq!(refusal(json!("linux")), "Hostinfo is not an object");
        assert_eq!(
            refusal(json!({"NetInfo": {"PreferredDERP": 7.5}})),
            "Hostinfo.NetInfo.PreferredDERP is not a whole number of 32 bits"
        );
        assert_eq!(
            refusal(json!({"Services": [{"Port": 1}, {"Port": 65536}]})),
            "Hostinfo.Services[1].Port is not a whole number from 0 to 65535"
        );
        assert_eq!(
            refusal(json!({"RoutableIPs": ["10.0.0.0/8", "10.0.0.1"]})),
            "Hostinfo.RoutableIPs[1] is not an address with a prefix length"
        );
        for mut malformed in [
            json!([]),
            json!({"Hostname": null, "Machine": ["x86_64"]}),
            json!({"ShieldsUp": "true"}),
            json!({"Container": 1}),
            json!({"RequestTags": "tag:web"}),
            json!({"RequestTags": ["tag:web", 1]}),
            json!({"RoutableIPs": ["10.0.0.0/08"]}),
            json!({"RoutableIPs": ["10.0.0.0/+8"]}),
            json!({"RoutableIPs": ["10.0.0.0/33"]}),
            json!({"RoutableIPs": ["fe80::1%eth0/64"]}),
            json!({"RoutableIPs": [""]}),
            json!({"Services": {"Proto": "tcp"}}),
            json!({"NetInfo": []}),
            json!({"NetInfo": {"PreferredDERP": 1_u64 << 40}}),
            json!({"NetInfo": {"DERPLatency": {"7-v4": "fast"}}}),
            json!({"Location": {"Priority": "high"}}),
            json!({"TPM": {"FirmwareVersion": -1}}),
        ] {
            assert!(check_hostinfo(&mut malformed).is_err(), "{malformed}");
        }
    }

    /// Go finds a field whatever the case of its name.
    #[test]
    fn a_field_is_known_in_any_case() {
        for key in ["os", "Os", "O\u{17f}"] {
            assert_eq!(refusal(json!({key: 5})), "Hostinfo.OS is not a string");
        }
        assert!(check_hostinfo(&mut json!({"\u{212a}": 5, "O_S": 5})).is_ok());
    }

    #[test]
    fn a_tpm_number_that_32_bit_clients_cannot_read_is_left_out() {
        let mut hostinfo = json!({
            "OS": "linux",
            "TPM": {"Vendor": "x", "Model": u32::MAX, "SpecRevision": 1_u32 << 31, "FirmwareVersion": u32::MAX},
        });
        assert_eq!(check_hostinfo(&mut hostinfo), Ok(()));
        assert_eq!(
            hostinfo,
            json!({"OS": "linux", "TPM": {"Vendor": "x", "FirmwareVersion": u32::MAX}})
        );
        // No TPM gives more than 32 bits.
        assert_eq!(
            refusal(json!({"TPM": {"Model": 1_u64 << 32}})),
            "Hostinfo.TPM.Model is not a whole number of 32 bits"
        );
    }
}
