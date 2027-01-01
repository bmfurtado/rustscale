//! The tailnet's DNS settings through the API:
//! `/api/v2/tailnet/{tailnet}/dns/...`.
//!
//! What the configuration file gives cannot be given another value here;
//! see `docs/decisions/0026-dns-settings.md`.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::{Path, State};
use rustscale_core::{DnsChoices, DnsSettings, Resolver};
use serde::{Deserialize, Serialize};

use super::auth::{Action, Caller};
use super::{ApiError, ApiJson, ApiResult, allow, check_tailnet};
use crate::AppState;
use crate::config::parse_resolver;

async fn read(state: &AppState, caller: &Caller, tailnet: &str) -> ApiResult<DnsSettings> {
    check_tailnet(state, tailnet)?;
    allow(caller, Action::ReadDns)?;
    Ok(state.tailnet.dns_settings().await?)
}

/// Refuse a caller that may not change DNS settings, before anything is
/// said about what they asked for.
fn may_change(state: &AppState, caller: &Caller, tailnet: &str) -> ApiResult<()> {
    check_tailnet(state, tailnet)?;
    allow(caller, Action::WriteDns)
}

async fn change(
    state: &AppState,
    caller: &Caller,
    change: impl FnOnce(&DnsSettings) -> DnsChoices + Send,
) -> ApiResult<DnsSettings> {
    let (now, changed) = state.tailnet.change_dns(change).await?;
    if changed {
        tracing::info!(by = ?caller.actor(), "DNS settings changed through the API");
    }
    Ok(now)
}

fn resolver(address: &str, use_with_exit_node: bool) -> ApiResult<Resolver> {
    let addr = parse_resolver("the list of nameservers", address)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Resolver {
        addr,
        use_with_exit_node,
    })
}

/// A nameserver in a request to the endpoints that list addresses alone
/// on Tailscale. Ours also take one with its mark, so that it can be
/// changed without sending all the other settings along.
#[derive(Debug, Deserialize)]
#[serde(
    untagged,
    expecting = "a nameserver is an address, or an object with its `address` and `useWithExitNode`"
)]
pub(super) enum Nameserver {
    Text(String),
    Address(Address),
}

/// A nameserver, and whether it is to be used with an exit node if the
/// request says so.
type Asked = (Resolver, Option<bool>);

fn asked(list: &[Nameserver]) -> ApiResult<Vec<Asked>> {
    list.iter()
        .map(|nameserver| {
            let (address, mark) = match nameserver {
                Nameserver::Text(address) => (address, None),
                Nameserver::Address(asked) => (&asked.address, Some(asked.use_with_exit_node)),
            };
            Ok((resolver(address, false)?, mark))
        })
        .collect()
}

/// The nameservers of `list`, which replaces `before`. One that stays and
/// comes without a mark keeps what was said of it.
fn replacing(before: &[Resolver], list: Vec<Asked>) -> Vec<Resolver> {
    let marked = |resolver: &Resolver| {
        before
            .iter()
            .any(|old| old.addr == resolver.addr && old.use_with_exit_node)
    };
    list.into_iter()
        .map(|(resolver, mark)| Resolver {
            use_with_exit_node: mark.unwrap_or_else(|| marked(&resolver)),
            ..resolver
        })
        .collect()
}

fn texts(list: &[Resolver]) -> Vec<String> {
    list.iter().map(|r| r.addr.to_string()).collect()
}

#[derive(Debug, Serialize)]
pub(super) struct Nameservers {
    dns: Vec<String>,
    /// Told when nameservers are set, not when they are read, as on
    /// Tailscale.
    #[serde(rename = "magicDNS", skip_serializing_if = "Option::is_none")]
    magic_dns: Option<bool>,
}

/// `GET /api/v2/tailnet/{tailnet}/dns/nameservers`
pub(super) async fn nameservers(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
) -> ApiResult<Json<Nameservers>> {
    let settings = read(&state, &caller, &tailnet).await?;
    Ok(Json(Nameservers {
        dns: texts(&settings.nameservers),
        magic_dns: None,
    }))
}

/// The lists here may be `null`, which is how Go sends an empty one. A
/// body without the list is refused, so that a misspelt one does not
/// empty it.
#[derive(Debug, Deserialize)]
pub(super) struct SetNameservers {
    #[serde(deserialize_with = "Option::deserialize")]
    dns: Option<Vec<Nameserver>>,
}

/// `POST /api/v2/tailnet/{tailnet}/dns/nameservers`: replace the
/// nameservers for every name no other rule covers.
pub(super) async fn set_nameservers(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    ApiJson(request): ApiJson<SetNameservers>,
) -> ApiResult<Json<Nameservers>> {
    may_change(&state, &caller, &tailnet)?;
    let nameservers = asked(&request.dns.unwrap_or_default())?;
    let now = change(&state, &caller, |before| DnsChoices {
        nameservers: Some(replacing(&before.nameservers, nameservers)),
        ..DnsChoices::default()
    })
    .await?;
    Ok(Json(Nameservers {
        dns: texts(&now.nameservers),
        magic_dns: Some(now.magic_dns),
    }))
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Preferences {
    #[serde(rename = "magicDNS")]
    magic_dns: bool,
}

/// `GET /api/v2/tailnet/{tailnet}/dns/preferences`
pub(super) async fn preferences(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
) -> ApiResult<Json<Preferences>> {
    let DnsSettings { magic_dns, .. } = read(&state, &caller, &tailnet).await?;
    Ok(Json(Preferences { magic_dns }))
}

/// `POST /api/v2/tailnet/{tailnet}/dns/preferences`: turn MagicDNS on or
/// off.
pub(super) async fn set_preferences(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    ApiJson(request): ApiJson<Preferences>,
) -> ApiResult<Json<Preferences>> {
    may_change(&state, &caller, &tailnet)?;
    let DnsSettings { magic_dns, .. } = change(&state, &caller, |_| DnsChoices {
        magic_dns: Some(request.magic_dns),
        ..DnsChoices::default()
    })
    .await?;
    Ok(Json(Preferences { magic_dns }))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SearchPaths {
    search_paths: Vec<String>,
}

/// `GET /api/v2/tailnet/{tailnet}/dns/searchpaths`
pub(super) async fn search_paths(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
) -> ApiResult<Json<SearchPaths>> {
    let settings = read(&state, &caller, &tailnet).await?;
    Ok(Json(SearchPaths {
        search_paths: settings.search_domains,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SetSearchPaths {
    #[serde(deserialize_with = "Option::deserialize")]
    search_paths: Option<Vec<String>>,
}

/// `POST /api/v2/tailnet/{tailnet}/dns/searchpaths`: replace the search
/// domains.
pub(super) async fn set_search_paths(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    ApiJson(request): ApiJson<SetSearchPaths>,
) -> ApiResult<Json<SearchPaths>> {
    may_change(&state, &caller, &tailnet)?;
    let now = change(&state, &caller, |_| DnsChoices {
        search_domains: Some(request.search_paths.unwrap_or_default()),
        ..DnsChoices::default()
    })
    .await?;
    Ok(Json(SearchPaths {
        search_paths: now.search_domains,
    }))
}

/// Nameservers by domain. In a request, `null` or an empty list is a
/// domain that is to have none.
type SplitDns<T> = BTreeMap<String, Option<Vec<T>>>;

fn split_texts(settings: &DnsSettings) -> BTreeMap<String, Vec<String>> {
    let split = settings.split.iter();
    split
        .map(|(domain, list)| (domain.clone(), texts(list)))
        .collect()
}

fn split_asked(request: &SplitDns<Nameserver>) -> ApiResult<BTreeMap<String, Vec<Asked>>> {
    let split = request.iter();
    split
        .map(|(domain, list)| Ok((domain.clone(), asked(list.as_deref().unwrap_or(&[]))?)))
        .collect()
}

/// [`replacing`] for each domain of `split`.
fn split_replacing(
    before: &BTreeMap<String, Vec<Resolver>>,
    split: BTreeMap<String, Vec<Asked>>,
) -> BTreeMap<String, Vec<Resolver>> {
    split
        .into_iter()
        .map(|(domain, list)| {
            let before = before.get(&domain).map_or(&[][..], Vec::as_slice);
            let list = replacing(before, list);
            (domain, list)
        })
        .collect()
}

/// `GET /api/v2/tailnet/{tailnet}/dns/split-dns`
pub(super) async fn split_dns(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
) -> ApiResult<Json<BTreeMap<String, Vec<String>>>> {
    let settings = read(&state, &caller, &tailnet).await?;
    Ok(Json(split_texts(&settings)))
}

/// `PATCH /api/v2/tailnet/{tailnet}/dns/split-dns`: replace the
/// nameservers of the domains named, and answer with all domains.
pub(super) async fn update_split_dns(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    ApiJson(request): ApiJson<SplitDns<Nameserver>>,
) -> ApiResult<Json<BTreeMap<String, Vec<String>>>> {
    may_change(&state, &caller, &tailnet)?;
    let changes = split_asked(&request)?;
    let now = change(&state, &caller, |before| {
        let mut split = before.split.clone();
        split.extend(split_replacing(&before.split, changes));
        split.retain(|_, list| !list.is_empty());
        DnsChoices {
            split: Some(split),
            ..DnsChoices::default()
        }
    })
    .await?;
    Ok(Json(split_texts(&now)))
}

/// `PUT /api/v2/tailnet/{tailnet}/dns/split-dns`: replace all of it.
pub(super) async fn set_split_dns(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    ApiJson(request): ApiJson<SplitDns<Nameserver>>,
) -> ApiResult<Json<BTreeMap<String, Vec<String>>>> {
    may_change(&state, &caller, &tailnet)?;
    let mut split = split_asked(&request)?;
    split.retain(|_, list| !list.is_empty());
    let now = change(&state, &caller, |before| DnsChoices {
        split: Some(split_replacing(&before.split, split)),
        ..DnsChoices::default()
    })
    .await?;
    Ok(Json(split_texts(&now)))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Address {
    address: String,
    /// Whether a device that uses an exit node asks this nameserver all
    /// the same.
    #[serde(default)]
    use_with_exit_node: bool,
}

/// All DNS settings at once. An empty list is left out of the answer, as
/// by Tailscale's service. Its Go library leaves out what is empty or off,
/// so in a request a setting left out is empty or off.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Configuration {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nameservers: Option<Vec<Address>>,
    #[serde(default, rename = "splitDNS", skip_serializing_if = "Option::is_none")]
    split_dns: Option<SplitDns<Address>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    search_paths: Option<Vec<String>>,
    #[serde(default)]
    preferences: ConfigurationPreferences,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigurationPreferences {
    #[serde(default, rename = "overrideLocalDNS")]
    override_local_dns: bool,
    #[serde(default, rename = "magicDNS")]
    magic_dns: bool,
}

impl Configuration {
    fn of(settings: &DnsSettings) -> Self {
        let addresses = |list: &[Resolver]| {
            let addresses = list.iter().map(|resolver| Address {
                address: resolver.addr.to_string(),
                use_with_exit_node: resolver.use_with_exit_node,
            });
            Some(addresses.collect())
        };
        let split = settings.split.iter();
        let split: SplitDns<Address> = split
            .map(|(domain, list)| (domain.clone(), addresses(list)))
            .collect();
        Self {
            nameservers: addresses(&settings.nameservers).filter(|list: &Vec<_>| !list.is_empty()),
            split_dns: Some(split).filter(|split| !split.is_empty()),
            search_paths: Some(settings.search_domains.clone()).filter(|list| !list.is_empty()),
            preferences: ConfigurationPreferences {
                override_local_dns: settings.override_local_dns,
                magic_dns: settings.magic_dns,
            },
        }
    }

    fn choices(self) -> ApiResult<DnsChoices> {
        let addresses = |list: Option<Vec<Address>>| {
            list.unwrap_or_default()
                .iter()
                .map(|asked| resolver(&asked.address, asked.use_with_exit_node))
                .collect::<ApiResult<Vec<_>>>()
        };
        let mut split = BTreeMap::new();
        for (domain, list) in self.split_dns.unwrap_or_default() {
            let list = addresses(list)?;
            if !list.is_empty() {
                split.insert(domain, list);
            }
        }
        Ok(DnsChoices {
            magic_dns: Some(self.preferences.magic_dns),
            nameservers: Some(addresses(self.nameservers)?),
            override_local_dns: Some(self.preferences.override_local_dns),
            split: Some(split),
            search_domains: Some(self.search_paths.unwrap_or_default()),
        })
    }
}

/// `GET /api/v2/tailnet/{tailnet}/dns/configuration`
pub(super) async fn configuration(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
) -> ApiResult<Json<Configuration>> {
    let settings = read(&state, &caller, &tailnet).await?;
    Ok(Json(Configuration::of(&settings)))
}

/// `POST /api/v2/tailnet/{tailnet}/dns/configuration`: replace all of
/// it. A setting of the configuration file has to be named with the
/// value it has there.
pub(super) async fn set_configuration(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    ApiJson(request): ApiJson<Configuration>,
) -> ApiResult<Json<Configuration>> {
    may_change(&state, &caller, &tailnet)?;
    let choices = request.choices()?;
    let now = change(&state, &caller, |_| choices).await?;
    Ok(Json(Configuration::of(&now)))
}

/// The DNS zones devices can be placed in. Ours, not Tailscale's.
#[derive(Debug, Serialize)]
pub(super) struct Zones {
    zones: BTreeSet<String>,
}

/// `GET /api/v2/tailnet/{tailnet}/dns/zones`
pub(super) async fn zones(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
) -> ApiResult<Json<Zones>> {
    check_tailnet(&state, &tailnet)?;
    allow(&caller, Action::ReadDns)?;
    let zones = state.tailnet.zones().await?;
    Ok(Json(Zones { zones }))
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateZone {
    name: String,
}

/// `POST /api/v2/tailnet/{tailnet}/dns/zones`: define a zone, and answer
/// with all of them. One that is there already is no failure.
pub(super) async fn create_zone(
    State(state): State<AppState>,
    caller: Caller,
    Path(tailnet): Path<String>,
    ApiJson(request): ApiJson<CreateZone>,
) -> ApiResult<Json<Zones>> {
    may_change(&state, &caller, &tailnet)?;
    if state.tailnet.create_zone(&request.name).await? {
        tracing::info!(zone = request.name, by = ?caller.actor(), "DNS zone created through the API");
    }
    let zones = state.tailnet.zones().await?;
    Ok(Json(Zones { zones }))
}

/// `DELETE /api/v2/tailnet/{tailnet}/dns/zones/{name}`
pub(super) async fn delete_zone(
    State(state): State<AppState>,
    caller: Caller,
    Path((tailnet, name)): Path<(String, String)>,
) -> ApiResult<()> {
    may_change(&state, &caller, &tailnet)?;
    match state.tailnet.delete_zone(&name).await? {
        true => {
            tracing::info!(zone = name, by = ?caller.actor(), "DNS zone deleted through the API");
            Ok(())
        }
        false => Err(ApiError::not_found("DNS zone")),
    }
}
