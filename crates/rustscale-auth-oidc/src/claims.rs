//! What the provider's claims mean for rustscale: the user's profile and
//! whether they may join.

use openidconnect::core::CoreGenderClaim;
use openidconnect::{AdditionalClaims, IdTokenClaims, UserInfoClaims};
use rustscale_types::{ProviderIdentity, Role, UserProfile};
use serde::{Deserialize, Deserializer, Serialize};

use crate::OidcConfig;

/// Longest value kept from any text claim. Claims end up in the database
/// and in every peer's netmap. Display text is cut to this; the email,
/// which the allow-lists read, is dropped instead (see [`exact`]).
const MAX_CLAIM_CHARS: usize = 255;

/// Claims rustscale reads beyond the standard ones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ExtraClaims {
    /// Group membership. Not standardised: most providers send a list
    /// of names, some a single string.
    #[serde(default, deserialize_with = "string_or_list")]
    groups: Option<Vec<String>>,
}

impl AdditionalClaims for ExtraClaims {}

fn string_or_list<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Groups {
        One(String),
        Many(Vec<String>),
    }
    Ok(Option::<Groups>::deserialize(d)?.map(|g| match g {
        Groups::One(group) => vec![group],
        Groups::Many(groups) => groups,
    }))
}

/// The claims of one verified login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Claims {
    pub issuer: String,
    pub subject: String,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub picture: Option<String>,
    /// `None` if the provider did not say, which is not the same as
    /// saying that the user is in none.
    pub groups: Option<Vec<String>>,
}

fn text(value: &str) -> Option<String> {
    let cleaned: String = value
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_CLAIM_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    (!cleaned.is_empty()).then(|| cleaned.to_owned())
}

/// A claim that decisions are made on, exactly as the provider sent it.
/// Shortening or cleaning it would leave a value the provider never
/// vouched for (an address cut off inside its domain passes for another
/// domain), so one that would need either is not used at all.
fn exact(value: &str) -> Option<String> {
    (text(value).as_deref() == Some(value)).then(|| value.to_owned())
}

impl Claims {
    pub fn from_id_token(claims: &IdTokenClaims<ExtraClaims, CoreGenderClaim>) -> Self {
        Self {
            issuer: claims.issuer().as_str().to_owned(),
            subject: claims.subject().as_str().to_owned(),
            username: claims.preferred_username().and_then(|u| text(u)),
            display_name: claims
                .name()
                .and_then(|n| n.get(None))
                .and_then(|n| text(n)),
            email: claims.email().and_then(|e| exact(e)),
            email_verified: claims.email_verified().unwrap_or(false),
            picture: claims
                .picture()
                .and_then(|p| p.get(None))
                .and_then(|p| text(p)),
            groups: claims.additional_claims().groups.clone(),
        }
    }

    /// Take what the userinfo endpoint reports over the ID token's
    /// claims. The caller has checked it is about the same subject.
    pub fn merge_userinfo(&mut self, info: &UserInfoClaims<ExtraClaims, CoreGenderClaim>) {
        if let Some(username) = info.preferred_username().and_then(|u| text(u)) {
            self.username = Some(username);
        }
        if let Some(name) = info.name().and_then(|n| n.get(None)).and_then(|n| text(n)) {
            self.display_name = Some(name);
        }
        if let Some(email) = info.email().and_then(|e| exact(e)) {
            // The address and its verification belong together: an
            // unverified address from userinfo must not inherit the ID
            // token's `email_verified`.
            self.email = Some(email);
            self.email_verified = info.email_verified().unwrap_or(false);
        }
        if let Some(picture) = info
            .picture()
            .and_then(|p| p.get(None))
            .and_then(|p| text(p))
        {
            self.picture = Some(picture);
        }
        if let Some(groups) = &info.additional_claims().groups {
            self.groups = Some(groups.clone());
        }
    }

    /// What these claims leave open and `config` decides on, by name.
    /// Without the userinfo endpoint's answer such a login cannot be
    /// judged: taking what is missing for "none" would take roles away.
    pub fn undecided(&self, config: &OidcConfig) -> Option<&'static str> {
        let reads_groups = !config.role_groups.is_empty() || !config.allowed_groups.is_empty();
        let reads_email = !config.allowed_domains.is_empty() || !config.allowed_users.is_empty();
        if reads_groups && self.groups.is_none() {
            Some("groups")
        } else if reads_email && self.usable_email(config).is_none() {
            Some("a usable email")
        } else {
            None
        }
    }

    /// The email, if it can be relied on under `config`.
    pub fn usable_email(&self, config: &OidcConfig) -> Option<&str> {
        let usable = self.email_verified || !config.require_verified_email;
        self.email.as_deref().filter(|_| usable)
    }

    fn held_groups(&self) -> &[String] {
        self.groups.as_deref().unwrap_or_default()
    }

    /// Apply the allow-lists. A user must pass every list that is set,
    /// and a list that cannot be evaluated (no usable email, no groups)
    /// refuses.
    pub fn check_allowed(&self, config: &OidcConfig) -> Result<(), &'static str> {
        let email = self.usable_email(config);
        if !config.allowed_domains.is_empty() {
            let domain = email
                .and_then(|e| e.rsplit_once('@'))
                .map(|(_, domain)| domain)
                .ok_or("no verified email to check against allowed_domains")?;
            if !config
                .allowed_domains
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(domain))
            {
                return Err("email domain is not in allowed_domains");
            }
        }
        if !config.allowed_users.is_empty() {
            let email = email.ok_or("no verified email to check against allowed_users")?;
            if !config.allowed_users.iter().any(|allowed| allowed == email) {
                return Err("email is not in allowed_users");
            }
        }
        if !config.allowed_groups.is_empty()
            && !self
                .held_groups()
                .iter()
                .any(|group| config.allowed_groups.contains(group))
        {
            return Err("not a member of any group in allowed_groups");
        }
        Ok(())
    }

    /// The role this login gives the user under `config`, if the
    /// provider's groups decide roles at all.
    ///
    /// The groups are those the allow-list reads: exactly as the
    /// provider sent them, from the verified ID token or from userinfo
    /// about the same subject. A user in the groups of several roles
    /// gets the first in Tailscale's order, Owner first; one in none of
    /// them is a member, which is also how a role is taken away.
    pub fn role(&self, config: &OidcConfig) -> Option<Role> {
        if config.role_groups.is_empty() {
            return None;
        }
        let held = |groups: &Vec<String>| {
            groups
                .iter()
                .any(|group| self.held_groups().contains(group))
        };
        let role = config.role_groups.iter().find(|(_, groups)| held(groups));
        Some(role.map_or(Role::Member, |(role, _)| *role))
    }

    pub fn into_profile(self, config: &OidcConfig) -> UserProfile {
        let email = self.usable_email(config).map(str::to_owned);
        // The username is whatever the user typed at the provider, so one
        // that reads as an address is kept only if it is their email.
        let name = self
            .username
            .filter(|name| !name.contains('@') || Some(name) == email.as_ref())
            .or_else(|| email.clone())
            .unwrap_or_else(|| self.subject.chars().take(MAX_CLAIM_CHARS).collect());
        UserProfile {
            // Both exactly as the provider sent them.
            identity: ProviderIdentity::new(self.issuer, self.subject),
            name,
            display_name: self.display_name,
            email,
            profile_pic_url: self.picture,
        }
    }
}
