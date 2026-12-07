use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use uuid::Uuid;

/// Fixed id of the `master` tenant (seeded by migration 0001).
pub const MASTER_TENANT_ID: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0001);
pub const MASTER_TENANT_SLUG: &str = "master";

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, utoipa::ToSchema,
)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum TenantStatus {
    Active,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct Tenant {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub status: TenantStatus,
    #[schema(value_type = TenantSettings)]
    pub settings: Json<TenantSettings>,
    /// Random per-tenant salt for pairwise subject identifiers. Never exported.
    #[serde(skip)]
    pub pairwise_salt: Vec<u8>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The data region the tenant's data lives in (one of `DATA_REGIONS`);
    /// `None`: the home database. Set when the tenant is created, changed
    /// only by `ridm-api move-tenant`.
    #[serde(default)]
    pub data_region: Option<String>,
    /// A move to another region is under way: the tenant is unavailable
    /// until it ends.
    #[serde(default)]
    pub relocating: bool,
}

impl Tenant {
    pub fn is_active(&self) -> bool {
        self.status == TenantStatus::Active
    }
}

/// Per-tenant configuration stored as JSONB. Every field has a default so that
/// settings written by older versions keep deserializing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct TenantSettings {
    pub password: PasswordPolicy,
    pub session: SessionPolicy,
    pub mfa: MfaPolicy,
    /// Second factors the tenant offers (passkeys follow `auth.passkey`).
    pub mfa_methods: MfaMethods,
    /// Risk-based adaptive authentication (Phase 12.3), off until enabled.
    pub risk: RiskPolicy,
    pub registration: RegistrationPolicy,
    pub locale: LocaleSettings,
    pub branding: Branding,
    pub keys: KeyPolicy,
    pub discovery: DiscoverySettings,
    pub dcr: DcrPolicy,
    pub auth: AuthMethods,
    pub lockout: LockoutPolicy,
    pub captcha: CaptchaPolicy,
    pub notifications: NotificationPolicy,
    pub audit: crate::models::AuditPolicy,
    /// What users may do to their own account from the account console.
    pub account: AccountPolicy,
    /// Administrators signing in as users (Phase 12.4), off until enabled.
    pub impersonation: ImpersonationPolicy,
    /// Request ceilings on the OAuth and sign-in endpoints.
    pub rate_limits: RateLimitPolicy,
    /// Custom issuer host (Phase 9.3). `None` means `{PUBLIC_URL}/t/{slug}`.
    pub custom_domain: Option<String>,
    /// Feature flags: switches the deployment and its applications consult,
    /// each on or off for the tenant and optionally per organization. An
    /// application reads the ones that are on through the `features` scope.
    #[schema(value_type = std::collections::BTreeMap<String, FeatureFlag>)]
    pub features: std::collections::BTreeMap<String, FeatureFlag>,
}

/// Self-service rights of the account console.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct AccountPolicy {
    /// Users may delete their own account (`DELETE /t/{slug}/account/me`).
    pub self_deletion: bool,
    /// Days a soft-deleted account stays recoverable before the purge job
    /// removes it and everything attached to it.
    pub deletion_retention_days: u32,
    /// Users may mint personal access tokens.
    pub personal_tokens: bool,
    /// The longest a personal access token may live (and the default);
    /// `0` allows tokens that never expire.
    pub personal_token_max_days: u32,
}

impl Default for AccountPolicy {
    fn default() -> Self {
        Self {
            self_deletion: true,
            deletion_retention_days: 30,
            personal_tokens: true,
            personal_token_max_days: 365,
        }
    }
}

/// One feature flag. Stored documents from before descriptions and
/// organizations existed held a bare `true`/`false`, which still loads.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, utoipa::ToSchema)]
pub struct FeatureFlag {
    /// The tenant-wide value.
    pub enabled: bool,
    /// What the flag switches, for the people who toggle it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Values for particular organizations, by organization slug; they win
    /// over `enabled` for users signed in to that organization.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub organizations: std::collections::BTreeMap<String, bool>,
}

impl<'de> Deserialize<'de> for FeatureFlag {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Full {
            enabled: bool,
            #[serde(default)]
            description: Option<String>,
            #[serde(default)]
            organizations: std::collections::BTreeMap<String, bool>,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stored {
            Bare(bool),
            Full(Full),
        }
        Ok(match Stored::deserialize(d)? {
            Stored::Bare(enabled) => Self {
                enabled,
                ..Self::default()
            },
            Stored::Full(f) => Self {
                enabled: f.enabled,
                description: f.description,
                organizations: f.organizations,
            },
        })
    }
}

/// Whether administrators holding `ridm:users:impersonate` may sign in as
/// this tenant's users, and for how long at a time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct ImpersonationPolicy {
    pub enabled: bool,
    /// The longest an impersonated session lives, in minutes (1–480). It
    /// never outlives the tenant's absolute session timeout either.
    pub max_minutes: u32,
}

impl ImpersonationPolicy {
    pub const MAX_MINUTES: u32 = 480;
}

impl Default for ImpersonationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_minutes: 60,
        }
    }
}

/// Which security notices users receive (email, or SMS when they have no email).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct NotificationPolicy {
    pub new_device: bool,
    pub password_changed: bool,
    pub mfa_changed: bool,
    pub email_changed: bool,
}

impl Default for NotificationPolicy {
    fn default() -> Self {
        Self {
            new_device: true,
            password_changed: true,
            mfa_changed: true,
            email_changed: true,
        }
    }
}

/// Which first-factor login methods the tenant offers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct AuthMethods {
    pub password: bool,
    pub magic_link: bool,
    pub email_otp: bool,
    pub sms_otp: bool,
    pub passkey: bool,
}

impl Default for AuthMethods {
    fn default() -> Self {
        Self {
            password: true,
            magic_link: false,
            email_otp: false,
            sms_otp: false,
            passkey: false,
        }
    }
}

/// Which second-step methods users may enrol. Passkeys are offered as a
/// second step whenever `AuthMethods::passkey` is on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct MfaMethods {
    /// Authenticator app (TOTP).
    pub totp: bool,
    /// One-time code to the account's email address.
    pub email_otp: bool,
    /// One-time code to a verified phone number.
    pub sms_otp: bool,
}

impl Default for MfaMethods {
    fn default() -> Self {
        Self {
            totp: true,
            email_otp: false,
            sms_otp: false,
        }
    }
}

/// When to demand a CAPTCHA (the provider itself is configured with its
/// secret in `tenant_provider_settings`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct CaptchaPolicy {
    /// Require a challenge after this many failed attempts in a flow (0 = never).
    pub after_failures: u32,
    pub on_registration: bool,
}

impl Default for CaptchaPolicy {
    fn default() -> Self {
        Self {
            after_failures: 3,
            on_registration: true,
        }
    }
}

/// Brute-force protection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct LockoutPolicy {
    /// Consecutive failures before a user is temporarily locked (0 = off).
    pub max_failures: u32,
    pub lock_minutes: u32,
    /// Failures from one IP within the window before it is throttled (0 = off).
    pub ip_max_failures: u32,
    pub ip_window_minutes: u32,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            max_failures: 10,
            lock_minutes: 15,
            ip_max_failures: 100,
            ip_window_minutes: 15,
        }
    }
}

/// Request ceilings enforced on this tenant's OAuth and sign-in endpoints
/// (counted in fixed windows in Valkey, shared by every node). Each limit is
/// requests per `window_secs`; 0 switches that limit off. The deployment-wide
/// per-address ceiling (`RATE_LIMIT_IP_PER_MINUTE`) applies on top.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct RateLimitPolicy {
    pub enabled: bool,
    /// Window length in seconds (1..=3600).
    pub window_secs: u32,
    /// `/token`, `/introspect`, `/revoke`, `/userinfo`, `/device_authorization` per client address.
    pub token_per_ip: u32,
    /// The same endpoints per authenticated client (counted before the
    /// secret is checked, so guessing a secret is bounded too).
    pub token_per_client: u32,
    /// `/authorize`, `/par` and dynamic registration per client address.
    pub authorize_per_ip: u32,
    /// The browser flow API (flows, recovery, verification, invitations,
    /// device verification, brokering) per client address.
    pub flows_per_ip: u32,
    /// Every limited endpoint together, across all addresses (0 = off).
    pub tenant_total: u32,
}

impl Default for RateLimitPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            window_secs: 60,
            token_per_ip: 600,
            token_per_client: 1200,
            authorize_per_ip: 300,
            flows_per_ip: 600,
            tenant_total: 0,
        }
    }
}

/// Dynamic client registration policy (RFC 7591).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct DcrPolicy {
    pub mode: DcrMode,
    /// Grant types a dynamically registered client may request.
    pub allowed_grants: Vec<String>,
    /// Whether dynamically registered confidential clients must use PKCE at
    /// `/authorize` (public clients always must). On by default; the OpenID
    /// Connect basic profile registers confidential clients without PKCE.
    pub require_pkce: bool,
}

impl Default for DcrPolicy {
    fn default() -> Self {
        Self {
            mode: DcrMode::default(),
            allowed_grants: Vec::new(),
            require_pkce: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DcrMode {
    #[default]
    Disabled,
    /// Anyone may register, rate limited per address like `/authorize`. The
    /// metadata decides the client type: a confidential web client with a
    /// generated secret by default, a public one with
    /// `token_endpoint_auth_method: none`; `allowed_grants` limits the grant
    /// types either may ask for.
    Open,
    /// Registration requires an admin-issued initial access token.
    InitialAccessToken,
}

/// WebFinger issuer discovery (OIDC Discovery §2).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct DiscoverySettings {
    /// `acct:user@<domain>` resources with one of these domains resolve to
    /// this tenant's issuer.
    pub email_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct PasswordPolicy {
    pub min_length: u32,
    pub max_length: u32,
    pub require_uppercase: bool,
    pub require_lowercase: bool,
    pub require_digit: bool,
    pub require_symbol: bool,
    /// A new password must differ from the last `history` passwords, counting
    /// the current one (0 = off, 1 = only the current password).
    pub history: u32,
    /// Days until a password expires (None = never).
    pub max_age_days: Option<u32>,
    /// Reject passwords found in breach corpora (Phase 7.5).
    pub check_breached: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 12,
            max_length: 128,
            require_uppercase: false,
            require_lowercase: false,
            require_digit: false,
            require_symbol: false,
            history: 5,
            max_age_days: None,
            check_breached: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct SessionPolicy {
    pub idle_timeout_secs: u64,
    pub absolute_timeout_secs: u64,
    /// 0 = unlimited.
    pub max_concurrent: u32,
    pub remember_device_days: u32,
    pub access_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    pub id_token_ttl_secs: u64,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 30 * 60,
            absolute_timeout_secs: 12 * 60 * 60,
            max_concurrent: 0,
            remember_device_days: 30,
            access_token_ttl_secs: 5 * 60,
            refresh_token_ttl_secs: 30 * 24 * 60 * 60,
            id_token_ttl_secs: 5 * 60,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum MfaPolicy {
    #[default]
    Off,
    Optional,
    Required,
    RequiredForAdmins,
    RequiredForRoles {
        roles: Vec<String>,
    },
}

/// Risk-based adaptive authentication.
///
/// Every signal a sign-in raises contributes its weight; the sum is measured
/// against two thresholds, so a tenant decides both how much each signal
/// counts and how much is too much. `step_up_at` demands the second factor
/// for that sign-in even where the MFA policy would not, and `block_at`
/// refuses it outright. A threshold of 0 switches that outcome off, which is
/// how a tenant runs the policy in step-up-only mode.
///
/// Nothing here has any effect while `enabled` is false, which is the default:
/// a deployment that upgrades into this release signs its users in exactly as
/// before until an administrator turns it on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct RiskPolicy {
    pub enabled: bool,
    pub weights: RiskWeights,
    /// Score at or above which the sign-in must pass a second factor
    /// (0 = never step up).
    pub step_up_at: u32,
    /// Score at or above which the sign-in is refused (0 = never block).
    pub block_at: u32,
    /// Travel faster than this between two sign-ins is impossible. Only
    /// reachable when the geo source yields coordinates.
    pub impossible_travel_kmh: u32,
    /// Window the velocity signal counts failed sign-ins from one address in.
    pub velocity_window_minutes: u32,
    /// Failures from the address within the window that raise the signal
    /// (0 = off).
    pub velocity_max_failures: u32,
}

impl Default for RiskPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            weights: RiskWeights::default(),
            step_up_at: 50,
            block_at: 100,
            impossible_travel_kmh: 900,
            velocity_window_minutes: 15,
            velocity_max_failures: 10,
        }
    }
}

/// What each signal contributes to the score. With the defaults, a new
/// country alone steps up, a new country on a new browser steps up, and
/// impossible travel on a new browser from a new country blocks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct RiskWeights {
    /// The browser has no trusted-device cookie and no earlier session.
    pub new_device: u32,
    /// The user has never signed in from this country.
    pub new_country: u32,
    /// The distance from the last known location cannot be covered in the
    /// time since it was seen.
    pub impossible_travel: u32,
    /// The address is behind an unusual number of recent failures.
    pub velocity: u32,
}

impl Default for RiskWeights {
    fn default() -> Self {
        Self {
            new_device: 20,
            new_country: 50,
            impossible_travel: 60,
            velocity: 40,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct RegistrationPolicy {
    pub enabled: bool,
    pub require_email_verification: bool,
    pub require_terms: bool,
    pub terms_url: Option<String>,
    pub privacy_url: Option<String>,
    /// Only these email domains may self-register (empty = any). (A CAPTCHA
    /// on registration is `captcha.on_registration`.)
    pub allowed_email_domains: Vec<String>,
}

impl Default for RegistrationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            require_email_verification: true,
            require_terms: false,
            terms_url: None,
            privacy_url: None,
            allowed_email_domains: vec![],
        }
    }
}

/// Signing key lifecycle policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct KeyPolicy {
    /// Algorithm for new keys created by rotation / on demand.
    pub default_alg: crate::models::SigningAlg,
    pub rsa_bits: crate::models::RsaBits,
    /// Rotate the active key after this many days (0 = never automatically).
    pub rotation_interval_days: u32,
    /// How long a retired key stays published for verification.
    pub retire_overlap_hours: u32,
}

impl Default for KeyPolicy {
    fn default() -> Self {
        Self {
            default_alg: crate::models::SigningAlg::RS256,
            // RS256 keeps every relying party working; 3072 bits is the
            // NIST floor for keys used past 2030 (SP 800-57). Keys that
            // already exist keep their size.
            rsa_bits: crate::models::RsaBits::B3072,
            rotation_interval_days: 90,
            retire_overlap_hours: 24,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct LocaleSettings {
    pub default: String,
    pub supported: Vec<String>,
}

impl Default for LocaleSettings {
    fn default() -> Self {
        Self {
            default: "en".into(),
            supported: vec!["en".into()],
        }
    }
}

/// How the tenant looks: the sign-in pages, the account console and the admin
/// console while it administers this tenant. The two theme colours feed the
/// UI's ramp engine (`ui/src/lib/theme/ramp.ts`), which derives every shade
/// for light and dark mode from them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(default)]
pub struct Branding {
    pub logo_url: Option<String>,
    pub favicon_url: Option<String>,
    /// The theme's primary colour: actions, navigation, links, focus. A hex
    /// colour drives the full tonal ramp; other CSS colour literals set the
    /// plain accent only.
    pub primary_color: Option<String>,
    /// The theme's second colour, for what must read as different from the
    /// primary (selection, the tenant mark). Hex; derived from the primary by
    /// hue rotation when `null`.
    pub contrast_color: Option<String>,
    pub background_color: Option<String>,
    pub support_url: Option<String>,
    /// A line for the sign-in page's brand panel ("One sign-in for everything
    /// at Acme."). With the Signal v2 skin the page splits into the panel and
    /// the form once this is set; the other skins keep the single card.
    pub headline: Option<String>,
    /// A sentence under the headline.
    pub tagline: Option<String>,
    pub custom_css: Option<String>,
    pub links: Vec<BrandingLink>,
    /// The visual skin (Phase 15): token set and layout family.
    pub skin: Skin,
    /// Light/dark policy for every surface of the tenant.
    pub mode: ThemeMode,
    /// People may override `mode` on their own device.
    pub allow_theme_switch: bool,
}

impl Default for Branding {
    fn default() -> Self {
        Self {
            logo_url: None,
            favicon_url: None,
            primary_color: None,
            contrast_color: None,
            background_color: None,
            support_url: None,
            headline: None,
            tagline: None,
            custom_css: None,
            links: Vec::new(),
            skin: Skin::default(),
            mode: ThemeMode::default(),
            allow_theme_switch: true,
        }
    }
}

/// The visual skins the UI ships; `design/README.md` describes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Skin {
    #[default]
    SignalV2,
    Signal,
    Vault,
    Registry,
}

/// Light/dark policy: follow each person's device, or always one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

impl Branding {
    /// Refuses colours that are not CSS colour literals (the UI puts them into
    /// custom properties, so anything else would be a stylesheet injection) and
    /// a contrast colour that is not hex (only hex can feed the ramp engine).
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("primary_color", &self.primary_color),
            ("background_color", &self.background_color),
        ] {
            if let Some(v) = value
                && !is_css_color(v)
            {
                return Err(format!("branding.{name}: not a CSS colour"));
            }
        }
        if let Some(v) = &self.contrast_color
            && !is_hex_color(v)
        {
            return Err("branding.contrast_color: must be a hex colour (#rrggbb)".into());
        }
        for (name, value, max) in [
            ("headline", &self.headline, 120),
            ("tagline", &self.tagline, 240),
        ] {
            if let Some(v) = value {
                if v.chars().count() > max {
                    return Err(format!("branding.{name}: at most {max} characters"));
                }
                if v.chars().any(|c| c.is_control()) {
                    return Err(format!("branding.{name}: must be one line of text"));
                }
            }
        }
        Ok(())
    }
}

/// `#rgb`, `#rrggbb` or `#rrggbbaa`.
pub fn is_hex_color(v: &str) -> bool {
    let v = v.trim();
    let Some(hex) = v.strip_prefix('#') else {
        return false;
    };
    matches!(hex.len(), 3 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A hex colour or a functional literal (`rgb(…)`, `hsl(…)`, `oklch(…)`,
/// `oklab(…)`, `color(…)`) whose body cannot close a declaration, a block or a
/// comment, since the value goes into a custom property.
pub fn is_css_color(v: &str) -> bool {
    let v = v.trim();
    if is_hex_color(v) {
        return true;
    }
    let lower = v.to_ascii_lowercase();
    let Some((func, rest)) = lower.split_once('(') else {
        return false;
    };
    let Some(body) = rest.strip_suffix(')') else {
        return false;
    };
    matches!(
        func,
        "rgb" | "rgba" | "hsl" | "hsla" | "oklch" | "oklab" | "color"
    ) && !body.contains([';', '{', '}', '(', ')', '<', '>', '"', '\'', '\\'])
        && !body.contains("/*")
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BrandingLink {
    pub label: String,
    pub url: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_settings_document_deserializes_to_defaults() {
        let s: TenantSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, TenantSettings::default());
        assert_eq!(s.password.min_length, 12);
        assert_eq!(s.mfa, MfaPolicy::Off);
        assert_eq!(s.mfa_methods, MfaMethods::default());
        assert!(s.mfa_methods.totp && !s.mfa_methods.email_otp && !s.mfa_methods.sms_otp);
    }

    #[test]
    fn new_tenants_sign_with_rs256_over_rsa_3072() {
        let k = KeyPolicy::default();
        assert_eq!(k.default_alg, crate::models::SigningAlg::RS256);
        assert_eq!(k.rsa_bits, crate::models::RsaBits::B3072);
        assert_eq!(k.rotation_interval_days, 90);
        // A tenant that chose a size keeps it; every size stays selectable.
        for (doc, bits) in [("B2048", 2048), ("B3072", 3072), ("B4096", 4096)] {
            let k: KeyPolicy =
                serde_json::from_str(&format!(r#"{{"rsa_bits": "{doc}"}}"#)).unwrap();
            assert_eq!(k.rsa_bits.bits(), bits);
        }
    }

    #[test]
    fn unknown_fields_are_ignored_for_forward_compat() {
        let s: TenantSettings =
            serde_json::from_str(r#"{"future_feature": {"x": 1}, "locale": {"default": "de"}}"#)
                .unwrap();
        assert_eq!(s.locale.default, "de");
    }

    #[test]
    fn branding_defaults_and_appearance_fields() {
        let b: Branding = serde_json::from_str("{}").unwrap();
        assert_eq!(b, Branding::default());
        assert!(b.allow_theme_switch);
        assert_eq!(serde_json::to_value(b.skin).unwrap(), "signal-v2");
        assert_eq!(serde_json::to_value(b.mode).unwrap(), "system");
        let b: Branding = serde_json::from_str(
            r##"{"skin":"registry","mode":"dark","allow_theme_switch":false,"contrast_color":"#b45309"}"##,
        )
        .unwrap();
        assert_eq!(b.skin, Skin::Registry);
        assert_eq!(b.mode, ThemeMode::Dark);
        assert!(!b.allow_theme_switch);
        assert!(b.validate().is_ok());
    }

    #[test]
    fn branding_colours_are_validated() {
        let ok = |p: &str| {
            Branding {
                primary_color: Some(p.into()),
                ..Branding::default()
            }
            .validate()
            .is_ok()
        };
        assert!(
            ok("#abc")
                && ok("#8B0000")
                && ok("#11223344")
                && ok("rgb(1, 2, 3)")
                && ok("oklch(60% 0.1 240)")
        );
        assert!(!ok("red") && !ok("#12345") && !ok("rgb(1;2)") && !ok("url(x)") && !ok("rgb(1) }"));
        let bad = Branding {
            contrast_color: Some("rgb(1,2,3)".into()),
            ..Branding::default()
        };
        assert!(bad.validate().is_err(), "contrast must be hex");
    }

    #[test]
    fn mfa_policy_is_tagged() {
        let json = serde_json::to_value(MfaPolicy::RequiredForRoles {
            roles: vec!["admin".into()],
        })
        .unwrap();
        assert_eq!(json["mode"], "required_for_roles");
    }
}
