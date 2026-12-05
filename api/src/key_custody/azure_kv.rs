//! Azure Key Vault / Managed HSM (`kms-azure`): `wrapkey` / `unwrapkey` over
//! REST. The key id Key Vault answers with (it names the key version) is what
//! is stored, with the algorithm, so rotating the key in Key Vault or
//! changing `AZURE_KEY_VAULT_ALGORITHM` leaves older generations readable.
//!
//! Without `AZURE_KEY_VAULT_ALGORITHM`, the algorithm follows the key's type,
//! read once from Key Vault: `A256KW` for an AES key in a Managed HSM, and
//! `RSA-OAEP-256` for an RSA key. AES key wrap is symmetric, so a stored
//! generation stays safe against a future quantum computer; an RSA-wrapped one
//! does not, which is logged. `RSA-OAEP` (SHA-1) is only kept for unwrapping.
//!
//! A token comes from, in order: workload identity (`AZURE_FEDERATED_TOKEN_FILE`,
//! as the AKS webhook sets it, or any cluster federated with Entra ID), a
//! client secret, the App Service / Container Apps identity endpoint, or the
//! instance metadata service (a VM's managed identity).

use async_trait::async_trait;
use ridm_core::providers::{KeyWrapper, ProviderError, WrappedKey};
use serde_json::json;
use tokio::sync::OnceCell;
use url::Url;
use zeroize::Zeroizing;

use super::config::{AzureCredential, AzureKeyVaultConfig};
use super::http;

const API_VERSION: &str = "7.4";
/// RSA-OAEP with SHA-1: unwrap only. New generations use this instead.
const RSA_OAEP_SHA1: &str = "RSA-OAEP";
const RSA_OAEP_256: &str = "RSA-OAEP-256";
const A256KW: &str = "A256KW";

pub struct AzureKeyVault {
    http: reqwest::Client,
    config: AzureKeyVaultConfig,
    /// `https://vault.azure.net` and the like: what the token is for.
    resource: String,
    /// The algorithm new generations are wrapped with, settled on first use.
    wrap_alg: OnceCell<&'static str>,
}

impl AzureKeyVault {
    pub fn new(config: &AzureKeyVaultConfig) -> Result<Self, ProviderError> {
        Ok(Self {
            http: http::client(None)?,
            resource: resource_for(&config.vault_url),
            config: config.clone(),
            wrap_alg: OnceCell::new(),
        })
    }

    /// The configured key, with its pinned version if any, plus `suffix`.
    fn key_url(&self, suffix: Option<&str>) -> Result<Url, ProviderError> {
        let mut url = format!(
            "{}/keys/{}",
            self.config.vault_url.as_str().trim_end_matches('/'),
            self.config.key
        );
        for part in [self.config.key_version.as_deref(), suffix]
            .into_iter()
            .flatten()
        {
            url.push('/');
            url.push_str(part);
        }
        let url = Url::parse(&url)
            .map_err(|e| ProviderError::Configuration(format!("AZURE_KEY_VAULT_URL: {e}")))?;
        Ok(with_query(url, &[("api-version", API_VERSION.into())]))
    }

    /// The algorithm to wrap with: the configured one, or one chosen from the
    /// key's type (asked of Key Vault once).
    async fn wrap_alg(&self, token: &str) -> Result<&'static str, ProviderError> {
        self.wrap_alg
            .get_or_try_init(|| async {
                let alg = match self.config.algorithm.as_deref() {
                    Some(configured) => configured_wrap_alg(configured)?,
                    None => {
                        let answer = http::json(
                            self.http.get(self.key_url(None)?).bearer_auth(token),
                            "azure key vault get key",
                        )
                        .await?;
                        let kty = http::string(&answer, "/key/kty", "azure key vault get key")?;
                        alg_for_key_type(kty).ok_or_else(|| {
                            ProviderError::Configuration(format!(
                                "Key Vault key type {kty} cannot wrap keys; use an RSA key or an \
                                 AES key in a Managed HSM, or set AZURE_KEY_VAULT_ALGORITHM"
                            ))
                        })?
                    }
                };
                if alg.starts_with("RSA") {
                    tracing::warn!(
                        algorithm = alg,
                        "master-key generations are wrapped with RSA, which a future quantum \
                         computer could unwrap from a stored copy; an AES key in a Managed HSM \
                         (A256KW) avoids that"
                    );
                }
                Ok(alg)
            })
            .await
            .copied()
    }

    async fn token(&self) -> Result<Zeroizing<String>, ProviderError> {
        let c: &AzureCredential = &self.config.credential;
        let scope = format!("{}/.default", self.resource);
        if let (Some(tenant), Some(client_id)) = (&c.tenant_id, &c.client_id)
            && (c.federated_token_file.is_some() || c.client_secret.is_some())
        {
            let url = format!(
                "{}/{tenant}/oauth2/v2.0/token",
                c.authority_host.as_str().trim_end_matches('/')
            );
            let mut form = vec![
                ("grant_type", "client_credentials".to_string()),
                ("client_id", client_id.clone()),
                ("scope", scope),
            ];
            // The federated token is re-read every time: the kubelet rotates it.
            let assertion;
            if let Some(file) = &c.federated_token_file {
                assertion = http::read_token_file(file, "AZURE_FEDERATED_TOKEN_FILE").await?;
                form.push((
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into(),
                ));
                form.push(("client_assertion", assertion.to_string()));
            } else if let Some(secret) = &c.client_secret {
                form.push(("client_secret", secret.expose().to_string()));
            }
            let answer = http::json(self.http.post(url).form(&form), "azure token").await;
            for (_, v) in form.iter_mut() {
                zeroize::Zeroize::zeroize(v);
            }
            return Ok(Zeroizing::new(
                http::string(&answer?, "/access_token", "azure token")?.to_string(),
            ));
        }
        let mut query = vec![("resource", self.resource.clone())];
        let (request, what) = if let Some((endpoint, header)) = &c.identity_endpoint {
            query.push(("api-version", "2019-08-01".into()));
            if let Some(id) = &c.client_id {
                query.push(("client_id", id.clone()));
            }
            (
                self.http
                    .get(with_query(endpoint.clone(), &query))
                    .header("X-IDENTITY-HEADER", header.expose()),
                "azure managed identity (identity endpoint)",
            )
        } else {
            query.push(("api-version", "2018-02-01".into()));
            if let Some(id) = &c.client_id {
                query.push(("client_id", id.clone()));
            }
            (
                self.http
                    .get(with_query(c.imds_endpoint.clone(), &query))
                    .header("Metadata", "true"),
                "azure managed identity (IMDS)",
            )
        };
        let answer = http::json(request, what).await?;
        Ok(Zeroizing::new(
            http::string(&answer, "/access_token", what)?.to_string(),
        ))
    }

    /// A stored key id, only if it is a key of the configured vault: the
    /// token is never sent anywhere else.
    fn checked_kid(&self, kid: &str) -> Result<Url, ProviderError> {
        let url = Url::parse(kid)
            .map_err(|_| ProviderError::Rejected(format!("not a Key Vault key id: {kid}")))?;
        let vault = &self.config.vault_url;
        let same_origin = url.scheme() == vault.scheme()
            && url.host_str() == vault.host_str()
            && url.port_or_known_default() == vault.port_or_known_default();
        let segments: Vec<&str> = url.path_segments().map(|s| s.collect()).unwrap_or_default();
        let shaped = segments.len() == 3
            && segments[0] == "keys"
            && segments[1..]
                .iter()
                .all(|s| super::config::path_safe(s, false));
        if !same_origin || !shaped || url.query().is_some() {
            return Err(ProviderError::Rejected(format!(
                "key id {kid} is not a key version in {vault}"
            )));
        }
        Ok(url)
    }
}

/// A configured `AZURE_KEY_VAULT_ALGORITHM` as the algorithm to wrap with.
/// `RSA-OAEP` (SHA-1) is moved to `RSA-OAEP-256`: same key, stronger padding.
fn configured_wrap_alg(configured: &str) -> Result<&'static str, ProviderError> {
    if configured == RSA_OAEP_SHA1 {
        tracing::warn!(
            "AZURE_KEY_VAULT_ALGORITHM=RSA-OAEP (SHA-1) only unwraps older generations; \
             new ones are wrapped with RSA-OAEP-256"
        );
        return Ok(RSA_OAEP_256);
    }
    super::config::AZURE_ALGORITHMS
        .iter()
        .find(|a| **a == configured)
        .copied()
        .ok_or_else(|| {
            ProviderError::Configuration(format!("AZURE_KEY_VAULT_ALGORITHM: {configured}"))
        })
}

/// The wrap algorithm for a Key Vault key type (`kty`), if it can wrap.
fn alg_for_key_type(kty: &str) -> Option<&'static str> {
    match kty {
        "oct" | "oct-HSM" => Some(A256KW),
        "RSA" | "RSA-HSM" => Some(RSA_OAEP_256),
        _ => None,
    }
}

fn with_query(mut url: Url, pairs: &[(&str, String)]) -> Url {
    url.query_pairs_mut()
        .extend_pairs(pairs.iter().map(|(k, v)| (k, v.as_str())));
    url
}

/// The token audience for a vault URL: the vault's host without its own
/// name (`https://x.vault.azure.net` → `https://vault.azure.net`, and the
/// same for Managed HSM and the sovereign clouds).
fn resource_for(vault: &Url) -> String {
    let host = vault.host_str().unwrap_or_default();
    match (vault.host(), host.split_once('.')) {
        (Some(url::Host::Domain(_)), Some((_, parent))) if parent.contains('.') => {
            format!("https://{parent}")
        }
        _ => format!("{}://{host}", vault.scheme()),
    }
}

#[async_trait]
impl KeyWrapper for AzureKeyVault {
    fn backend(&self) -> &'static str {
        "azure-key-vault"
    }

    async fn wrap(&self, key: &[u8], _context: &[u8]) -> Result<WrappedKey, ProviderError> {
        // Neither RSA-OAEP nor AES key wrap takes additional data; the
        // generation is bound by the stored key id.
        let token = self.token().await?;
        let alg = self.wrap_alg(token.as_str()).await?;
        let answer = http::json(
            self.http
                .post(self.key_url(Some("wrapkey"))?)
                .bearer_auth(token.as_str())
                .json(&json!({ "alg": alg, "value": http::b64url(key) })),
            "azure key vault wrapkey",
        )
        .await?;
        let kid = http::string(&answer, "/kid", "azure key vault wrapkey")?;
        self.checked_kid(kid)?;
        let wrapped = http::decode_b64(
            http::string(&answer, "/value", "azure key vault wrapkey")?,
            "azure key vault wrapkey",
        )?;
        Ok(WrappedKey {
            key_ref: format!("{kid}#{alg}"),
            wrapped: wrapped.to_vec(),
        })
    }

    async fn unwrap(
        &self,
        key_ref: &str,
        wrapped: &[u8],
        _context: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        let (kid, alg) = key_ref
            .rsplit_once('#')
            .filter(|(_, alg)| super::config::AZURE_ALGORITHMS.contains(alg))
            .ok_or_else(|| {
                ProviderError::Rejected(format!("not a Key Vault key reference: {key_ref}"))
            })?;
        let mut url = self.checked_kid(kid)?;
        url.path_segments_mut()
            .map_err(|_| ProviderError::Rejected("key id".into()))?
            .push("unwrapkey");
        let token = self.token().await?;
        let answer = http::json(
            self.http
                .post(with_query(url, &[("api-version", API_VERSION.into())]))
                .bearer_auth(token.as_str())
                .json(&json!({ "alg": alg, "value": http::b64url(wrapped) })),
            "azure key vault unwrapkey",
        )
        .await?;
        http::decode_b64(
            http::string(&answer, "/value", "azure key vault unwrapkey")?,
            "azure key vault unwrapkey",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_type_picks_the_wrap_algorithm() {
        assert_eq!(alg_for_key_type("oct-HSM"), Some("A256KW"));
        assert_eq!(alg_for_key_type("oct"), Some("A256KW"));
        assert_eq!(alg_for_key_type("RSA-HSM"), Some("RSA-OAEP-256"));
        assert_eq!(alg_for_key_type("RSA"), Some("RSA-OAEP-256"));
        assert_eq!(alg_for_key_type("EC-HSM"), None);
    }

    #[test]
    fn sha1_oaep_is_never_used_to_wrap() {
        assert_eq!(configured_wrap_alg("RSA-OAEP").unwrap(), "RSA-OAEP-256");
        assert_eq!(configured_wrap_alg("A256KW").unwrap(), "A256KW");
        assert_eq!(configured_wrap_alg("RSA-OAEP-256").unwrap(), "RSA-OAEP-256");
        assert!(configured_wrap_alg("RSA1_5").is_err());
    }

    #[test]
    fn token_audience_follows_the_vault_host() {
        let r = |u: &str| resource_for(&Url::parse(u).unwrap());
        assert_eq!(r("https://ridm.vault.azure.net"), "https://vault.azure.net");
        assert_eq!(
            r("https://ridm.managedhsm.azure.net/"),
            "https://managedhsm.azure.net"
        );
        assert_eq!(r("https://ridm.vault.azure.cn"), "https://vault.azure.cn");
        assert_eq!(r("http://127.0.0.1:9999"), "http://127.0.0.1");
    }
}
