use anyhow::Context as _;
use base64::Engine as _;
use pkcs8::EncodePublicKey as _;
use rand_8::RngCore as _;
use sha2::Digest as _;

use crate::{
    cipherstring::CipherString, error::coded, locked, protocol::ErrorCode,
};

pub struct Client {
    http: reqwest::Client,
    base_url: String,
    device_id: String,
}

pub struct Request {
    private_key: rsa::RsaPrivateKey,
    access_code: zeroize::Zeroizing<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    #[serde(alias = "Id")]
    id: String,
    #[serde(alias = "RequestApproved")]
    request_approved: Option<bool>,
    #[serde(alias = "ResponseDate")]
    response_date: Option<String>,
    #[serde(alias = "Key")]
    key: Option<String>,
    #[serde(alias = "MasterPasswordHash")]
    master_password_hash: Option<String>,
}

impl Client {
    pub(crate) fn new(
        http: reqwest::Client,
        base_url: String,
        device_id: &str,
    ) -> Self {
        Self {
            http,
            base_url,
            device_id: device_id.to_string(),
        }
    }

    pub async fn check_session(
        &self,
        token: &str,
        user_id: &str,
        email: &str,
    ) -> anyhow::Result<()> {
        #[derive(serde::Deserialize)]
        struct Profile {
            #[serde(alias = "Id")]
            id: String,
            #[serde(alias = "Email")]
            email: String,
        }
        let response = self
            .http
            .get(format!("{}/accounts/profile", self.base_url))
            .header("Accept", "application/json")
            .header("Cache-Control", "no-store, no-cache")
            .bearer_auth(token)
            .send()
            .await
            .map_err(network_error)?;
        if matches!(response.status().as_u16(), 401 | 403) {
            return Err(coded(
                ErrorCode::DeviceApprovalSessionInvalid,
                "device unlock requires a valid rbw login",
            ));
        }
        let profile: Profile = read_response(response).await?;
        anyhow::ensure!(
            profile.id == user_id && profile.email.to_lowercase() == email,
            "the server session does not match the cached rbw account"
        );
        Ok(())
    }

    pub async fn start(
        &self,
        request: &Request,
        email: &str,
        public_key: &[u8],
    ) -> anyhow::Result<uuid::Uuid> {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Create<'a> {
            email: &'a str,
            device_identifier: &'a str,
            public_key: String,
            access_code: &'a str,
            r#type: u8,
        }
        #[derive(serde::Deserialize)]
        struct Created {
            #[serde(alias = "Id")]
            id: String,
        }
        let response = self
            .http
            .post(format!("{}/auth-requests", self.base_url))
            .header("Device-Identifier", &self.device_id)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-store, no-cache")
            .json(&Create {
                email,
                device_identifier: &self.device_id,
                public_key: crate::base64::encode(public_key),
                access_code: &request.access_code,
                // AuthenticateAndUnlock, the official Log in with Device request.
                r#type: 0,
            })
            .send()
            .await
            .map_err(network_error)?;
        let created: Created = read_response(response).await?;
        uuid::Uuid::parse_str(&created.id)
            .context("invalid device approval request ID")
    }

    pub async fn poll(
        &self,
        request: &Request,
        id: uuid::Uuid,
    ) -> anyhow::Result<Option<Response>> {
        let response = self
            .http
            .get(format!("{}/auth-requests/{id}/response", self.base_url))
            .header("Device-Identifier", &self.device_id)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-store, no-cache")
            .query(&[("code", request.access_code.as_str())])
            .send()
            .await
            .map_err(network_error)?;
        // Vaultwarden deletes denied requests and returns 400; Bitwarden
        // can report a denial with a response date or hide it behind 404.
        if matches!(response.status().as_u16(), 400 | 404) {
            return Err(coded(
                ErrorCode::DeviceApprovalDenied,
                "device approval was denied or is no longer available",
            ));
        }
        if response.status() == reqwest::StatusCode::GONE {
            return Err(coded(
                ErrorCode::DeviceApprovalExpired,
                "device approval expired",
            ));
        }
        let response: Response = read_response(response).await?;
        anyhow::ensure!(
            uuid::Uuid::parse_str(&response.id).ok() == Some(id),
            "device approval response does not match the request"
        );
        if response.request_approved == Some(true) {
            anyhow::ensure!(
                response.response_date.is_some() && response.key.is_some(),
                "incomplete device approval response"
            );
            Ok(Some(response))
        } else if response.request_approved == Some(false)
            && response.response_date.is_some()
        {
            Err(coded(
                ErrorCode::DeviceApprovalDenied,
                "device approval was denied",
            ))
        } else {
            anyhow::ensure!(
                response.key.is_none()
                    && response.master_password_hash.is_none(),
                "unexpected key in pending device approval response"
            );
            Ok(None)
        }
    }
}

async fn read_response<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
) -> anyhow::Result<T> {
    let status = response.status();
    if !status.is_success() {
        let message = if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            "device approval is rate limited; try again later"
        } else {
            "the server rejected the device approval operation"
        };
        return Err(coded(
            ErrorCode::Server {
                status: Some(status.as_u16()),
            },
            message,
        ));
    }
    // Never propagate server bodies or reqwest errors with secret URLs.
    response.json().await.map_err(|error| {
        if error.is_decode() {
            anyhow::anyhow!("invalid device approval response")
        } else {
            network_error(error)
        }
    })
}

fn network_error(_: reqwest::Error) -> anyhow::Error {
    coded(
        ErrorCode::Network,
        "could not reach the device approval server",
    )
}

impl Request {
    pub fn new() -> anyhow::Result<Self> {
        let mut rng = rand_8::rngs::OsRng;
        let private_key = rsa::RsaPrivateKey::new(&mut rng, 2048)
            .context("could not generate a device approval key")?;
        let mut bytes = zeroize::Zeroizing::new([0_u8; 18]);
        rng.try_fill_bytes(bytes.as_mut())
            .context("could not generate a device approval code")?;
        let access_code = zeroize::Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(bytes.as_ref()),
        );
        Ok(Self {
            private_key,
            access_code,
        })
    }

    pub fn public_key(&self) -> anyhow::Result<pkcs8::der::Document> {
        self.private_key
            .to_public_key()
            .to_public_key_der()
            .context("could not encode the device approval public key")
    }

    pub fn recover_user_key(
        &self,
        response: &Response,
        protected_key: &str,
    ) -> anyhow::Result<locked::Keys> {
        let key = response
            .key
            .as_deref()
            .context("missing device approval key")?;
        let bytes = self.decrypt_key(key)?;
        let mut key = locked::Vec::new();
        if let Some(hash) = response.master_password_hash.as_deref() {
            // Older approvers sent the unstretched master key plus the
            // encrypted login hash. The latter is never used to log in here.
            anyhow::ensure!(
                bytes.len() == 32,
                "unsupported device approval master key"
            );
            drop(self.decrypt_key(hash)?);
            key.extend(bytes.iter().copied());
            key.extend([0; 32].into_iter());
            crate::identity::stretch_master_key(&mut key)?;
            key = CipherString::new(protected_key)?
                .decrypt_locked_symmetric(&locked::Keys::new(key))?;
            let len = crate::cipherstring::pkcs7_unpad(key.data())
                .context("invalid wrapped device approval key")?
                .len();
            key.truncate(len);
        } else {
            key.extend(bytes.iter().copied());
        }
        // a V2 account's user key is a padded COSE key
        if key.data().len() > 64 {
            return Err(
                crate::error::Error::UnsupportedAccountEncryption.into()
            );
        }
        anyhow::ensure!(
            key.data().len() == 64,
            "unsupported device approval user key"
        );
        Ok(locked::Keys::new(key))
    }

    fn decrypt_key(
        &self,
        value: &str,
    ) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
        let (kind, value) = value
            .split_once('.')
            .context("invalid device approval cipherstring")?;
        let padding = match kind {
            "3" => rsa::Oaep::new::<sha2::Sha256>(),
            "4" => rsa::Oaep::new::<sha1::Sha1>(),
            _ => anyhow::bail!("unsupported device approval cipherstring"),
        };
        let bytes = crate::base64::decode(value).map_err(|_| {
            anyhow::anyhow!("invalid device approval ciphertext")
        })?;
        self.private_key
            .decrypt_blinded(&mut rand_8::rngs::OsRng, padding, &bytes)
            .map(zeroize::Zeroizing::new)
            .map_err(|_| {
                anyhow::anyhow!(
                    "could not decrypt device approval ciphertext"
                )
            })
    }
}

pub fn fingerprint(email: &str, public_key: &[u8]) -> anyhow::Result<String> {
    let mut hash = [0; 32];
    let public_key_hash = sha2::Sha256::digest(public_key);
    hkdf::Hkdf::<sha2::Sha256>::from_prk(&public_key_hash)
        .expect("SHA-256 output is a valid HKDF-SHA256 PRK")
        .expand(email.to_lowercase().as_bytes(), &mut hash)
        .map_err(|_| {
            anyhow::anyhow!("could not derive device approval fingerprint")
        })?;
    let words = &crate::wordlist::EFF_LONG;
    let radix = 7776_u128;
    // Only the five least significant base-7776 digits of the big-endian hash are used.
    let modulus = radix.pow(5);
    let mut number = hash
        .into_iter()
        .fold(0, |n, byte| (n * 256 + u128::from(byte)) % modulus);
    let phrase: [_; 5] = std::array::from_fn(|_| {
        let word = words[usize::try_from(number % radix).unwrap()];
        number /= radix;
        word
    });
    Ok(phrase.join("-"))
}

#[cfg(test)]
mod tests;
