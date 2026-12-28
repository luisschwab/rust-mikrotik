// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/certificate/import`, `/certificate/create-certificate-request`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// Summary row returned by `/certificate/import`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CertificateImportResult {
    /// Certificate records newly added by this import.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub certificates_imported: Option<u32>,
    /// Private-key records newly added by this import.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub private_keys_imported: Option<u32>,
    /// Input files reported as imported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub files_imported: Option<u32>,
    /// Encrypted records that could not be decrypted.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub decryption_failures: Option<u32>,
    /// Private-key records without a corresponding certificate.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub keys_with_no_certificate: Option<u32>,
}

/// Progress row from `/certificate/create-certificate-request`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CertificateRequestProgress {
    /// Position in the finite progress stream.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Spinner or completion text exactly as returned by the release.
    pub progress: Option<String>,
}
