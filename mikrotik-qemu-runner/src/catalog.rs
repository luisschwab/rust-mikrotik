// SPDX-License-Identifier: MIT OR Apache-2.0

//! `RouterOS` CHR version catalog and image URL helpers.

use core::result::Result as CoreResult;
use core::str::FromStr;
use std::env;

use serde::Deserialize;
use serde::Deserializer;

use crate::error::Error;
use crate::error::Result;

/// CHR image architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChrArch {
    /// `x86_64` CHR image.
    X86_64,
    /// `aarch64` CHR image.
    Aarch64,
}

impl ChrArch {
    /// Return the native host architecture as a CHR image architecture.
    pub(crate) fn host() -> Result<Self> {
        if cfg!(target_arch = "x86_64") {
            Ok(Self::X86_64)
        } else if cfg!(target_arch = "aarch64") {
            Ok(Self::Aarch64)
        } else {
            Err(Error::Tool(format!(
                "unsupported host architecture `{}` for CHR QEMU runner",
                env::consts::ARCH
            )))
        }
    }
}

/// A stable or long-term `RouterOS` release channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterOsChannel {
    /// Stable release channel.
    Stable,
    /// Long-term release channel.
    LongTerm,
}

/// One `RouterOS` version supported by the QEMU runner CHR catalog.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum RouterOsVersion {
    /// `RouterOS` 7.25.3.
    V7_25_3,
    /// `RouterOS` 7.25.2.
    V7_25_2,
    /// `RouterOS` 7.25.1.
    V7_25_1,
    /// `RouterOS` 7.25.
    V7_25,
    /// `RouterOS` 7.24.8.
    V7_24_8,
    /// `RouterOS` 7.24.7.
    V7_24_7,
    /// `RouterOS` 7.24.6.
    V7_24_6,
    /// `RouterOS` 7.24.5.
    V7_24_5,
    /// `RouterOS` 7.24.2.
    #[default]
    V7_24_2,
    /// `RouterOS` 7.24.1.
    V7_24_1,
    /// `RouterOS` 7.24.
    V7_24,
    /// `RouterOS` 7.23.8.
    V7_23_8,
    /// `RouterOS` 7.23.7.
    V7_23_7,
    /// `RouterOS` 7.23.5.
    V7_23_5,
    /// `RouterOS` 7.23.4.
    V7_23_4,
    /// `RouterOS` 7.23.3.
    V7_23_3,
    /// `RouterOS` 7.23.2.
    V7_23_2,
    /// `RouterOS` 7.23.1.
    V7_23_1,
    /// `RouterOS` 7.23.
    V7_23,
    /// `RouterOS` 7.22.3.
    V7_22_3,
    /// `RouterOS` 7.22.2.
    V7_22_2,
    /// `RouterOS` 7.22.1.
    V7_22_1,
    /// `RouterOS` 7.21.5.
    V7_21_5,
    /// `RouterOS` 7.21.4.
    V7_21_4,
    /// `RouterOS` 7.20.8.
    V7_20_8,
    /// `RouterOS` 7.20.7.
    V7_20_7,
    /// `RouterOS` 6.49.24.
    V6_49_24,
    /// `RouterOS` 6.49.23.
    V6_49_23,
    /// `RouterOS` 6.49.22.
    V6_49_22,
    /// `RouterOS` 6.49.21.
    V6_49_21,
    /// `RouterOS` 6.49.20.
    V6_49_20,
    /// `RouterOS` 6.49.19.
    V6_49_19,
    /// `RouterOS` 6.49.18.
    V6_49_18,
    /// `RouterOS` 6.49.17.
    V6_49_17,
    /// `RouterOS` 6.49.16.
    V6_49_16,
    /// `RouterOS` 6.49.15.
    V6_49_15,
    /// `RouterOS` 6.49.13.
    V6_49_13,
    /// `RouterOS` 6.49.10.
    V6_49_10,
}

impl RouterOsVersion {
    /// Return the `RouterOS` version string as used by `download.mikrotik.com`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V7_25_3 => "7.25.3",
            Self::V7_25_2 => "7.25.2",
            Self::V7_25_1 => "7.25.1",
            Self::V7_25 => "7.25",
            Self::V7_24_8 => "7.24.8",
            Self::V7_24_7 => "7.24.7",
            Self::V7_24_6 => "7.24.6",
            Self::V7_24_5 => "7.24.5",
            Self::V7_24_2 => "7.24.2",
            Self::V7_24_1 => "7.24.1",
            Self::V7_24 => "7.24",
            Self::V7_23_8 => "7.23.8",
            Self::V7_23_7 => "7.23.7",
            Self::V7_23_5 => "7.23.5",
            Self::V7_23_4 => "7.23.4",
            Self::V7_23_3 => "7.23.3",
            Self::V7_23_2 => "7.23.2",
            Self::V7_23_1 => "7.23.1",
            Self::V7_23 => "7.23",
            Self::V7_22_3 => "7.22.3",
            Self::V7_22_2 => "7.22.2",
            Self::V7_22_1 => "7.22.1",
            Self::V7_21_5 => "7.21.5",
            Self::V7_21_4 => "7.21.4",
            Self::V7_20_8 => "7.20.8",
            Self::V7_20_7 => "7.20.7",
            Self::V6_49_24 => "6.49.24",
            Self::V6_49_23 => "6.49.23",
            Self::V6_49_22 => "6.49.22",
            Self::V6_49_21 => "6.49.21",
            Self::V6_49_20 => "6.49.20",
            Self::V6_49_19 => "6.49.19",
            Self::V6_49_18 => "6.49.18",
            Self::V6_49_17 => "6.49.17",
            Self::V6_49_16 => "6.49.16",
            Self::V6_49_15 => "6.49.15",
            Self::V6_49_13 => "6.49.13",
            Self::V6_49_10 => "6.49.10",
        }
    }

    /// Return stable and/or long-term channels this version belongs to.
    pub const fn channels(self) -> &'static [RouterOsChannel] {
        match self {
            Self::V7_25_3
            | Self::V7_25_2
            | Self::V7_25_1
            | Self::V7_25
            | Self::V7_24_5
            | Self::V7_24_2
            | Self::V7_24_1
            | Self::V7_24
            | Self::V7_23_3
            | Self::V7_23_2
            | Self::V7_23_1
            | Self::V7_23
            | Self::V7_22_3
            | Self::V7_22_2
            | Self::V7_22_1 => &[RouterOsChannel::Stable],
            Self::V7_24_8
            | Self::V7_24_7
            | Self::V7_24_6
            | Self::V7_23_8
            | Self::V7_23_7
            | Self::V7_23_5
            | Self::V7_23_4
            | Self::V7_21_5
            | Self::V7_21_4
            | Self::V7_20_8
            | Self::V7_20_7 => &[RouterOsChannel::LongTerm],
            Self::V6_49_24
            | Self::V6_49_23
            | Self::V6_49_22
            | Self::V6_49_21
            | Self::V6_49_20
            | Self::V6_49_19
            | Self::V6_49_18 => &[RouterOsChannel::Stable, RouterOsChannel::LongTerm],
            Self::V6_49_17 | Self::V6_49_16 | Self::V6_49_15 => &[RouterOsChannel::Stable],
            Self::V6_49_13 | Self::V6_49_10 => &[RouterOsChannel::LongTerm],
        }
    }

    /// Return CHR image architectures available for this version.
    pub const fn image_arches(self) -> &'static [ChrArch] {
        match self {
            Self::V7_25_3
            | Self::V7_25_2
            | Self::V7_25_1
            | Self::V7_25
            | Self::V7_24_8
            | Self::V7_24_7
            | Self::V7_24_6
            | Self::V7_24_5
            | Self::V7_24_2
            | Self::V7_24_1
            | Self::V7_24
            | Self::V7_23_8
            | Self::V7_23_7
            | Self::V7_23_5
            | Self::V7_23_4
            | Self::V7_23_3
            | Self::V7_23_2
            | Self::V7_23_1
            | Self::V7_23
            | Self::V7_22_3
            | Self::V7_22_2
            | Self::V7_22_1
            | Self::V7_21_5
            | Self::V7_21_4
            | Self::V7_20_8
            | Self::V7_20_7 => &[ChrArch::X86_64, ChrArch::Aarch64],
            Self::V6_49_24
            | Self::V6_49_23
            | Self::V6_49_22
            | Self::V6_49_21
            | Self::V6_49_20
            | Self::V6_49_19
            | Self::V6_49_18
            | Self::V6_49_17
            | Self::V6_49_16
            | Self::V6_49_15
            | Self::V6_49_13
            | Self::V6_49_10 => &[ChrArch::X86_64],
        }
    }
}

impl FromStr for RouterOsVersion {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        ROUTEROS_VERSIONS
            .iter()
            .copied()
            .find(|version| version.as_str() == value)
            .ok_or_else(|| Error::Config(format!("unknown RouterOS version `{value}`")))
    }
}

impl<'de> Deserialize<'de> for RouterOsVersion {
    fn deserialize<D>(deserializer: D) -> CoreResult<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

/// Default `RouterOS` version for new [`crate::MikrotikDConfig`] values.
pub const DEFAULT_ROUTEROS_VERSION: RouterOsVersion = RouterOsVersion::V7_24_2;

/// Stable and long-term CHR versions shown by `MikroTik`'s CHR download page.
pub const ROUTEROS_VERSIONS: &[RouterOsVersion] = &[
    RouterOsVersion::V7_25_3,
    RouterOsVersion::V7_25_2,
    RouterOsVersion::V7_25_1,
    RouterOsVersion::V7_25,
    RouterOsVersion::V7_24_8,
    RouterOsVersion::V7_24_7,
    RouterOsVersion::V7_24_6,
    RouterOsVersion::V7_24_5,
    RouterOsVersion::V7_24_2,
    RouterOsVersion::V7_24_1,
    RouterOsVersion::V7_24,
    RouterOsVersion::V7_23_8,
    RouterOsVersion::V7_23_7,
    RouterOsVersion::V7_23_5,
    RouterOsVersion::V7_23_4,
    RouterOsVersion::V7_23_3,
    RouterOsVersion::V7_23_2,
    RouterOsVersion::V7_23_1,
    RouterOsVersion::V7_23,
    RouterOsVersion::V7_22_3,
    RouterOsVersion::V7_22_2,
    RouterOsVersion::V7_22_1,
    RouterOsVersion::V7_21_5,
    RouterOsVersion::V7_21_4,
    RouterOsVersion::V7_20_8,
    RouterOsVersion::V7_20_7,
    RouterOsVersion::V6_49_24,
    RouterOsVersion::V6_49_23,
    RouterOsVersion::V6_49_22,
    RouterOsVersion::V6_49_21,
    RouterOsVersion::V6_49_20,
    RouterOsVersion::V6_49_19,
    RouterOsVersion::V6_49_18,
    RouterOsVersion::V6_49_17,
    RouterOsVersion::V6_49_16,
    RouterOsVersion::V6_49_15,
    RouterOsVersion::V6_49_13,
    RouterOsVersion::V6_49_10,
];

/// Choose a guest image architecture for a `RouterOS` version on this host.
pub(crate) fn guest_arch(host_arch: ChrArch, version: RouterOsVersion) -> Result<ChrArch> {
    if version.image_arches().contains(&host_arch) {
        return Ok(host_arch);
    }
    version.image_arches().first().copied().ok_or_else(|| {
        Error::Config(format!(
            "RouterOS version {} has no CHR image architectures configured",
            version.as_str()
        ))
    })
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct VersionConfig {
        version: RouterOsVersion,
    }

    #[test]
    fn catalog_versions_round_trip_and_expose_channels_and_architectures() {
        assert_eq!(RouterOsVersion::default(), DEFAULT_ROUTEROS_VERSION);
        assert_eq!(ROUTEROS_VERSIONS.len(), 38);
        for version in ROUTEROS_VERSIONS {
            assert_eq!(version.as_str().parse::<RouterOsVersion>().unwrap(), *version);
            assert!(!version.channels().is_empty());
            assert!(version.image_arches().contains(&ChrArch::X86_64));
            if version.as_str().starts_with("7.") {
                assert!(version.image_arches().contains(&ChrArch::Aarch64));
            } else {
                assert_eq!(version.image_arches(), &[ChrArch::X86_64]);
            }
        }

        assert_eq!(RouterOsVersion::V7_25_3.channels(), &[RouterOsChannel::Stable]);
        assert_eq!(RouterOsVersion::V7_24_8.channels(), &[RouterOsChannel::LongTerm]);
        assert_eq!(
            RouterOsVersion::V6_49_24.channels(),
            &[RouterOsChannel::Stable, RouterOsChannel::LongTerm]
        );
        assert!("1.2.3".parse::<RouterOsVersion>().is_err());
    }

    #[test]
    fn version_deserialization_uses_the_catalog_parser() {
        let parsed: VersionConfig = toml::from_str("version = \"7.24.5\"").unwrap();
        assert_eq!(parsed.version, RouterOsVersion::V7_24_5);
        assert!(toml::from_str::<VersionConfig>("version = \"1.2.3\"").is_err());
    }

    #[test]
    fn guest_arch_prefers_native_images_and_falls_back_for_routeros_six() {
        assert_eq!(
            guest_arch(ChrArch::X86_64, RouterOsVersion::V7_24_2).unwrap(),
            ChrArch::X86_64
        );
        assert_eq!(
            guest_arch(ChrArch::Aarch64, RouterOsVersion::V7_24_2).unwrap(),
            ChrArch::Aarch64
        );
        assert_eq!(
            guest_arch(ChrArch::Aarch64, RouterOsVersion::V6_49_21).unwrap(),
            ChrArch::X86_64
        );
    }

    #[test]
    fn host_architecture_maps_to_a_supported_chr_architecture() {
        let host = ChrArch::host().unwrap();
        assert!(matches!(host, ChrArch::X86_64 | ChrArch::Aarch64));
    }
}
