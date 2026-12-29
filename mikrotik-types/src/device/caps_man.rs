// SPDX-License-Identifier: MIT OR Apache-2.0

//! `CAPsMAN` manager, radio, profile and provisioning data.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::service::CapsManAaa;
use crate::api::service::CapsManAccessList;
use crate::api::service::CapsManChannel;
use crate::api::service::CapsManConfiguration;
use crate::api::service::CapsManDatapath;
use crate::api::service::CapsManInterface;
use crate::api::service::CapsManManager;
use crate::api::service::CapsManManagerInterface;
use crate::api::service::CapsManProvisioning;
use crate::api::service::CapsManRates;
use crate::api::service::CapsManSecurity;

/// Endpoint snapshots collected from the `/caps-man` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CapsManSnapshot {
    /// `/caps-man/aaa/print` rows.
    pub caps_man_aaa: EndpointSnapshot<Vec<CapsManAaa>>,
    /// `/caps-man/access-list/print` rows.
    pub access_list: EndpointSnapshot<Vec<CapsManAccessList>>,
    /// `/caps-man/channel/print` rows.
    pub channels: EndpointSnapshot<Vec<CapsManChannel>>,
    /// `/caps-man/configuration/print` rows.
    pub configurations: EndpointSnapshot<Vec<CapsManConfiguration>>,
    /// `/caps-man/datapath/print` rows.
    pub datapaths: EndpointSnapshot<Vec<CapsManDatapath>>,
    /// `/caps-man/manager/print` rows.
    pub caps_man_managers: EndpointSnapshot<Vec<CapsManManager>>,
    /// `/caps-man/interface/print` controller interface rows.
    #[serde(default)]
    pub interfaces: EndpointSnapshot<Vec<CapsManInterface>>,
    /// `/caps-man/manager/interface/print` rows.
    pub caps_man_manager_interfaces: EndpointSnapshot<Vec<CapsManManagerInterface>>,
    /// `/caps-man/provisioning/print` rows.
    pub provisioning: EndpointSnapshot<Vec<CapsManProvisioning>>,
    /// `/caps-man/rates/print` rows.
    pub rates: EndpointSnapshot<Vec<CapsManRates>>,
    /// `/caps-man/security/print` rows.
    pub security: EndpointSnapshot<Vec<CapsManSecurity>>,
}
