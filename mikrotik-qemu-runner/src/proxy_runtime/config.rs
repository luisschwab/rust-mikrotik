// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve listeners around reuse of the owned guest HTTP forward.

use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_types::api::ip::IpProxy;
use mikrotik_types::api::ip::IpService;
use mikrotik_types::api::ip::ProxyConnection;
use mikrotik_types::api::ip::Socks;
use mikrotik_types::api::ip::SocksConnection;

use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::read;

/// Only settings touched by this fixture are retained.
pub(super) struct Saved {
    /// Constructor-independent ID of the existing WWW listener.
    http_id: String,
    /// Complete static WWW row for independent field-preservation checks.
    http_original: IpService,
    /// Actual service row fields, retained without values.
    pub(super) service_fields: BTreeSet<String>,
    /// Original WWW disabled state.
    http_disabled: bool,
    /// Complete typed proxy settings used for restoration readback.
    proxy: Vec<IpProxy>,
    /// Complete typed SOCKS settings used for restoration readback.
    socks: Vec<Socks>,
}

impl Saved {
    /// Reject active or incomplete original state before changing any listener.
    pub(super) async fn read(client: &Client, router: &str) -> Result<Self> {
        let (proxy, _) = read::<IpProxy>(client, "/ip/proxy/print").await?;
        let (socks, _) = read::<Socks>(client, "/ip/socks/print").await?;
        let (services, service_fields) = read::<IpService>(client, "/ip/service/print").await?;
        let http = services.iter().find(|row| row.name.as_deref() == Some("www"));
        let Some((http_id, http_disabled)) = http.and_then(|row| row.id.as_ref().zip(row.disabled)) else {
            return Err(assertion(
                router,
                "/ip/service/print",
                "HTTP listener state is incomplete",
            ));
        };
        if proxy.len() != 1
            || socks.len() != 1
            || proxy[0].port.is_none()
            || proxy[0].enabled != Some(false)
            || socks[0].connection_idle_timeout.is_none()
            || socks[0].port.is_none()
            || socks[0].enabled != Some(false)
            || !read::<ProxyConnection>(client, "/ip/proxy/connections/print")
                .await?
                .0
                .is_empty()
            || !read::<SocksConnection>(client, "/ip/socks/connections/print")
                .await?
                .0
                .is_empty()
        {
            return Err(assertion(
                router,
                "/ip/proxy/print",
                "fixture requires inactive complete proxy listeners",
            ));
        }
        Ok(Self {
            http_id: http_id.to_string(),
            http_original: http
                .cloned()
                .ok_or_else(|| assertion(router, "/ip/service/print", "HTTP row disappeared"))?,
            service_fields,
            http_disabled,
            proxy,
            socks,
        })
    }

    /// API traffic uses a separate forward and survives disabling WWW.
    pub(super) async fn disable_http(&self, client: &Client) -> Result<()> {
        call(
            client,
            "/ip/service/set",
            &[("numbers", Some(&self.http_id)), ("disabled", Some("yes"))],
        )
        .await?;
        self.verify_http(client, true).await?;
        call(client, "/ip/service/enable", &[("numbers", Some(&self.http_id))]).await?;
        self.verify_http(client, false).await?;
        call(client, "/ip/service/disable", &[("numbers", Some(&self.http_id))]).await?;
        self.verify_http(client, true).await
    }

    /// Each transition changes only the disabled state of the selected static listener.
    async fn verify_http(&self, client: &Client, disabled: bool) -> Result<()> {
        let (services, _) = read::<IpService>(client, "/ip/service/print").await?;
        let mut expected = self.http_original.clone();
        expected.disabled = Some(disabled);
        // Captured paused listeners are marked invalid; enable clears that runtime flag.
        if expected.invalid.is_some() {
            expected.invalid = Some(disabled);
        }
        if !services.contains(&expected) {
            return Err(assertion(
                "owned-proxy",
                "/ip/service/print",
                "HTTP service transition changed unrelated fields or missed its disabled state",
            ));
        }
        Ok(())
    }

    /// Restore both listeners and check complete typed settings against their originals.
    pub(super) async fn restore(&self, client: &Client, router: &str) -> Result<()> {
        let proxy_port = self.proxy[0].port.map(|value| value.to_string());
        let socks_idle = self.socks[0].connection_idle_timeout.map(|value| value.to_string());
        let socks_port = self.socks[0].port.map(|value| value.to_string());
        call(
            client,
            "/ip/proxy/set",
            &[("enabled", Some("no")), ("port", proxy_port.as_deref())],
        )
        .await?;
        call(
            client,
            "/ip/socks/set",
            &[
                ("enabled", Some("no")),
                ("port", socks_port.as_deref()),
                ("connection-idle-timeout", socks_idle.as_deref()),
            ],
        )
        .await?;
        call(
            client,
            "/ip/service/set",
            &[
                ("numbers", Some(&self.http_id)),
                ("disabled", Some(if self.http_disabled { "yes" } else { "no" })),
            ],
        )
        .await?;
        if read::<IpProxy>(client, "/ip/proxy/print").await?.0 != self.proxy
            || read::<Socks>(client, "/ip/socks/print").await?.0 != self.socks
        {
            return Err(assertion(
                router,
                "/ip/proxy/print",
                "original listener settings were not restored",
            ));
        }
        let (services, _) = read::<IpService>(client, "/ip/service/print").await?;
        if !services.iter().any(|row| {
            row.id.as_ref().is_some_and(|id| id.to_string() == self.http_id) && row.disabled == Some(self.http_disabled)
        }) {
            return Err(assertion(
                router,
                "/ip/service/print",
                "original HTTP enabled state was not restored",
            ));
        }
        Ok(())
    }
}
