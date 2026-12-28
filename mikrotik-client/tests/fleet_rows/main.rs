// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimized hardware and runtime response fixtures from a physical `RouterOS` fleet.
//!
//! Identifiers and freeform content are synthetic. These tests exercise strict
//! production decoding over the binary API, so an unconsumed field fails the test.

use core::fmt::Debug;
use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_client::ClientBuilder;
use mikrotik_client::Error;
use mikrotik_client::Protocol;
use mikrotik_client::commands::PrintCommand;
use mikrotik_proto2::Tag;
use mikrotik_proto2::codec;
use mikrotik_proto2::codec::Decode;
use mikrotik_proto2::word::Word;
use mikrotik_types::Row;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::BridgeHost;
use mikrotik_types::api::interface::BridgePort;
use mikrotik_types::api::interface::BridgeVlan;
use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::interface::EthernetSwitch;
use mikrotik_types::api::interface::EthernetSwitchPort;
use mikrotik_types::api::interface::EthernetSwitchPortIsolation;
use mikrotik_types::api::interface::InterfaceList;
use mikrotik_types::api::interface::WireGuardPeer;
use mikrotik_types::api::interface::WirelessRegistration;
use mikrotik_types::api::interface::WirelessSecurityProfile;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::DhcpServer;
use mikrotik_types::api::ip::DhcpServerNetwork;
use mikrotik_types::api::ip::DnsCacheEntry;
use mikrotik_types::api::ip::FirewallConnection;
use mikrotik_types::api::ip::FirewallRule;
use mikrotik_types::api::ip::HotspotProfile;
use mikrotik_types::api::ip::IpCloud;
use mikrotik_types::api::ip::IpService;
use mikrotik_types::api::ip::IpsecPolicy;
use mikrotik_types::api::ip::Ipv6Address;
use mikrotik_types::api::ip::Ipv6DhcpClient;
use mikrotik_types::api::ip::Ipv6NeighborDiscovery;
use mikrotik_types::api::ip::Ipv6Route;
use mikrotik_types::api::ip::Neighbor;
use mikrotik_types::api::ip::NeighborDiscoverySettings;
use mikrotik_types::api::ip::Route;
use mikrotik_types::api::ip::Vrf;
use mikrotik_types::api::routing::BgpAdvertisement;
use mikrotik_types::api::routing::BgpConnection;
use mikrotik_types::api::routing::BgpPeer;
use mikrotik_types::api::routing::BgpSession;
use mikrotik_types::api::routing::BgpTemplate;
use mikrotik_types::api::routing::RoutingId;
use mikrotik_types::api::routing::RoutingRoute;
use mikrotik_types::api::routing::RoutingStatsOrigin;
use mikrotik_types::api::routing::RoutingStatsProcess;
use mikrotik_types::api::routing::RoutingStatsStep;
use mikrotik_types::api::routing::RoutingTable;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::api::service::Disk;
use mikrotik_types::api::service::File;
use mikrotik_types::api::service::PppProfile;
use mikrotik_types::api::snmp::SnmpCommunity;
use mikrotik_types::api::system::Health;
use mikrotik_types::api::system::NtpClient;
use mikrotik_types::api::system::NtpServer;
use mikrotik_types::api::system::PackageUpdate;
use mikrotik_types::api::system::Resource;
use mikrotik_types::api::system::ResourceHardware;
use mikrotik_types::api::system::Routerboard;
use mikrotik_types::api::system::RouterboardSettings;
use mikrotik_types::api::system::Scheduler;
use mikrotik_types::api::system::Script;
use mikrotik_types::api::system::ScriptJob;
use mikrotik_types::api::system::Watchdog;
use mikrotik_types::api::tool::BandwidthServerSession;
use mikrotik_types::api::tool::BandwidthTestProtocol;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::api::tool::RomonPort;
use mikrotik_types::api::tool::Sniffer;
use mikrotik_types::api::tool::SnifferPacket;
use mikrotik_types::api::tool::SnifferQuickPacket;
use mikrotik_types::api::tool::SnifferQuickProtocol;
use mikrotik_types::api::tool::TrafficGeneratorStatistics;
use mikrotik_types::api::user::ActiveUser;
use mikrotik_types::api::user::SshKey;
use mikrotik_types::api::user::User;
use mikrotik_types::primitives::BgpOrigin;
use mikrotik_types::primitives::DhcpClientStatus;
use mikrotik_types::primitives::FirewallAddressListName;
use mikrotik_types::primitives::PingHost;
use mikrotik_types::primitives::SnifferDirection;
use mikrotik_types::primitives::SnifferIpv6EndpointFormat;
use mikrotik_types::primitives::routing::BgpTtl;
use mikrotik_types::target::Credentials;
use serde::de::DeserializeOwned;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

async fn read_command_tag(stream: &mut TcpStream) -> Tag {
    let mut data = Vec::new();
    loop {
        let mut buffer = [0; 512];
        let read = stream.read(&mut buffer).await.unwrap();
        assert_ne!(read, 0, "client closed before sending a command");
        data.extend_from_slice(&buffer[..read]);

        let Decode::Complete { value: sentence, .. } = codec::decode_sentence(&data).unwrap() else {
            continue;
        };
        return sentence
            .typed_words()
            .find_map(|word| match word.unwrap() {
                Word::Tag(tag) => Some(tag),
                _ => None,
            })
            .expect("command should contain a tag");
    }
}

fn sentence(words: &[&[u8]]) -> Vec<u8> {
    let mut data = Vec::new();
    for word in words {
        codec::encode_word(word, &mut data);
    }
    codec::encode_terminator(&mut data);
    data
}

async fn send_reply_and_done(stream: &mut TcpStream, attributes: &[Vec<u8>]) {
    let tag = read_command_tag(stream).await;
    let tag_word = format!(".tag={tag}");
    let mut reply_words = vec![b"!re".as_ref(), tag_word.as_bytes()];
    reply_words.extend(attributes.iter().map(Vec::as_slice));

    let mut response = sentence(&reply_words);
    response.extend_from_slice(&sentence(&[b"!done", tag_word.as_bytes()]));
    stream.write_all(&response).await.unwrap();
}

async fn mock_client(attributes: Vec<Vec<u8>>) -> (Client, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let login_tag = read_command_tag(&mut stream).await;
        let tag_word = format!(".tag={login_tag}");
        stream
            .write_all(&sentence(&[b"!done", tag_word.as_bytes()]))
            .await
            .unwrap();
        send_reply_and_done(&mut stream, &attributes).await;
    });
    let config = ClientBuilder::new(
        "127.0.0.1",
        Protocol::Api,
        Credentials {
            username: "admin".to_owned(),
            password: None,
        },
    )
    .with_port(port)
    .with_connect_attempt_timeout(Duration::from_secs(1));
    (Client::connect(config).await.unwrap(), server)
}

/// Replay a response through the same strict client entry point used by crawling.
async fn replay<T: DeserializeOwned + Debug>(path: &str, fields: &[(&str, &str)]) -> T {
    let command = PrintCommand::all()
        .into_iter()
        .find(|command| command.as_path() == path)
        .unwrap();
    let words = fields
        .iter()
        .map(|(key, value)| format!("={key}={value}").into_bytes())
        .collect::<Vec<_>>();
    let (client, server) = mock_client(words).await;
    let mut rows = client.print::<T>(command).await.unwrap();
    server.await.unwrap();
    assert_eq!(rows.len(), 1);
    rows.pop().unwrap()
}

mod addressing;
mod interfaces;
mod routing;
mod runtime;
mod services;
mod sessions;
mod system;
