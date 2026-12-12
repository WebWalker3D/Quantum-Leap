// SPDX-License-Identifier: CPAL-1.0
//
// The contents of this file are subject to the Common Public Attribution License Version 1.0
// (the “License”); you may not use this file except in compliance with the License. You may
// obtain a copy of the License at https://opensource.org/license/CPAL-1.0. The License is
// based on the Mozilla Public License Version 1.1 but Sections 14 and 15 have been added to
// cover use of software over a computer network and provide for limited attribution for the
// Original Developer. In addition, Exhibit A has been modified to be consistent with Exhibit
// B.
// Software distributed under the License is distributed on an “AS IS” basis, WITHOUT WARRANTY
// OF ANY KIND, either express or implied. See the License for the specific language governing
// rights and limitations under the License.
// The Original Code is Quantum Leap.
// The Original Developer is the Initial Developer.
// The Initial Developer of the Original Code is Blaine Bouvier. All portions of the code
// written by Blaine Bouvier are Copyright (c) 2026 Blaine Bouvier. All Rights Reserved.
// Contributor: none designated in this notice.

//! Strict, bounded QLdns/1 records shared by the network and local IPC.

use super::invalid;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
};

pub const MAX_REQUEST: usize = 4096;
pub const MAX_RESPONSE: usize = 32768;
pub const MAX_ZONE: usize = 2 * 1024 * 1024;

pub fn canonical_name(input: &str) -> io::Result<String> {
    if !input.is_ascii() || input.is_empty() {
        return Err(invalid(
            "name must be ASCII; use an IDNA A-label for international names",
        ));
    }
    let name = input
        .strip_suffix('.')
        .unwrap_or(input)
        .to_ascii_lowercase();
    if name.is_empty()
        || name.len() > 253
        || !name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(invalid("invalid QL name"));
    }
    Ok(name)
}

/// Return the canonical logical authority only; paths and queries never reach DNS.
pub fn authority(input: &str) -> io::Result<String> {
    if input.len() > 8192
        || input
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
    {
        return Err(invalid("invalid QL URL or authority"));
    }
    let raw = if let Some(uri) = input.strip_prefix("ql://") {
        uri.split(['/', '?', '#']).next().unwrap_or_default()
    } else {
        if input.contains('/') || input.contains('?') || input.contains('#') {
            return Err(invalid("expected ql:// URL or a name[:port]"));
        }
        input
    };
    if raw.contains('@') || raw.contains('%') || raw.contains('[') || raw.contains(']') {
        return Err(invalid(
            "userinfo, escapes and literal IPv6 authorities are unsupported",
        ));
    }
    let (host, port) = if let Some((host, port)) = raw.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid("invalid authority port"));
        }
        (
            host,
            port.parse::<u16>()
                .map_err(|_| invalid("invalid authority port"))?,
        )
    } else {
        (raw, 443)
    };
    if port == 0 {
        return Err(invalid("authority port must be nonzero"));
    }
    Ok(format!("{}:{port}", canonical_name(host)?))
}

pub fn numeric_endpoint(value: &str) -> io::Result<SocketAddr> {
    let address: SocketAddr = value
        .parse()
        .map_err(|_| invalid("endpoint must be a numeric IP:port (bracket IPv6)"))?;
    if address.port() == 0 || !crate::carrier::usable_ip(address.ip(), false) {
        return Err(invalid("unusable endpoint"));
    }
    Ok(address)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub address: String,
    pub port: u16,
}

impl Endpoint {
    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        let ip: IpAddr = self
            .address
            .parse()
            .map_err(|_| invalid("record address must be numeric"))?;
        if self.port == 0 || !crate::carrier::usable_ip(ip, false) {
            return Err(invalid("unusable record endpoint"));
        }
        Ok(SocketAddr::new(ip, self.port))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub service: String,
    pub scope_id: String,
    pub max_body: u32,
    pub max_active: u8,
    pub deadline_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub authority: String,
    pub ttl: u32,
    pub record_revision: u64,
    pub endpoints: Vec<Endpoint>,
    pub crypto_suite: u8,
    pub server_public_key: String,
    pub profile: Profile,
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Record {
    pub fn validate(&self) -> io::Result<()> {
        if authority(&self.authority)? != self.authority
            || !(1..=3600).contains(&self.ttl)
            || self.record_revision == 0
        {
            return Err(invalid(
                "record requires canonical authority, ttl 1..3600 and positive revision",
            ));
        }
        if self.endpoints.is_empty() || self.endpoints.len() > 8 || self.crypto_suite != 2 {
            return Err(invalid("record requires 1..8 endpoints and crypto_suite 2"));
        }
        let mut endpoints = HashSet::new();
        for endpoint in &self.endpoints {
            if !endpoints.insert(endpoint.socket_addr()?) {
                return Err(invalid("duplicate endpoint"));
            }
        }
        let key = STANDARD
            .decode(&self.server_public_key)
            .map_err(|_| invalid("invalid server public key base64"))?;
        crate::crypto::pin(&key)?;
        if STANDARD.encode(&key) != self.server_public_key {
            return Err(invalid("noncanonical public key base64"));
        }
        crate::crypto::service_id(&self.profile.service)?;
        if !hex(&self.profile.scope_id, 64)
            || !(1..=16_777_216).contains(&self.profile.max_body)
            || !(1..=16).contains(&self.profile.max_active)
            || !(1..=300_000).contains(&self.profile.deadline_ms)
        {
            return Err(invalid("invalid QLH1 profile scope or limits"));
        }
        if serde_json::to_vec(self).map_err(io::Error::other)?.len() > MAX_RESPONSE - 1024 {
            return Err(invalid("record exceeds response limit"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u8,
    pub id: String,
    pub authority: String,
}

impl Request {
    pub fn new(input: &str) -> io::Result<Self> {
        Ok(Self {
            version: 1,
            id: format!("{:032x}", u128::from_be_bytes(crate::random::<16>()?)),
            authority: authority(input)?,
        })
    }
    pub fn validate(&self) -> io::Result<()> {
        if self.version != 1 || !hex(&self.id, 32) || authority(&self.authority)? != self.authority
        {
            return Err(invalid(
                "invalid QLDNS/1 request: version, ID or canonical authority",
            ));
        }
        Ok(())
    }
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_REQUEST {
            return Err(invalid("request too large"));
        }
        let request: Self =
            serde_json::from_slice(bytes).map_err(|_| invalid("invalid request JSON"))?;
        request.validate()?;
        Ok(request)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Ok,
    Nxdomain,
    Refused,
    Servfail,
    InvalidRequest,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub version: u8,
    pub id: String,
    pub status: Status,
    pub authority: String,
    pub ttl: u32,
    pub serial: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<Record>,
}

impl Response {
    pub fn error(request: &Request, status: Status) -> Self {
        Self {
            version: 1,
            id: request.id.clone(),
            status,
            authority: request.authority.clone(),
            ttl: 0,
            serial: 0,
            record: None,
        }
    }
    pub fn decode(bytes: &[u8], request: &Request) -> io::Result<Self> {
        if bytes.len() > MAX_RESPONSE {
            return Err(invalid("response too large"));
        }
        let response: Self =
            serde_json::from_slice(bytes).map_err(|_| invalid("invalid response JSON"))?;
        response.validate(request)?;
        Ok(response)
    }
    pub fn validate(&self, request: &Request) -> io::Result<()> {
        if self.version != 1 || self.id != request.id || self.authority != request.authority {
            return Err(invalid("QLdns response binding mismatch"));
        }
        match self.status {
            Status::Ok => {
                let record = self
                    .record
                    .as_ref()
                    .ok_or_else(|| invalid("answer has no record"))?;
                record.validate()?;
                if record.authority != request.authority
                    || self.serial == 0
                    || self.ttl == 0
                    || self.ttl > record.ttl
                {
                    return Err(invalid("invalid answer authority, serial or TTL"));
                }
            }
            Status::Nxdomain => {
                if self.record.is_some() || self.serial == 0 || !(1..=300).contains(&self.ttl) {
                    return Err(invalid("invalid negative response"));
                }
            }
            _ => {
                if self.record.is_some() || self.ttl != 0 {
                    return Err(invalid("error must not carry cacheable records"));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    pub version: u8,
    pub serial: u64,
    pub zones: Vec<String>,
    pub negative_ttl: u32,
    pub records: Vec<Record>,
}

impl Zone {
    pub fn validate(&self) -> io::Result<()> {
        if self.version != 1
            || self.serial == 0
            || self.zones.is_empty()
            || self.zones.len() > 128
            || self.records.len() > 4096
            || !(1..=300).contains(&self.negative_ttl)
        {
            return Err(invalid(
                "invalid zone version, serial, size or negative TTL",
            ));
        }
        let mut zones = HashSet::new();
        for zone in &self.zones {
            if canonical_name(zone)? != *zone || !zones.insert(zone) {
                return Err(invalid("zone names must be canonical and unique"));
            }
        }
        let mut names = HashSet::new();
        for record in &self.records {
            record.validate()?;
            if !names.insert(&record.authority) || !self.contains(&record.authority) {
                return Err(invalid(
                    "duplicate record or record outside authoritative zones",
                ));
            }
        }
        Ok(())
    }
    pub fn contains(&self, authority: &str) -> bool {
        let host = authority.split(':').next().unwrap_or_default();
        self.zones.iter().any(|zone| {
            host == zone
                || host
                    .strip_suffix(zone)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
    }
    pub fn resolve(&self, request: &Request) -> Response {
        if !self.contains(&request.authority) {
            return Response::error(request, Status::Refused);
        }
        let record = self
            .records
            .iter()
            .find(|r| r.authority == request.authority)
            .cloned();
        Response {
            version: 1,
            id: request.id.clone(),
            status: if record.is_some() {
                Status::Ok
            } else {
                Status::Nxdomain
            },
            authority: request.authority.clone(),
            ttl: record.as_ref().map_or(self.negative_ttl, |r| r.ttl),
            serial: self.serial,
            record,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(crate) fn record() -> Record {
        let identity = crate::crypto::identity(&[17; 32]).unwrap();
        Record {
            authority: "demo.ql:443".into(),
            ttl: 60,
            record_revision: 1,
            endpoints: vec![Endpoint {
                address: "127.0.0.1".into(),
                port: 49444,
            }],
            crypto_suite: 2,
            server_public_key: STANDARD.encode(crate::crypto::public_key(&identity)),
            profile: Profile {
                service: "qcs/site/v1".into(),
                scope_id: "ab".repeat(32),
                max_body: 8_388_608,
                max_active: 4,
                deadline_ms: 30_000,
            },
        }
    }
    #[test]
    fn parses_url_without_leaking_path() {
        assert_eq!(
            authority("ql://DEMO.ql./private?q=secret#x").unwrap(),
            "demo.ql:443"
        );
        assert_eq!(authority("demo.ql:00443").unwrap(), "demo.ql:443");
        for value in [
            "https://demo.ql",
            "ql://u@demo.ql/",
            "ql://demo.ql:0/",
            "ql://demo.ql:65536/",
            "ql://demo..ql",
            "ql://-bad.ql",
            "ql://demo.ql\\evil",
            "ql://demo.ql%00",
            "ql://[::1]/",
            "ql://demo.ql\n",
        ] {
            assert!(authority(value).is_err(), "{value}");
        }
    }
    #[test]
    fn zone_scope_and_record_validation() {
        let mut zone = Zone {
            version: 1,
            serial: 1,
            zones: vec!["ql".into()],
            negative_ttl: 30,
            records: vec![record()],
        };
        zone.validate().unwrap();
        assert!(zone.contains("demo.ql:443"));
        assert!(!zone.contains("evilql:443"));
        let request = Request::new("demo.ql").unwrap();
        zone.resolve(&request).validate(&request).unwrap();
        assert_eq!(
            zone.resolve(&Request::new("missing.ql").unwrap()).status,
            Status::Nxdomain
        );
        assert_eq!(
            zone.resolve(&Request::new("other.test").unwrap()).status,
            Status::Refused
        );
        zone.records[0].crypto_suite = 1;
        assert!(zone.validate().is_err());
    }
    #[test]
    fn answer_binding_expiry_and_profile_fail_closed() {
        let request = Request::new("demo.ql").unwrap();
        let mut response = Response {
            version: 1,
            id: request.id.clone(),
            status: Status::Ok,
            authority: request.authority.clone(),
            ttl: 60,
            serial: 1,
            record: Some(record()),
        };
        response.validate(&request).unwrap();
        response.ttl = 0;
        assert!(response.validate(&request).is_err());
        response.ttl = 60;
        response.id = "00".repeat(16);
        assert!(response.validate(&request).is_err());
        let mut value = record();
        value.endpoints[0].address = "example.com".into();
        assert!(value.validate().is_err());
        let mut value = record();
        value.profile.max_active = 17;
        assert!(value.validate().is_err());
        let mut value = record();
        value.server_public_key = STANDARD.encode([0; 32]);
        assert!(value.validate().is_err());
    }
    #[test]
    fn strict_request_json() {
        let request = Request::new("demo.ql").unwrap();
        let good = serde_json::to_vec(&request).unwrap();
        Request::decode(&good).unwrap();
        assert!(Request::decode(&vec![b' '; MAX_REQUEST + 1]).is_err());
        assert!(Request::decode(br#"{"version":1,"id":"00000000000000000000000000000000","authority":"Demo.ql:443"}"#).is_err());
        assert!(Request::decode(br#"{"version":1,"id":"00000000000000000000000000000000","authority":"demo.ql:443","command":"write"}"#).is_err());
    }
}
