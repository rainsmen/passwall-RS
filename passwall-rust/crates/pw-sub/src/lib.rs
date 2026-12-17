pub mod component;
pub mod rules;
pub mod tester;
pub mod uri;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SubError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("curl failed: {0}")]
    Curl(String),
    #[error("invalid: {0}")]
    Invalid(String),
}

#[cfg(test)]
mod tests {
    use super::component::{compare_semver, tachyon_supports_perf};
    use super::uri::{InstalledCores, parse_subscription_payload};
    use pw_model::{CoreType, Protocol, SubscribeGlobalConfig};
    use std::cmp::Ordering;

    #[test]
    fn semver_prerelease_comparison() {
        assert_eq!(compare_semver("0.7.6", "0.7.7-beta.7"), Ordering::Less);
        assert_eq!(compare_semver("0.7.7-beta.6", "0.7.7-beta.7"), Ordering::Less);
        assert_eq!(compare_semver("0.7.7-beta.7", "0.7.7"), Ordering::Less);
        assert_eq!(compare_semver("0.7.7", "0.7.7-beta.7"), Ordering::Greater);
        assert_eq!(compare_semver("26.4.1-r1", "26.4.1-r2"), Ordering::Less);
        assert!(tachyon_supports_perf("aarch64"));
        assert!(!tachyon_supports_perf("armv7"));
    }

    #[test]
    fn parse_mixed_subscription_standalone_tachyon() {
        let payload = concat!(
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=xhttp&path=%2Fx&security=reality&sni=www.cloudflare.com&fp=chrome&pbk=TPMsJpTd7BJ-mfp7k8Ekcvg-IZFgrC1Udg9xxz_LCF8#VLESS-XHTTP\n",
            "hy2://pw@hy2.example.com:443?sni=hy2.example.com&obfs=salamander&obfs-password=opw#HY2\n",
            "wireguard://KL6DAAkh3Ryeb5J%2BnZzRpgEa%2FnxeTyOq6IY%2F6hCASnI%3D@9.9.9.9:51820?publickey=BQyKkWmudnOmOA2c%2FJ38o6ZYCyV1wdtHagNKfmXssGw%3D&address=10.8.0.2/32&jc=4&jmin=40&jmax=70#AWG\n",
            "naive+https://u:p@naive.example.com:443?sni=naive.example.com&uot=1#Naive\n"
        );
        let cores = InstalledCores {
            has_tachyon: true,
            has_singbox: false,
            has_xray: false,
        };
        let nodes = parse_subscription_payload(
            payload,
            "test",
            2,
            &SubscribeGlobalConfig::default(),
            None,
            &cores,
        );
        assert_eq!(nodes.len(), 4);
        assert!(nodes.iter().all(|n| n.core_type == CoreType::Tachyon));
        assert_eq!(nodes[0].protocol, Protocol::Vless);
        assert_eq!(nodes[1].protocol, Protocol::Hysteria2);
        assert_eq!(nodes[2].protocol, Protocol::Amneziawg);
        assert_eq!(nodes[3].protocol, Protocol::Naive);
    }

    #[test]
    fn parse_curl_timing_excludes_handshake() {
        let (code, rtt, hs) = super::tester::parse_curl_metrics("200:0.031685:0.036528");
        assert_eq!(code, 200);
        assert_eq!(rtt, Some(5));
        assert_eq!(hs, Some(32));
        let (code2, rtt2, hs2) = super::tester::parse_curl_metrics("204:0.592636:0.871261");
        assert_eq!(code2, 204);
        assert_eq!(rtt2, Some(279));
        assert_eq!(hs2, Some(593));
        assert_eq!(super::tester::parse_curl_metrics("000:0.000000:0.000000"), (0, None, None));
    }
}
