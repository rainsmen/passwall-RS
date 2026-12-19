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

    #[test]
    fn stable_node_ids_survive_reorder_insert_rename_and_duplicate_remarks() {
        use super::uri::merge_subscription_nodes;
        use pw_model::{Node, Subscription};

        let cores = InstalledCores {
            has_tachyon: true,
            has_singbox: false,
            has_xray: false,
        };
        let sub_a = Subscription {
            id: "sub_alpha".into(),
            remark: "AirportA".into(),
            url: "https://example.invalid/a".into(),
            ..Default::default()
        };
        let line1 = "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls&sni=a.example.com#Node-A";
        let line2 = "trojan://secretpass@2.2.2.2:443?sni=b.example.com#Node-B";
        let line_new = "hy2://pw@3.3.3.3:443?sni=c.example.com#Node-New";

        let initial_parsed = parse_subscription_payload(
            &format!("{line1}\n{line2}\n"),
            &sub_a.remark,
            2,
            &SubscribeGlobalConfig::default(),
            Some(&sub_a),
            &cores,
        );
        assert_eq!(initial_parsed.len(), 2);
        let id_a_orig = initial_parsed[0].id.clone();
        let id_b_orig = initial_parsed[1].id.clone();

        // Add a manual node and a second subscription with the SAME remark
        let mut manual = Node::default();
        manual.id = "manual_1".into();
        manual.add_mode = 0;
        manual.address = "8.8.8.8".into();

        let sub_same_remark = Subscription {
            id: "sub_beta".into(),
            remark: "AirportA".into(), // Same remark as sub_a, different sub.id!
            url: "https://example.invalid/b".into(),
            ..Default::default()
        };
        let beta_parsed = parse_subscription_payload(
            &format!("{line_new}\n"),
            &sub_same_remark.remark,
            2,
            &SubscribeGlobalConfig::default(),
            Some(&sub_same_remark),
            &cores,
        );

        let mut all = vec![manual];
        all = merge_subscription_nodes(all, &sub_a, initial_parsed);
        all = merge_subscription_nodes(all, &sub_same_remark, beta_parsed);
        assert_eq!(all.len(), 4);

        // Now reorder sub_a (insert new node at head, reverse order) AND rename sub_a remark!
        let mut sub_a_renamed = sub_a.clone();
        sub_a_renamed.remark = "AirportA-Renamed".into();
        let reordered_parsed = parse_subscription_payload(
            &format!("{line_new}\n{line2}\n{line1}\n"),
            &sub_a_renamed.remark,
            2,
            &SubscribeGlobalConfig::default(),
            Some(&sub_a_renamed),
            &cores,
        );
        all = merge_subscription_nodes(all, &sub_a_renamed, reordered_parsed);

        // Manual node & sub_beta node (despite same old remark) must remain intact
        assert!(all.iter().any(|n| n.id == "manual_1"));
        assert_eq!(
            all.iter()
                .filter(|n| n.sub_id.as_deref() == Some("sub_beta"))
                .count(),
            1
        );
        // Node-A and Node-B must retain their exact original IDs despite reordering & rename
        let node_a = all
            .iter()
            .find(|n| n.sub_id.as_deref() == Some("sub_alpha") && n.address == "1.1.1.1")
            .unwrap();
        let node_b = all
            .iter()
            .find(|n| n.sub_id.as_deref() == Some("sub_alpha") && n.address == "2.2.2.2")
            .unwrap();
        assert_eq!(node_a.id, id_a_orig);
        assert_eq!(node_b.id, id_b_orig);
        assert_eq!(node_a.group, "AirportA-Renamed");
    }

    #[test]
    fn merge_subscription_nodes_reuses_legacy_ids_without_sub_id() {
        use super::uri::merge_subscription_nodes;
        use pw_model::Subscription;

        let cores = InstalledCores {
            has_tachyon: true,
            has_singbox: false,
            has_xray: false,
        };
        let sub = Subscription {
            id: "sub_legacy".into(),
            remark: "OldSub".into(),
            ..Default::default()
        };
        let line = "vless://11111111-1111-1111-1111-111111111111@5.5.5.5:443?security=tls&sni=x.test#X";
        let mut legacy_node = parse_subscription_payload(
            line,
            "OldSub",
            2,
            &SubscribeGlobalConfig::default(),
            None,
            &cores,
        )
        .remove(0);
        legacy_node.id = "n_old_legacy_id".into();
        legacy_node.sub_id = None;

        let fresh = parse_subscription_payload(
            line,
            "OldSub",
            2,
            &SubscribeGlobalConfig::default(),
            Some(&sub),
            &cores,
        );
        let merged = merge_subscription_nodes(vec![legacy_node], &sub, fresh);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].id, "n_old_legacy_id");
        assert_eq!(merged[0].sub_id.as_deref(), Some("sub_legacy"));
    }

    #[test]
    fn streaming_sha256_matches_standard_digest() {
        use super::component::sha256_file_streaming;
        let p = std::env::temp_dir().join(format!("pw_sub_sha_test_{}.bin", std::process::id()));
        // Write > 128 KiB so multiple 64 KiB streaming chunks are exercised
        let payload = vec![0x5Au8; 150 * 1024 + 17];
        std::fs::write(&p, &payload).unwrap();
        let got = sha256_file_streaming(&p).unwrap();
        let _ = std::fs::remove_file(&p);

        use sha2::{Digest, Sha256};
        let expected: String = Sha256::digest(&payload)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, expected);
    }

    #[test]
    fn merge_subscription_nodes_with_diff_detects_unchanged_without_serialization() {
        use super::uri::merge_subscription_nodes_with_diff;
        use pw_model::Subscription;

        let cores = InstalledCores {
            has_tachyon: true,
            has_singbox: false,
            has_xray: false,
        };
        let sub = Subscription {
            id: "sub_diff".into(),
            remark: "DiffSub".into(),
            ..Default::default()
        };
        let line = "vless://11111111-1111-1111-1111-111111111111@6.6.6.6:443?security=tls&sni=d.test#D";
        let p1 = parse_subscription_payload(
            line,
            &sub.remark,
            2,
            &SubscribeGlobalConfig::default(),
            Some(&sub),
            &cores,
        );
        let (after1, changed1) = merge_subscription_nodes_with_diff(vec![], &sub, p1.clone());
        assert!(changed1);
        let (after2, changed2) = merge_subscription_nodes_with_diff(after1, &sub, p1);
        assert!(!changed2);
        assert_eq!(after2.len(), 1);
    }

    #[test]
    fn tls_presence_distinguishes_node_identity_and_merge_preserves_user_overrides() {
        use super::uri::merge_subscription_nodes_with_diff;
        use pw_model::{ChainProxy, Subscription};

        let cores = InstalledCores {
            has_tachyon: true,
            has_singbox: false,
            has_xray: false,
        };
        let sub = Subscription {
            id: "sub_tls".into(),
            remark: "TlsSub".into(),
            ..Default::default()
        };
        // Issue 20: Same endpoint/UUID with no SNI, one plain and one TLS -> distinct IDs even after reorder!
        let plain_uri = "vless://11111111-1111-1111-1111-111111111111@5.5.5.5:443?security=none#Plain";
        let tls_uri = "vless://11111111-1111-1111-1111-111111111111@5.5.5.5:443?security=tls#Tls";

        let initial = parse_subscription_payload(
            &format!("{plain_uri}\n{tls_uri}"),
            &sub.remark,
            2,
            &SubscribeGlobalConfig::default(),
            Some(&sub),
            &cores,
        );
        let (mut stored, _) = merge_subscription_nodes_with_diff(vec![], &sub, initial);
        let orig_plain_id = stored.iter().find(|n| n.tls.is_none()).unwrap().id.clone();
        let orig_tls_id = stored.iter().find(|n| n.tls.is_some()).unwrap().id.clone();
        assert_ne!(orig_plain_id, orig_tls_id);

        // Issue 21: User edits subscribed node locally (sets OutboundIface("wan2"))
        stored
            .iter_mut()
            .find(|n| n.id == orig_tls_id)
            .unwrap()
            .chain_proxy = Some(ChainProxy::OutboundIface { iface: "wan2".into() });

        // Reordered upstream sync must keep IDs mapped to same TLS mode AND preserve user's OutboundIface
        let reordered = parse_subscription_payload(
            &format!("{tls_uri}\n{plain_uri}"),
            &sub.remark,
            2,
            &SubscribeGlobalConfig::default(),
            Some(&sub),
            &cores,
        );
        let (merged, _) = merge_subscription_nodes_with_diff(stored, &sub, reordered);
        let after_plain = merged.iter().find(|n| n.id == orig_plain_id).unwrap();
        let after_tls = merged.iter().find(|n| n.id == orig_tls_id).unwrap();
        assert!(after_plain.tls.is_none(), "plain node ID swapped to TLS node!");
        assert!(after_tls.tls.is_some(), "TLS node ID swapped to plain node!");
        assert_eq!(
            after_tls.chain_proxy,
            Some(ChainProxy::OutboundIface { iface: "wan2".into() }),
            "user local OutboundIface edit was wiped by sync!"
        );

        // Issue 04 & 05: insecure=0 vs insecure=1 must keep distinct IDs after reorder, and pin_sha256 is preserved
        let strict_uri = "vless://22222222-2222-2222-2222-222222222222@6.6.6.6:443?security=tls&allowInsecure=0#Strict";
        let loose_uri = "vless://22222222-2222-2222-2222-222222222222@6.6.6.6:443?security=tls&allowInsecure=1#Loose";
        let p_init = parse_subscription_payload(
            &format!("{strict_uri}\n{loose_uri}"),
            &sub.remark,
            2,
            &SubscribeGlobalConfig::default(),
            Some(&sub),
            &cores,
        );
        let (mut st2, _) = merge_subscription_nodes_with_diff(vec![], &sub, p_init);
        let strict_id = st2.iter().find(|n| !n.tls.as_ref().unwrap().insecure).unwrap().id.clone();
        let loose_id = st2.iter().find(|n| n.tls.as_ref().unwrap().insecure).unwrap().id.clone();
        assert_ne!(strict_id, loose_id);
        st2.iter_mut()
            .find(|n| n.id == strict_id)
            .unwrap()
            .tls
            .as_mut()
            .unwrap()
            .pin_sha256 = Some("a".repeat(64));

        let p_rev = parse_subscription_payload(
            &format!("{loose_uri}\n{strict_uri}"),
            &sub.remark,
            2,
            &SubscribeGlobalConfig::default(),
            Some(&sub),
            &cores,
        );
        let (m2, _) = merge_subscription_nodes_with_diff(st2, &sub, p_rev);
        let strict_after = m2.iter().find(|n| n.id == strict_id).unwrap();
        let loose_after = m2.iter().find(|n| n.id == loose_id).unwrap();
        assert!(!strict_after.tls.as_ref().unwrap().insecure, "Strict ID swapped to insecure=true!");
        assert!(loose_after.tls.as_ref().unwrap().insecure, "Loose ID swapped to insecure=false!");
        assert_eq!(
            strict_after.tls.as_ref().unwrap().pin_sha256.as_deref(),
            Some("a".repeat(64).as_str()),
            "user pin_sha256 was wiped on sync!"
        );

        // Issue 03: > 5000 nodes returns Err instead of silently truncating
        let mut huge = String::new();
        for i in 0..5001 {
            huge.push_str(&format!(
                "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:{}?security=none#N{i}\n",
                1000 + (i % 50000)
            ));
        }
        assert!(
            super::uri::parse_subscription_payload_bounded(
                &huge,
                "Huge",
                2,
                &SubscribeGlobalConfig::default(),
                Some(&sub),
                &cores,
            )
            .is_err()
        );
    }
}
