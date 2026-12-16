pub mod conflict;
pub mod dns;
pub mod nft;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("command `{cmd}` failed: {stderr}")]
    CommandFailed { cmd: String, stderr: String },
    #[error("conflict detected: {0}")]
    Conflict(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_model::{GlobalConfig, TcpProxyWay};

    #[test]
    fn render_nft_atomic_script_has_required_sets_and_chains() {
        let input = nft::NftRenderInput {
            config: GlobalConfig::with_defaults(),
            redir_port: 1042,
            dns_redirect_port: 11410,
            effective_tcp_way: TcpProxyWay::Tproxy,
            vps_ipv4: vec!["1.2.3.4".into()],
            vps_ipv6: vec![],
            wan_ipv4: vec!["192.168.11.3".into()],
            wan_ipv6: vec![],
            chnroute_ipv4: vec!["223.5.5.0/24".into()],
            chnroute_ipv6: vec![],
            direct_ipv4: vec![],
            proxy_ipv4: vec![],
            block_ipv4: vec![],
            use_fakedns: true,
        };
        let script = nft::render_nft_script(&input);
        assert!(script.contains("table inet passwall_rs"));
        assert!(script.contains("flush table inet passwall_rs"));
        assert!(script.contains("set psw_vps"));
        assert!(script.contains("1.2.3.4"));
        assert!(script.contains("tproxy ip to :1042"));
        assert!(script.contains("redirect to :11410"));
        assert!(script.contains("198.18.0.0/16"));
    }
}
