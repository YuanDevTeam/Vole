#![cfg(feature = "outbound-vless")]

use serde_json::{Value, json};
use vole::config::Config;

fn node() -> Value {
    json!({"name":"edge", "type":"vless", "server":"example.invalid", "port":443,
        "uuid":"07070707-0707-0707-0707-070707070707", "tls":true})
}

fn parse(node: Value) -> vole::Result<Config> {
    Config::parse_yaml(
        &serde_json::to_vec(&json!({
            "mixed-port":1080, "proxies":[node], "rules":["MATCH,edge"]
        }))
        .unwrap(),
    )
}

fn retired_values() -> [Value; 4] {
    [
        json!({"password":"retired-secret-marker", "version-hint":"tls12"}),
        json!({}),
        Value::Null,
        json!("retired-secret-marker"),
    ]
}

#[test]
fn restls_is_ignored_on_the_primary_leg() {
    let mut jls = node();
    jls["jls-opts"] = json!({"username":"retained-user", "password":"retained-password"});
    for baseline in [node(), jls] {
        let expected = parse(baseline.clone()).unwrap().proxies;
        for value in retired_values() {
            let mut input = baseline.clone();
            input["restls-opts"] = value;
            assert_eq!(parse(input.clone()).unwrap().proxies, expected);

            input["skip-cert-verify"] = Value::Null;
            assert!(parse(input).is_err());
        }
    }
}

#[test]
fn restls_is_ignored_on_the_download_leg() {
    let mut ordinary = node();
    ordinary["network"] = json!("xhttp");
    ordinary["xhttp-opts"] = json!({"mode":"stream-up", "download-settings":{}});
    let mut jls = ordinary.clone();
    jls["jls-opts"] = json!({"username":"retained-user", "password":"retained-password"});
    for baseline in [ordinary, jls] {
        let expected = parse(baseline.clone()).unwrap().proxies;
        for value in retired_values() {
            let mut input = baseline.clone();
            input["xhttp-opts"]["download-settings"]["restls-opts"] = value;
            assert_eq!(parse(input.clone()).unwrap().proxies, expected);

            input["xhttp-opts"]["download-settings"]["skip-cert-verify"] = Value::Null;
            assert!(parse(input).is_err());
        }
    }
}
