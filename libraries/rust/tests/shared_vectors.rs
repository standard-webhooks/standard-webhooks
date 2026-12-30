use http::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;
use standardwebhooks::{Webhook, WebhookAsymmetric};

fn vectors() -> Value {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../spec/test-vectors/vectors.json")).unwrap();
    assert_eq!(vectors["schema_version"], 1);
    vectors
}

fn asymmetric(config: &Value) -> WebhookAsymmetric {
    let keys: Vec<&str> = config["public_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap())
        .collect();
    WebhookAsymmetric::new(config["endpoint_id"].as_str().unwrap(), &keys).unwrap()
}

#[test]
fn shared_signatures() {
    let vectors = vectors();
    let now = vectors["now"].as_i64().unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let mut headers = HeaderMap::new();
        for (name, value) in case["headers"].as_object().unwrap() {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value.as_str().unwrap()).unwrap(),
            );
        }
        let body = case["body"].as_str().unwrap().as_bytes();
        let config = &case["verifier"];
        let result = match case["scheme"].as_str().unwrap() {
            "v1" => Webhook::new(config["secret"].as_str().unwrap())
                .unwrap()
                .verify_with_timestamp(body, &headers, now),
            "v2a" => asymmetric(config).verify_with_timestamp(body, &headers, now),
            scheme => panic!("Unknown signature scheme for {id}: {scheme}"),
        };
        match case["expect"].as_str().unwrap() {
            "accept" => assert!(result.is_ok(), "{id}: {result:?}"),
            "reject" => assert!(result.is_err(), "{id}: expected verification error"),
            expected => panic!("Unknown expected outcome for {id}: {expected}"),
        }
    }
}

#[test]
fn shared_challenges() {
    let vectors = vectors();
    let challenges = vectors["challenges"].as_array().unwrap();
    assert!(!challenges.is_empty());
    for case in challenges {
        let id = case["id"].as_str().unwrap();
        let challenge = case["challenge"].as_str().unwrap();
        let config = &case["verifier"];
        let response = match case["scheme"].as_str().unwrap() {
            "v1" => Webhook::new(config["secret"].as_str().unwrap())
                .unwrap()
                .endpoint_verification_response(challenge),
            "v2a" => asymmetric(config).endpoint_verification_response(challenge),
            scheme => panic!("Unknown signature scheme for {id}: {scheme}"),
        };
        assert_eq!(response, case["response"].as_str().unwrap(), "{id}");
    }
}
