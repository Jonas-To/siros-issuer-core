//! D16 (deployability): the canonical example config parses. The file
//! is what a deployment engineer copies first; it previously declared
//! `[session]` twice and a TOML 1.0 parser rejected it — the example
//! could not be the starting point of a working deployment.

#[test]
fn the_example_config_parses() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../config.example.toml"
    ))
    .expect("config.example.toml is present");
    siros_issuer_service::config::Config::from_toml_str(&text)
        .expect("the canonical example parses");
}
