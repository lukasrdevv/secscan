//! Individual web check modules. Add a new rule by creating one file
//! and pushing it from `all_checks()`.

mod build_hygiene;
mod client_secrets;
mod cookies;
mod cors;
mod dangerous;
mod dependencies;
mod docker;
mod headers;

use crate::web::Check;

pub fn all_checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(headers::SecurityHeadersCheck),
        Box::new(cookies::CookieFlagsCheck),
        Box::new(cors::CorsCheck),
        Box::new(client_secrets::ClientSecretsCheck),
        Box::new(dangerous::DangerousPatternsCheck),
        Box::new(build_hygiene::BuildHygieneCheck),
        Box::new(dependencies::DependenciesCheck),
        Box::new(docker::DockerCheck),
    ]
}

pub fn registered_ids() -> Vec<&'static str> {
    all_checks().iter().map(|c| c.id()).collect()
}
