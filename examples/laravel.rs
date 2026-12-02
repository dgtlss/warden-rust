//! A minimal application demonstrating explicit package registration.
fn main() -> std::process::ExitCode {
    laravel::Application::configure()
        .with_providers(|providers| {
            providers.add(warden_rust::laravel::WardenServiceProvider);
        })
        .run()
}
