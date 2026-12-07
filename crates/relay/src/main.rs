use std::net::SocketAddr;
use zgy_relay::app::{build_production_state, create_router};

fn main() {
    let check_only = std::env::args().any(|a| a == "--check");
    let state = match build_production_state() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };
    let router = match create_router(state) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };
    if check_only {
        let _ = zgy_relay::ui::html_csp_header();
        return;
    }
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .expect("failed to bind TCP listener");
        axum::serve(listener, router).await.expect("server error");
    });
}
