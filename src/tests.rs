use axum::Router;
use tonic::transport::Channel;
use url::Url;

pub(crate) const RPC_TOKEN: &str = "fixture-rpc-abcdef0123456789-abcdefgh";

pub(crate) async fn serve(router: Router) -> (Url, tokio::task::JoinHandle<std::io::Result<()>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let running = tokio::spawn(async move { axum::serve(listener, router).await });
    (origin, running)
}

pub(crate) async fn native<P>(register: P) -> (Channel, String, tokio::sync::oneshot::Sender<()>)
where
    P: FnOnce(plugin_server::PluginServer) -> plugin_server::PluginServer,
{
    let server = plugin_server::PluginServer::bind("127.0.0.1:0".parse().unwrap(), RPC_TOKEN)
        .await
        .unwrap();
    let origin = format!("http://{}", server.local_addr().unwrap());
    let server = register(server);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        server
            .serve(async {
                let _ = stopped.await;
            })
            .await
            .unwrap()
    });
    let channel = Channel::from_shared(origin.clone())
        .unwrap()
        .connect()
        .await
        .unwrap();
    (channel, origin, stop)
}

#[tokio::test]
async fn token_file_picks_up_an_atomic_replacement() {
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("provider-rotation-{}-{epoch}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let file = directory.join("token");
    fs::write(&file, "first-fixture-token").unwrap();
    let token = crate::TokenFile::open(&file).unwrap();
    assert_eq!(token.read(4096).await.unwrap(), "first-fixture-token");
    let staged = directory.join("replacement");
    fs::write(&staged, "second-fixture-token").unwrap();
    fs::rename(staged, &file).unwrap();
    assert_eq!(token.read(4096).await.unwrap(), "second-fixture-token");
    fs::remove_file(file).unwrap();
    assert!(token.read(4096).await.is_err());
    fs::remove_dir(directory).unwrap();
}

#[test]
fn example_settings_parse() {
    let _: crate::dedicated_vm::Settings =
        crate::read_settings("manifests/dedicated-vm/config.example.yml".as_ref()).unwrap();
}
